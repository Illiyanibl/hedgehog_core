"""§app_domain (§25): всё, что ходит в сеть ради домена приложений, и сборка
конфига Caddy. Сервис (wss/services/app_domain.py) держит эти объекты полями и
в тестах подменяет их — сам модуль логики не содержит.

- PublicDns        — A/AAAA через публичные резолверы (dnspython);
- http_probe       — GET http://<адрес>/<путь> с заголовком Host;
- CaddyAdmin       — admin API Caddy (чтение конфига и точечные правки);
- tls_probe        — есть ли у Caddy действующий сертификат хоста;
- tcp_probe        — отвечает ли порт приложения;
- build_caddy_objects / plan_caddy_ops — СВОИ объекты Ёжика в конфиге Caddy
  (помечены `@id` с префиксом экземпляра) и план правок только этих объектов.
  Конфиг Caddy целиком Ёжик не заменяет никогда: чужие сайты в нём не трогаются.
"""

from __future__ import annotations

import asyncio
import copy
import fnmatch
import ipaddress
import re
import socket
import ssl
import struct
from typing import Iterable, Mapping

import aiohttp

PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8")
CHECK_PATH_PREFIX = "/.well-known/hedgehog-check/"
ASK_PATH = "/caddy/ask"
INSTANCE_PATH = "/caddy/instance"


class AppError(Exception):
    """Отказ операции над маршрутом/доменом: code — код §25, message — текст
    для агента (английский), extra — доп. поля (retryAt)."""

    def __init__(self, code: str, message: str, **extra):
        super().__init__(message)
        self.code = code
        self.message = message
        self.extra = extra


class DnsError(Exception):
    """Резолверы не ответили (таймаут, SERVFAIL) — не то же, что «записи нет»."""


class CaddyUnavailable(Exception):
    """Admin API Caddy недоступен."""


class CaddyRejected(CaddyUnavailable):
    """Admin API ответил ошибкой (правка не принята, конфиг Caddy прежний)."""


# ---------- DNS ----------

class DnsAnswer(list):
    """Адреса; system=True — ответил не публичный, а системный резолвер."""
    system = False


class PublicDns:
    """A/AAAA через публичные резолверы. Пустой список — записи нет
    (NXDOMAIN/пустой ответ); DnsError — резолверы не ответили.

    Если публичные резолверы недоступны (исходящий DNS наружу закрыт), запрос
    повторяется через системный резолвер; такой ответ помечен `system=True` —
    он может отличаться от того, что видит интернет."""

    def __init__(self, nameservers: Iterable[str] = PUBLIC_RESOLVERS,
                 lifetime: float = 6.0):
        self.nameservers = list(nameservers)
        self.lifetime = lifetime

    async def resolve(self, name: str, rtype: str) -> list[str]:
        try:
            import dns.asyncresolver
            import dns.exception
            import dns.resolver
        except ImportError as e:
            raise DnsError("dnspython is not installed") from e

        async def ask(resolver) -> DnsAnswer:
            resolver.timeout = max(1.0, self.lifetime / 3)
            resolver.lifetime = self.lifetime
            try:
                answer = await resolver.resolve(name, rtype, search=False)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return DnsAnswer()
            return DnsAnswer(sorted({rr.address for rr in answer}))

        public = dns.asyncresolver.Resolver(configure=False)
        public.nameservers = list(self.nameservers)
        try:
            return await ask(public)
        except dns.exception.DNSException as e:
            first = type(e).__name__
        try:
            out = await ask(dns.asyncresolver.Resolver(configure=True))
        except (dns.exception.DNSException, OSError) as e:
            raise DnsError(f"{first}; system: {type(e).__name__}") from e
        out.system = True
        return out


_NAT64 = (ipaddress.ip_network("64:ff9b::/96"),
          ipaddress.ip_network("64:ff9b:1::/48"))


def is_public_address(addr: str) -> bool:
    """Адрес из глобально маршрутизируемого пространства (не частный, не
    loopback, не link-local) — только такие сервер запрашивает сам."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip.version == 6:
        if ip.ipv4_mapped is not None:           # ::ffff:10.0.0.1 — это IPv4
            ip = ip.ipv4_mapped
        elif any(ip in net for net in _NAT64):   # NAT64 — это чей-то IPv4
            return False
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and not ip.is_unspecified)


# ---------- HTTP ----------

async def http_probe(addr: str, host: str, path: str, timeout: float = 6.0,
                     port: int = 80) -> tuple[int, dict[str, str], str]:
    """GET http://<addr>:<port><path> с Host: <host>, без редиректов.
    → (код, заголовки в нижнем регистре, начало тела)."""
    out = (await http_probe_many([addr], host, path, timeout, port))[0]
    if isinstance(out, BaseException):
        raise out
    return out


async def http_probe_many(addrs: Iterable[str], host: str, path: str,
                          timeout: float = 6.0, port: int = 80) -> list:
    """http_probe по нескольким адресам в ОДНОЙ клиентской сессии. Элемент
    результата — (код, заголовки, тело) либо исключение (адрес недоступен)."""
    tm = aiohttp.ClientTimeout(total=timeout, connect=min(4.0, timeout))

    async def one(session, addr):
        async with session.get(f"http://{_dial(addr, port)}{path}",
                               headers={"Host": host},
                               allow_redirects=False) as resp:
            body = await resp.content.read(4096)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, body.decode("utf-8", "replace")

    async with aiohttp.ClientSession(timeout=tm) as session:
        return await asyncio.gather(*(one(session, a) for a in addrs),
                                    return_exceptions=True)


# Заголовки, которые ставят CDN/обратные прокси и не ставит наш Caddy.
_PROXY_HEADERS = ("cf-ray", "cf-cache-status", "via", "x-cache", "x-served-by",
                  "x-amz-cf-id", "x-cdn", "x-akamai-request-id", "x-fastly-request-id",
                  "x-ddos-guard", "x-qrator-ip-source", "x-sucuri-id")


def looks_proxied(headers: Mapping[str, str]) -> bool:
    """Ответ пришёл не прямо от нашего Caddy, а через CDN/прокси."""
    if any(h in headers for h in _PROXY_HEADERS):
        return True
    server = (headers.get("server") or "").strip().lower()
    return bool(server) and not server.startswith("caddy")


# ---------- TLS / TCP ----------

async def tls_probe(host: str, connect_host: str, port: int = 443,
                    timeout: float = 15.0) -> tuple[bool, str | None]:
    """TLS-рукопожатие с Caddy по SNI=host с проверкой цепочки. Успех — у хоста
    действующий сертификат (заодно это первый запрос, по которому Caddy его
    выпускает). → (ok, краткая причина сбоя)."""
    ctx = ssl.create_default_context()
    writer = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, port, ssl=ctx,
                                    server_hostname=host), timeout)
        return True, None
    except asyncio.TimeoutError:
        return False, "timeout"
    except (ssl.SSLError, OSError) as e:
        reason = getattr(e, "reason", None) or getattr(e, "strerror", None) or str(e)
        return False, f"{type(e).__name__}: {reason}"[:200]
    finally:
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 2.0)
            except (asyncio.TimeoutError, ssl.SSLError, OSError):
                pass


async def tcp_probe(host: str, port: int, timeout: float = 3.0) -> bool:
    """Порт принимает соединения."""
    writer = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout)
        return True
    except (asyncio.TimeoutError, OSError):
        return False
    finally:
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1.0)
            except (asyncio.TimeoutError, OSError):
                pass


def default_gateway(route_file: str = "/proc/net/route") -> str | None:
    """Шлюз по умолчанию этого контейнера = адрес docker-хоста в сети, общей с
    Caddy (на нём слушают опубликованные порты приложений)."""
    try:
        with open(route_file, encoding="ascii") as f:
            lines = f.read().splitlines()[1:]
    except (OSError, UnicodeError):
        return None
    for line in lines:
        parts = line.split()
        if len(parts) < 4 or parts[1] != "00000000":
            continue
        try:
            if not int(parts[3], 16) & 0x2:          # RTF_GATEWAY
                continue
            return socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
        except (ValueError, struct.error):
            continue
    return None


# ---------- Caddy ----------

class CaddyAdmin:
    """Admin API Caddy: чтение конфига и точечные правки по пути / по `@id`.
    Полной замены конфига (`/load`) здесь нет намеренно."""

    def __init__(self, base_url: str, timeout: float = 5.0,
                 write_timeout: float = 45.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        # Правка = перезагрузка конфига: Caddy отвечает, лишь дождавшись старых
        # соединений (grace_period). Короткий таймаут записи оборвал бы ожидание
        # правки, которая на самом деле применится.
        self.write_timeout = write_timeout

    async def _request(self, method: str, path: str, body=None):
        total = self.timeout if method == "GET" else self.write_timeout
        tm = aiohttp.ClientTimeout(total=total, connect=min(3.0, total))
        try:
            async with aiohttp.ClientSession(timeout=tm) as session:
                async with session.request(method, self.base_url + path,
                                           json=body) as resp:
                    text = await resp.text()
                    if resp.status >= 400:
                        raise CaddyRejected(
                            f"caddy {method} {path}: HTTP {resp.status} {text[:300]}")
                    if not text.strip():
                        return None
                    try:
                        return await resp.json(content_type=None)
                    except ValueError as e:
                        raise CaddyUnavailable(f"caddy {path}: bad JSON") from e
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as e:
            raise CaddyUnavailable(f"caddy {method} {path}: {type(e).__name__}") from e

    async def get_config(self):
        return await self._request("GET", "/config/")

    async def request(self, method: str, path: str, body=None):
        """Одна правка: PUT/PATCH/DELETE по /config/<путь> или /id/<id>."""
        if path.rstrip("/") == "/load":
            raise ValueError("full config replace is not allowed")
        return await self._request(method, path, body)


async def ask_instance_probe(ask_url: str, timeout: float = 3.0) -> str | None:
    """Кто отвечает по адресу ask, каким его увидит Caddy: id экземпляра Ёжика
    (None — никто/не Ёжик). Так экземпляр убеждается, что адрес ведёт на него."""
    url = ask_url.rsplit("/", 1)[0] + "/instance"
    tm = aiohttp.ClientTimeout(total=timeout)
    try:
        async with aiohttp.ClientSession(timeout=tm) as session:
            async with session.get(url, allow_redirects=False) as resp:
                if resp.status != 200:
                    return None
                return (await resp.content.read(64)).decode("ascii", "replace").strip()
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
        return None


def _dial(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


# ask из стартового Caddyfile прежних установок: такого эндпоинта у Ёжика не
# было никогда, это заглушка — её (и только её) Ёжик вправе заменить своим.
LEGACY_ASK_ENDPOINTS = ("http://hedgehog:8767/caddy/ask",)
# Серверы, которые Ёжик создаёт, если на нужном порту не слушает никто.
OWN_SERVERS = {"http": "hh_http", "https": "hh_https"}


def build_caddy_objects(*, prefix: str, routes: Iterable[tuple[str, str, int]],
                        check: tuple[str, str, str] | None, upstream_host: str,
                        ask_url: str) -> dict:
    """Свои объекты Ёжика в конфиге Caddy; у каждого `@id` с префиксом
    экземпляра. routes — (routeId, хост, порт) активных маршрутов; check —
    (id метки в пути, секрет в теле, домен) либо None.

    http  — маршрут сервера на :80: метка проверки домена;
    https — маршруты сервера на :443: приложения;
    policy — политика сертификатов только для своих хостов (on-demand);
    ask   — разрешение on-demand (единственное на весь Caddy).
    Перевод http → https для своих хостов делает сам Caddy (automatic HTTPS):
    отдельного объекта нет — меньше правок, а каждая правка перезагружает Caddy.
    HSTS не добавляется, wildcard-сертификата нет."""
    routes = sorted(set(routes), key=lambda r: (r[1], r[0]))
    hosts = sorted({h for _, h, _ in routes})
    http: list[dict] = []
    if check is not None:
        check_id, secret, domain = check
        http.append({
            "@id": prefix + "check",
            "match": [{"host": [domain], "path": [CHECK_PATH_PREFIX + check_id]}],
            "handle": [{"handler": "static_response", "status_code": 200,
                        "body": secret}],
            "terminal": True,
        })
    https = [{
        "@id": f"{prefix}r_{route_id}",
        "match": [{"host": [host]}],
        "handle": [{"handler": "reverse_proxy",
                    "upstreams": [{"dial": _dial(upstream_host, port)}]}],
        "terminal": True,
    } for route_id, host, port in routes]
    policy = ask = None
    if hosts:
        policy = {"@id": prefix + "tls", "subjects": hosts, "on_demand": True}
        ask = {"@id": prefix + "ask", "module": "http", "endpoint": ask_url}
    return {"http": http, "https": https, "policy": policy, "ask": ask}


def find_own_objects(config, prefix: str) -> dict[str, dict]:
    """Все объекты конфига с `@id`, начинающимся с prefix: {id: объект}."""
    found: dict[str, dict] = {}

    def walk(node):
        if isinstance(node, dict):
            ident = node.get("@id")
            if isinstance(ident, str) and ident.startswith(prefix):
                found[ident] = node
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(config)
    return found


_HH_OBJECT_ID = re.compile(r"^hh_([0-9a-f]{8,64})_.")


def hedgehog_instances(config) -> dict[str, set[str]]:
    """Экземпляры Ёжика, чьи объекты есть в конфиге Caddy: {instanceId: {@id}}
    (метка проверки, маршруты, политика, разрешение on-demand). Серверы
    `hh_http`/`hh_https` — ключи, а не `@id`, и сюда не попадают."""
    found: dict[str, set[str]] = {}

    def walk(node):
        if isinstance(node, dict):
            ident = node.get("@id")
            m = _HH_OBJECT_ID.match(ident) if isinstance(ident, str) else None
            if m:
                found.setdefault(m.group(1), set()).add(ident)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(config)
    return found


def _dig(node, *keys):
    for k in keys:
        if not isinstance(node, dict):
            return None
        node = node.get(k)
    return node


_HH_TLS_ID = re.compile(r"^hh_[0-9a-f]+_tls$")
_HH_ASK_ID = re.compile(r"^hh_[0-9a-f]+_ask$")


def _host_pattern_matches(pattern: str, host: str) -> bool:
    """Шаблон хоста Caddy (`*.example.com`, точное имя) покрывает host."""
    pattern, host = str(pattern).lower().rstrip("."), host.lower()
    if pattern == host:
        return True
    if "*" not in pattern:
        return False
    pl, hl = pattern.split("."), host.split(".")
    return len(pl) == len(hl) and all(
        fnmatch.fnmatchcase(h, p) for p, h in zip(pl, hl))


def host_conflicts(config, prefix: str, hosts: Iterable[str]) -> dict[str, str]:
    """Свои хосты, которые в Caddy уже обслуживает кто-то другой: {хост: причина}.

    `host_conflict` — хост (или покрывающий его wildcard) есть в чужом маршруте
    либо в чужой политике сертификатов: свой маршрут перехватил бы чужой сайт.
    `orphan_policy` — хост числится в политике другого/прежнего экземпляра
    Ёжика (`hh_*_tls`): Caddy не принял бы вторую политику на то же имя."""
    foreign: list[str] = []
    orphan: list[str] = []

    def walk(node):
        if isinstance(node, dict):
            ident = node.get("@id")
            if isinstance(ident, str) and ident.startswith(prefix):
                return                           # своё — не чужое
            for m in node.get("match") or [] if isinstance(
                    node.get("match"), list) else []:
                if isinstance(m, dict) and isinstance(m.get("host"), list):
                    foreign.extend(str(h) for h in m["host"])
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(_dig(config, "apps", "http"))
    for pol in _dig(config, "apps", "tls", "automation", "policies") or []:
        if not isinstance(pol, dict):
            continue
        ident = pol.get("@id")
        if isinstance(ident, str) and ident.startswith(prefix):
            continue
        subjects = [str(x) for x in pol.get("subjects") or []]
        (orphan if isinstance(ident, str) and _HH_TLS_ID.match(ident)
         else foreign).extend(subjects)
    foreign.extend(str(x) for x in
                   _dig(config, "apps", "tls", "certificates", "automate") or [])
    out: dict[str, str] = {}
    for host in hosts:
        if any(_host_pattern_matches(p, host) for p in foreign):
            out[host] = "host_conflict"
        elif any(_host_pattern_matches(p, host) for p in orphan):
            out[host] = "orphan_policy"
    return out


def _listen_ports(addr) -> set[int]:
    """Порты адреса listen, на которых сервер принимает ЛЮБОЙ входящий TCP:
    udp/unix и привязанные к конкретному IP адреса не годятся (пусто)."""
    addr = str(addr)
    if "/" in addr:
        network, addr = addr.split("/", 1)
        if network not in ("tcp", "tcp4", "tcp6"):
            return set()
    host, sep, port = addr.rpartition(":")
    if not sep or host.strip("[]") not in ("", "0.0.0.0", "::", "*"):
        return set()
    lo, _, hi = port.partition("-")
    try:
        lo_n, hi_n = int(lo), int(hi or lo)
    except ValueError:
        return set()
    return set(range(lo_n, hi_n + 1)) if 0 < lo_n <= hi_n <= 65535 \
        and hi_n - lo_n < 1024 else set()


def _server_ports(server) -> set[int]:
    ports: set[int] = set()
    for addr in (server.get("listen") or []) if isinstance(server, dict) else []:
        ports |= _listen_ports(addr)
    return ports


def plan_caddy_ops(config, prefix: str, desired: dict) -> tuple[list[tuple], str | None]:
    """План правок admin API, приводящий СВОИ объекты (по `@id`) к desired.
    → (операции (метод, путь, тело), причина отказа | None). Чужое не меняется:
    правятся только объекты со своим `@id`; новое вставляется в существующие
    серверы на :80/:443 (или в свой сервер, если такого нет). Правок — минимум
    (каждая перезагружает Caddy): недостающий родитель создаётся одной записью
    вместе с объектом; публикация маршрута — две записи (политика и маршрут).

    Причины отказа (ничего не пишется):
    `foreign_ask` — в Caddy уже задано чужое разрешение on-demand TLS (оно одно
    на весь Caddy), в том числе другого экземпляра Ёжика;
    `host_conflict` / `orphan_policy` — свой хост уже обслуживает кто-то другой
    (см. host_conflicts): вызывающий обязан убрать такие хосты из desired."""
    cfg = copy.deepcopy(config)
    ops: list[tuple] = []
    own = find_own_objects(cfg, prefix)
    ask_id, tls_id = prefix + "ask", prefix + "tls"
    policy, ask = desired.get("policy"), desired.get("ask")
    want = {o["@id"]: o for o in desired["http"] + desired["https"]}
    hosts = {h for o in desired["http"] + desired["https"]
             for m in o["match"] for h in m["host"]}
    clash = host_conflicts(cfg, prefix, hosts)
    if clash:
        return [], ("orphan_policy" if "orphan_policy" in clash.values()
                    and "host_conflict" not in clash.values() else "host_conflict")

    perm = _dig(cfg, "apps", "tls", "automation", "on_demand", "permission")
    perm_id = perm.get("@id") if isinstance(perm, dict) else None
    perm_ours = perm_id == ask_id
    ask_op = None                                # что сделать с разрешением
    if ask is not None:
        if not isinstance(perm, dict):
            ask_op = "PUT"
        elif perm_ours:
            ask_op = "PATCH" if perm != ask else None
        elif isinstance(perm_id, str) and _HH_ASK_ID.match(perm_id):
            return [], "foreign_ask"             # другой Ёжик — не перештамповываем
        elif perm.get("endpoint") == ask["endpoint"]:
            ask_op = None                        # уже наш адрес (Caddyfile установки)
        elif perm.get("endpoint") in LEGACY_ASK_ENDPOINTS:
            ask_op = "PATCH"                     # заглушка прежних установок
        else:
            return [], "foreign_ask"

    if not isinstance(cfg, dict):                # у Caddy вообще нет конфига
        if not (want or policy or ask):
            return [], None
        cfg = {}
        ops.append(("POST", "/config/", {}))

    def put(segs: list[str], value):
        """Задать cfg[segs] = value одной записью: PUT в первом недостающем
        узле пути с вложенным остатком."""
        node = cfg
        for i, seg in enumerate(segs):
            last = i == len(segs) - 1
            if last or not isinstance(node.get(seg), dict):
                body = value
                for t in reversed(segs[i + 1:]):
                    body = {t: body}
                ops.append(("PUT", "/config/" + "/".join(segs[:i + 1]),
                            copy.deepcopy(body)))
                node[seg] = copy.deepcopy(body)
                return
            node = node[seg]

    def insert(segs: list[str], obj):
        """Вставить obj в начало массива cfg[segs] (нет массива — создать с ним)."""
        arr = _dig(cfg, *segs)
        if isinstance(arr, list):
            ops.append(("PUT", "/config/" + "/".join(segs) + "/0", obj))
            arr.insert(0, obj)
        else:
            put(segs, [obj])

    # 1. разрешение on-demand — раньше политики и маршрутов
    if ask_op == "PATCH":
        ops.append(("PATCH", "/config/apps/tls/automation/on_demand/permission", ask))
    elif ask_op == "PUT":
        put(["apps", "tls", "automation", "on_demand", "permission"], ask)

    # 2. политика: новые хосты — до маршрутов, уходящие — после
    cur_policy = own.get(tls_id)
    finalize = False
    if policy is not None:
        if cur_policy is None:
            insert(["apps", "tls", "automation", "policies"], policy)
        elif cur_policy != policy:
            old = set(cur_policy.get("subjects") or [])
            union = sorted(old | set(policy["subjects"]))
            if union != policy["subjects"]:
                if union != sorted(old):
                    ops.append(("PATCH", f"/id/{tls_id}",
                                {**policy, "subjects": union}))
                finalize = True
            else:
                ops.append(("PATCH", f"/id/{tls_id}", policy))

    # 3. маршруты: добавить / исправить
    def add_route(kind: str, obj: dict):
        http_port = _dig(cfg, "apps", "http", "http_port") or 80
        https_port = _dig(cfg, "apps", "http", "https_port") or 443
        port = http_port if kind == "http" else https_port
        servers = _dig(cfg, "apps", "http", "servers")
        servers = servers if isinstance(servers, dict) else {}
        # сервер, слушающий сразу оба порта, не берём: маршрут на :80 в нём
        # заставил бы Caddy выпускать сертификат и для хоста метки проверки
        name = next((n for n in sorted(servers)
                     if port in (ports := _server_ports(servers[n]))
                     and not {http_port, https_port} <= ports), None)
        if name is None:
            put(["apps", "http", "servers", OWN_SERVERS[kind]],
                {"listen": [f":{port}"], "routes": [obj]})
        else:
            insert(["apps", "http", "servers", name, "routes"], obj)

    for kind in ("http", "https"):
        for obj in desired[kind]:
            cur = own.get(obj["@id"])
            if cur is None:
                add_route(kind, obj)
            elif cur != obj:
                ops.append(("PATCH", f"/id/{obj['@id']}", obj))

    # 4. лишние свои маршруты
    for ident in sorted(own):
        if ident not in want and ident not in (ask_id, tls_id):
            ops.append(("DELETE", f"/id/{ident}", None))

    # 5–6. политика и разрешение — последними
    if finalize:
        ops.append(("PATCH", f"/id/{tls_id}", policy))
    if policy is None and cur_policy is not None:
        ops.append(("DELETE", f"/id/{tls_id}", None))
    if ask is None and perm_ours:
        ops.append(("DELETE", f"/id/{ask_id}", None))
    return ops, None
