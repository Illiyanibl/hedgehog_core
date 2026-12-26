"""AppDomainService: домен для веб-приложений пользователя и их маршруты (§25).

Хранит домен и реестр маршрутов в `data/app_domain.json`, проверяет домен
(DNS через публичные резолверы + доступность через метку в Caddy),
приводит конфиг Caddy к реестру и отвечает Caddy, каким хостам можно выпускать
сертификат (ask на внутреннем слушателе). Публикуют приложения только
инструменты агента (app_publish/app_unpublish/app_list), клиент — смотрит и
снимает.

Всё сетевое — поля сервиса (dns, http_probe_many, caddy, ask_probe, tls_probe,
tcp_probe, clock): тесты подменяют их, реальные реализации — core/app_ingress.py.

Хост (сервер, см. services/base.AppDomainHost) передаётся в конструктор;
config/hub — property-прокси на хост. wss.server не импортируем.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import time
from urllib.parse import urlsplit

import structlog

from ... import i18n
from ...core import app_ingress
from ...core.app_ingress import (AppError, CaddyRejected, CaddyUnavailable,
                                 DnsError)
from ...core.domain_names import (APP_NAME_RE, CHECK_LABEL_PREFIX,
                                  MAX_DOMAIN_LEN, InvalidDomain,
                                  normalize_app_name, normalize_domain,
                                  registrable_domain)
from ...ids import new_ulid
from ...protocol import Err, make_error, make_frame
from .base import AppDomainHost

log = structlog.get_logger("wss")

DAY = 86400.0
WEEK = 7 * DAY
_ROUTE_ID_RE = re.compile(r"^[A-Za-z0-9]{1,64}$")
_HEX_RE = re.compile(r"^[0-9a-f]{8,64}$")


def _empty_side() -> dict:
    return {"a": [], "aaaa": [], "matches": False, "foreign": []}


class AppDomainService:
    ROUTE_LIMIT = 25                 # маршрутов всего
    NEW_HOSTS_PER_DAY = 10           # новых хостов (= сертификатов) в сутки
    NEW_HOSTS_PER_WEEK = 40          # и в неделю на регистрируемый домен (LE: 50)
    MAX_PROBE_ADDRS = 16             # адресов на сторону (корень / wildcard)
    DOMAIN_CHANGES_PER_DAY = 3       # смен домена в сутки
    PORT_MIN, PORT_MAX = 8000, 8099
    RECHECK_MIN_INTERVAL = 10.0      # recheck по запросу клиента — не чаще
    RECHECK_NOT_OK = 600.0           # фоновая перепроверка, пока не ok
    RECHECK_OK = DAY                 # и при ok
    RECHECK_NO_CADDY = 60.0          # Caddy недоступен — проверка не завершена
    RECONCILE_INTERVAL = 30.0        # сверка своих объектов в Caddy (чтение)
    ASK_CHECK_TTL = 300.0            # как долго верим самопроверке адреса ask
    HEALTH_INTERVAL = 120.0          # upstreamOk / certStatus
    HEALTH_PENDING_INTERVAL = 30.0   # пока какой-то сертификат ещё выпускается
    CERT_GRACE = 180.0               # сколько сбой сертификата ещё «pending»
    CERT_RETRY_BASE = 60.0           # пауза после сбоя: 1, 4, 16, 64 мин … 6 ч
    CERT_RETRY_MAX = 6 * 3600.0      # (≤ 4 попыток в первый час: квота LE — 5)
    TICK = 15.0

    def __init__(self, host: AppDomainHost):
        self.host = host
        self._path = self.config.data_dir / "app_domain.json"
        # id экземпляра — в отдельном файле: потеря/порча файла состояния не
        # должна менять `@id` своих объектов в Caddy (иначе они осиротеют).
        self._id_path = self.config.data_dir / "app_domain.instance"
        self._state = self._load()
        self._lock = asyncio.Lock()            # изменения реестра
        self._caddy_lock = asyncio.Lock()      # сверка с Caddy — по одной
        self._health_lock = asyncio.Lock()
        self._check_task: asyncio.Task | None = None
        self._checking = False                 # идёт проверка, видимая клиенту
        self._check_started = 0.0
        self._caddy_ok: bool | None = None     # итог последней сверки (клиенту)
        self._applied: bool | None = None      # свои объекты в Caddy применены
        self._conflicts: dict[str, str] = {}   # свой хост → чем занят в Caddy
        self._caddy_reason: str | None = None  # почему не ok
        self._admin_seen = False               # admin API хоть раз ответил
        self._ask_checked = 0.0                # когда адрес ask подтверждён
        self._listen_failed = False
        self._last_reconcile = 0.0
        self._last_health = 0.0
        self._loop_task: asyncio.Task | None = None
        self._ask_runner = None
        self._tasks: set[asyncio.Task] = set()
        # Сетевые зависимости (в тестах подменяются).
        self.dns = app_ingress.PublicDns()
        self.http_probe_many = app_ingress.http_probe_many
        self.caddy = (app_ingress.CaddyAdmin(self.config.caddy_admin_url)
                      if self.config.caddy_admin_url else None)
        self.ask_probe = app_ingress.ask_instance_probe
        self.tls_probe = app_ingress.tls_probe
        self.tcp_probe = app_ingress.tcp_probe
        self.clock = time.time
        self.upstream_host = (self.config.app_upstream_host
                              or app_ingress.default_gateway()
                              or self.config.server_ip or "127.0.0.1")

    # Прокси на хост.
    @property
    def config(self):
        return self.host.config

    @property
    def hub(self):
        return self.host.hub

    # ------------------------------------------------------------ хранение

    @staticmethod
    def _blank() -> dict:
        return {"instanceId": None, "managed": False,
                "domain": None, "display": None, "lastDomain": None,
                "check": None, "checkId": None, "checkToken": None,
                "routes": [], "domainChanges": [],
                "newHosts": [], "envApplied": None}

    def _load(self) -> dict:
        """Файл состояния читается как недоверенный ввод (его может править
        агент): всё, что не проходит правила, отбрасывается — в Caddy из файла
        не попадёт ни чужой хост, ни порт вне 8000–8099."""
        state = self._blank()
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict):
            for key in state:
                if key in data:
                    state[key] = data[key]
        state["instanceId"] = self._instance_id(state["instanceId"])
        # файлы первой версии (до флага): домен задавали → Caddy уже наш
        state["managed"] = state["managed"] is True or (
            "managed" not in (data if isinstance(data, dict) else {})
            and bool(state["domain"] or state["lastDomain"]))
        domain = state["domain"]
        try:
            if not isinstance(domain, str) or normalize_domain(domain)[0] != domain:
                raise InvalidDomain("bad_label")
            state["display"] = normalize_domain(domain)[1]
        except InvalidDomain:
            state["domain"] = state["display"] = None
            state["check"] = None
        if not isinstance(state["lastDomain"], str):
            state["lastDomain"] = None
        for key in ("checkId", "checkToken"):
            if not (isinstance(state[key], str) and _HEX_RE.match(state[key])):
                state[key] = secrets.token_hex(16) if state["domain"] else None
        routes, seen = [], set()
        for r in state["routes"] if isinstance(state["routes"], list) else []:
            if not isinstance(r, dict):
                continue
            rid, name, port = r.get("routeId"), r.get("name"), r.get("port")
            if not (isinstance(rid, str) and _ROUTE_ID_RE.match(rid)):
                continue
            if isinstance(port, bool) or not isinstance(port, int) \
                    or not self.PORT_MIN <= port <= self.PORT_MAX:
                continue
            if name is not None and not (
                    isinstance(name, str) and APP_NAME_RE.match(name)
                    and not name.startswith(CHECK_LABEL_PREFIX)):
                continue
            if rid in seen or ("name", name) in seen:
                continue
            seen.update((rid, ("name", name)))
            if not isinstance(r.get("chatId"), str):
                r["chatId"] = None
            routes.append(r)
        state["routes"] = routes[:self.ROUTE_LIMIT]
        for key in ("domainChanges", "newHosts"):
            if not isinstance(state[key], list):
                state[key] = []
        check = state["check"]
        if not (isinstance(check, dict)
                and all(isinstance(check.get(k), dict) for k in ("root", "wildcard"))
                and isinstance(check.get("ours", []), list)):
            state["check"] = None
        return state

    def _instance_id(self, from_state) -> str:
        """id экземпляра: отдельный файл → (перенос) из файла состояния → новый."""
        try:
            ident = self._id_path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            ident = ""
        if _HEX_RE.match(ident):
            return ident
        ident = from_state if isinstance(from_state, str) \
            and _HEX_RE.match(from_state) else secrets.token_hex(4)
        try:
            self._id_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._id_path.with_suffix(".instance.tmp")
            tmp.write_text(ident + "\n", encoding="ascii")
            os.replace(tmp, self._id_path)
        except OSError as e:
            log.warning("app_domain.instance_id_not_saved", err=repr(e))
        return ident

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._state, ensure_ascii=False, indent=1),
                       encoding="utf-8")
        os.replace(tmp, self._path)

    # ------------------------------------------------------------ вид для клиента

    @property
    def domain(self) -> str | None:
        return self._state["domain"]

    def _host_of(self, route: dict) -> str | None:
        domain = self.domain
        if not domain:
            return None
        return f"{route['name']}.{domain}" if route.get("name") else domain

    def _active_routes(self) -> list[tuple[str, int]]:
        return [(self._host_of(r), r["port"]) for r in self._state["routes"]
                if self.domain]

    @property
    def enabled(self) -> bool:
        """Управление Caddy включено (HEDGEHOG_CADDY_ADMIN не off)."""
        return self.caddy is not None

    @property
    def available(self) -> bool:
        """Возможность `app_domain` объявляется в hello: Caddy включён и его
        admin API хотя бы раз ответил."""
        return self.enabled and self._admin_seen

    def domain_payload(self) -> dict:
        check = self._state["check"] or {}
        if not self.domain:
            status = "none"
        elif self._checking or not check.get("status"):
            status = "checking"
        else:
            status = check["status"]
        return {
            "domain": self.domain,
            "display": self._state["display"] if self.domain else None,
            "status": status,
            "root": check.get("root") or _empty_side(),
            "wildcard": check.get("wildcard") or _empty_side(),
            "proxied": bool(check.get("proxied")),
            "checkedAt": check.get("checkedAt"),
            "nextCheckAt": check.get("nextCheckAt"),
            "resolver": check.get("resolver") or "public",
            "caddyOk": self._caddy_ok,
            "caddyReason": self._caddy_reason,
            "caddyConflicts": sorted(self._conflicts),
        }

    def route_payload(self, route: dict) -> dict:
        host = self._host_of(route)
        out = {
            "routeId": route["routeId"],
            "name": route.get("name"),
            "host": host,
            "url": f"https://{host}" if host else None,
            "port": route["port"],
            "chatId": route.get("chatId"),
            "createdAt": route.get("createdAt"),
            "active": host is not None,
            "certStatus": route.get("certStatus") if host else None,
            "upstreamOk": route.get("upstreamOk"),
            "checkedAt": route.get("checkedAt"),
        }
        if host and host in self._conflicts:
            out["certStatus"] = "error"
            out["certError"] = self._conflicts[host]
        elif host and route.get("certStatus") == "error" and route.get("certError"):
            out["certError"] = route["certError"]
        return out

    def routes_payload(self) -> dict:
        return {"routes": [self.route_payload(r) for r in self._state["routes"]],
                "limit": self.ROUTE_LIMIT}

    async def _send_domain(self, conn_id: int | None = None,
                           related: str | None = None, *,
                           others: bool = True) -> None:
        """app_domain: запросившему — с related, остальным (others) — без."""
        payload = self.domain_payload()
        if conn_id is not None:
            await self.hub.send_global(conn_id, make_frame(
                "app_domain", {**payload, "related": related}))
        if others:
            await self.hub.broadcast_global(make_frame("app_domain", payload),
                                            exclude=conn_id)

    async def _send_routes(self, conn_id: int | None = None,
                           related: str | None = None, *,
                           others: bool = True) -> None:
        payload = self.routes_payload()
        if conn_id is not None:
            await self.hub.send_global(conn_id, make_frame(
                "app_routes", {**payload, "related": related}))
        if others:
            await self.hub.broadcast_global(make_frame("app_routes", payload),
                                            exclude=conn_id)

    # ------------------------------------------------------------ жизненный цикл

    async def start(self) -> None:
        """Запуск вместе с сервером (main.py). Caddy выключен → ничего не
        запускается. Иначе: домен из env и фоновый цикл. Старт сервера Caddy не
        ждёт: первая сверка (от неё зависят возможность в hello и слушатель ask)
        идёт фоном сразу же; клиент, успевший подключиться раньше, узнает о
        возможности при следующем подключении."""
        if not self.enabled:
            self._caddy_ok, self._caddy_reason = False, "disabled"
            log.info("app_domain.disabled")
            return
        await self.apply_env_domain(self.config.app_domain_env)
        if self._loop_task is None:
            self._loop_task = asyncio.create_task(self._loop(),
                                                  name="app-domain-loop")

    async def shutdown(self) -> None:
        tasks = [t for t in (self._loop_task, self._check_task, *self._tasks)
                 if t is not None and not t.done()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._loop_task = self._check_task = None
        self._tasks.clear()
        if self._ask_runner is not None:
            runner, self._ask_runner = self._ask_runner, None
            await runner.cleanup()

    async def drain(self) -> None:
        """Дождаться фоновых задач (проверка домена, проверки маршрутов)."""
        while True:
            tasks = [t for t in (self._check_task, *self._tasks)
                     if t is not None and not t.done()]
            if not tasks:
                return
            await asyncio.gather(*tasks, return_exceptions=True)

    def _spawn(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def _loop(self) -> None:
        while True:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 — цикл не должен умереть
                log.error("app_domain.tick_failed", err=repr(e))
            await asyncio.sleep(self.TICK)

    async def tick(self) -> None:
        """Один шаг фона: сверка Caddy, перепроверка домена, здоровье маршрутов."""
        now = self.clock()
        if (not self._last_reconcile
                or now - self._last_reconcile >= self.RECONCILE_INTERVAL):
            await self.reconcile()
        if self.domain and not self._check_running():
            due = (self._state["check"] or {}).get("nextCheckAt")
            if due is None or now >= due:
                self._start_check(visible=False)
        waiting = (self.domain and self._applied
                   and (self._state["check"] or {}).get("status") == "ok"
                   and any(r.get("certStatus") == "pending"
                           for r in self._state["routes"]))
        every = self.HEALTH_PENDING_INTERVAL if waiting else self.HEALTH_INTERVAL
        if self._state["routes"] and now - self._last_health >= every:
            await self.check_routes()

    async def apply_env_domain(self, raw: str | None) -> None:
        """HEDGEHOG_APP_DOMAIN: применить как set_app_domain, если домен не
        задан. Один раз на значение — снятый пользователем домен не возвращаем."""
        raw = (raw or "").strip()
        if not raw or self.domain or not self.enabled:
            return
        try:
            domain, _ = normalize_domain(raw)
        except InvalidDomain as e:
            log.warning("app_domain.env_invalid", reason=e.reason)
            return
        if self._state["envApplied"] == domain:
            return
        try:
            await self.set_domain(raw)
        except AppError as e:
            log.warning("app_domain.env_rejected", code=e.code)
            return
        self._state["envApplied"] = domain
        self._save()
        log.info("app_domain.env_applied", domain=domain)

    # ------------------------------------------------------------ ask (внутренний)

    def ask_allowed(self, host: str) -> bool:
        """Можно ли Caddy выпускать сертификат: только активные хосты реестра."""
        host = (host or "").strip().lower().rstrip(".")
        return bool(host) and any(h == host for h, _ in self._active_routes())

    async def _ask_handler(self, request):
        from aiohttp import web
        host = request.query.get("domain", "")
        allowed = self.ask_allowed(host)
        if allowed:                  # отказы не логируем: SNI-сканеры
            log.info("app_domain.ask_allowed", host=host[:255])
        return web.Response(status=200 if allowed else 403,
                            text="ok" if allowed else "denied")

    async def _instance_handler(self, request):
        from aiohttp import web
        return web.Response(text=self._state["instanceId"])

    async def _ask_is_self(self) -> bool:
        """Адрес ask, который получит Caddy, ведёт именно на ЭТОТ экземпляр
        (слушатель поднят, имя не указывает на другой Ёжик)."""
        now = self.clock()
        if self._ask_checked and now - self._ask_checked < self.ASK_CHECK_TTL:
            return True
        got = await self.ask_probe(self.config.caddy_ask_url)
        if got != self._state["instanceId"]:
            self._ask_checked = 0.0
            return False
        self._ask_checked = now
        return True

    async def _start_internal_listener(self) -> None:
        """Внутренний HTTP-слушатель (ask для Caddy). Адрес — отдельный
        HEDGEHOG_INTERNAL_HOST, а не адрес публичных портов: в контейнере — его
        интерфейсы (порт на хост не публикуется), вне Docker — только loopback.
        Поднимается, лишь когда admin API Caddy ответил."""
        if self._ask_runner is not None:
            return
        from aiohttp import web
        app = web.Application()
        app.router.add_get(app_ingress.ASK_PATH, self._ask_handler)
        app.router.add_get(app_ingress.INSTANCE_PATH, self._instance_handler)
        runner = web.AppRunner(app, access_log=None)
        try:
            await runner.setup()
            await web.TCPSite(runner, self.config.internal_host,
                              self.config.internal_port).start()
        except OSError as e:
            if not self._listen_failed:      # повторяем молча, пишем один раз
                log.error("app_domain.internal_listen_failed",
                          host=self.config.internal_host,
                          port=self.config.internal_port, err=repr(e))
            self._listen_failed = True
            await runner.cleanup()
            return
        self._listen_failed = False
        self._ask_runner = runner
        log.info("app_domain.internal_listening", host=self.config.internal_host,
                 port=self.config.internal_port)

    # ------------------------------------------------------------ Caddy

    def _prefix(self) -> str:
        """Префикс `@id` своих объектов в Caddy: у каждого экземпляра Ёжика
        свой, поэтому два Ёжика на одном Caddy не трогают объекты друг друга."""
        return f"hh_{self._state['instanceId']}_"

    def _own_hosts(self) -> list[str]:
        if not self.domain:
            return []
        return sorted({self.domain, *(h for h, _ in self._active_routes())})

    def desired_caddy_objects(self, exclude=()) -> dict:
        """Свои объекты в Caddy по реестру. Метка проверки (25.2) живёт, пока
        задан домен; в пути — её id, в теле ответа — отдельный секрет.
        exclude — хосты, занятые в Caddy кем-то другим: для них объектов нет."""
        domain = self.domain
        check = None
        if domain and domain not in exclude:
            check = (self._state["checkId"], self._state["checkToken"], domain)
        routes = [(r["routeId"], self._host_of(r), r["port"])
                  for r in self._state["routes"]
                  if self._host_of(r) not in exclude] if domain else []
        return app_ingress.build_caddy_objects(
            prefix=self._prefix(), routes=routes, check=check,
            upstream_host=self.upstream_host, ask_url=self.config.caddy_ask_url)

    async def reconcile(self) -> bool:
        """Привести СВОИ объекты в Caddy к реестру. Конфиг Caddy целиком не
        заменяется никогда: читаем его, сравниваем только объекты со своим
        `@id` и правим точечно; совпадает — ничего не пишем. Пока домен ни разу
        не задавали (`managed`), в Caddy не пишем вообще. Хост, который в Caddy
        уже обслуживает кто-то другой, не применяется (и убирается, если был):
        чужой сайт не перехватываем. → применено ли (False — причина в
        `caddyReason`, реестр цел, фон повторит)."""
        async with self._caddy_lock:
            applied, reason, conflicts = await self._reconcile_locked()
            if applied and conflicts:
                reason = ("host_conflict" if "host_conflict" in conflicts.values()
                          else "orphan_policy")
            ok = None if applied is None else bool(applied and not conflicts)
            if (ok, reason) != (self._caddy_ok, self._caddy_reason):
                if ok is False:
                    log.warning("app_domain.caddy_not_applied", reason=reason,
                                conflicts=sorted(conflicts))
                elif self._caddy_ok is False:
                    log.info("app_domain.caddy_recovered")
            self._last_reconcile = self.clock()
            self._applied, self._conflicts = applied, conflicts
            self._caddy_ok, self._caddy_reason = ok, reason
            return bool(applied)

    async def _reconcile_locked(self) -> tuple[bool | None, str | None, dict]:
        if not self.enabled:
            return False, "disabled", {}
        try:
            config = await self.caddy.get_config()
        except CaddyUnavailable:
            return False, "unreachable", {}
        self._admin_seen = True
        await self._start_internal_listener()
        if not self._state["managed"]:
            return None, None, {}            # домен не задавали — не трогаем
        prefix = self._prefix()
        conflicts = app_ingress.host_conflicts(config, prefix, self._own_hosts())
        desired = self.desired_caddy_objects(exclude=conflicts)
        ops, reason = app_ingress.plan_caddy_ops(config, prefix, desired)
        if reason:
            return False, reason, conflicts
        if desired["ask"] is not None and not await self._ask_is_self():
            return False, "ask_unreachable", conflicts
        try:
            for method, path, body in ops:
                await self.caddy.request(method, path, body)
        except CaddyRejected as e:
            log.warning("app_domain.caddy_rejected", err=str(e)[:300])
            return False, "rejected", conflicts
        except CaddyUnavailable:
            return False, "unreachable", conflicts
        if ops:
            log.info("app_domain.caddy_applied", ops=len(ops),
                     routes=len(desired["https"]))
        return True, None, conflicts

    async def _conflict_of(self, fqdn: str) -> str | None:
        """Занят ли хост в Caddy кем-то другим (проверка перед публикацией).
        Caddy недоступен → None: конфликт всё равно поймает сверка."""
        if not self.enabled:
            return None
        try:
            config = await self.caddy.get_config()
        except CaddyUnavailable:
            return None
        return app_ingress.host_conflicts(config, self._prefix(), [fqdn]).get(fqdn)

    # ------------------------------------------------------------ домен

    def _prune(self, now: float) -> None:
        self._state["domainChanges"] = [
            t for t in self._state["domainChanges"]
            if isinstance(t, (int, float)) and now - t < DAY]
        self._state["newHosts"] = [
            e for e in self._state["newHosts"]
            if isinstance(e, list) and len(e) == 2 and isinstance(e[1], str)
            and isinstance(e[0], (int, float)) and now - e[0] < WEEK]

    def _admit_hosts(self, now: float, hosts: list[str], *, daily: bool) -> None:
        """Лимиты новых хостов (= сертификатов Let's Encrypt): в сутки и в
        неделю на регистрируемый домен. Хост, уже считавшийся в окне, новым не
        считается. Проходит — хосты записываются; нет — AppError(RATE_LIMITED)."""
        self._prune(now)
        log_ = self._state["newHosts"]
        day = [(t, h) for t, h in log_ if now - t < DAY]
        fresh_day = [h for h in hosts if h not in {h for _, h in day}]
        if daily and fresh_day and len(day) + len(fresh_day) > self.NEW_HOSTS_PER_DAY:
            raise AppError(
                Err.RATE_LIMITED, "too many new hosts today "
                f"(max {self.NEW_HOSTS_PER_DAY} per 24h, Let's Encrypt quota); "
                "retry after retryAt",
                retryAt=(min(t for t, _ in day) + DAY) if day else None)
        known = {h for _, h in log_}
        for reg in {registrable_domain(h) for h in hosts}:
            week = [(t, h) for t, h in log_ if registrable_domain(h) == reg]
            fresh = {h for h in hosts
                     if registrable_domain(h) == reg and h not in known}
            if fresh and len({h for _, h in week}) + len(fresh) \
                    > self.NEW_HOSTS_PER_WEEK:
                raise AppError(
                    Err.RATE_LIMITED, f"too many new hosts under {reg} this "
                    f"week (max {self.NEW_HOSTS_PER_WEEK} per 7 days, Let's "
                    "Encrypt quota); retry after retryAt",
                    retryAt=(min(t for t, _ in week) + WEEK) if week else None)
        day_known = {h for _, h in day}
        for h in hosts:
            if h not in day_known:
                log_.append([now, h])
                day_known.add(h)

    async def set_domain(self, raw: str | None) -> bool:
        """Задать/сменить/снять домен. → изменился ли домен. InvalidDomain —
        ввод не проходит 25.4; AppError(RATE_LIMITED) — лимит смен."""
        async with self._lock:
            now = self.clock()
            if raw is None:
                if not self.domain:
                    return False
                self._cancel_check()
                self._state["domain"] = self._state["display"] = None
                self._state["check"] = None
                self._state["checkId"] = self._state["checkToken"] = None
                self._save()
                log.info("app_domain.removed")
                return True
            domain, display = normalize_domain(raw)
            if domain == self.domain:
                return False
            last = self._state["lastDomain"]
            if last is not None and domain != last:
                self._prune(now)
                changes = self._state["domainChanges"]
                if len(changes) >= self.DOMAIN_CHANGES_PER_DAY:
                    raise AppError(Err.RATE_LIMITED, "domain change limit",
                                   retryAt=min(changes) + DAY)
            # переносимые маршруты — новые хосты: считаются в недельной квоте
            self._admit_hosts(now, [
                f"{r['name']}.{domain}" if r.get("name") else domain
                for r in self._state["routes"]], daily=False)
            if last is not None and domain != last:
                self._state["domainChanges"].append(now)
            self._cancel_check()
            self._state["managed"] = True
            self._state["domain"] = domain
            self._state["display"] = display
            self._state["lastDomain"] = domain
            self._state["check"] = None
            self._state["checkId"] = secrets.token_hex(16)
            self._state["checkToken"] = secrets.token_hex(16)
            for r in self._state["routes"]:      # хосты новые — сертификаты тоже
                r["certStatus"] = "pending"
                r["certError"] = None
                r["hostSince"] = now
                r["certFailures"] = 0
                r["certNextProbe"] = 0
            self._save()
            log.info("app_domain.set", domain=domain)
            return True

    def _check_running(self) -> bool:
        return self._check_task is not None and not self._check_task.done()

    def _cancel_check(self) -> None:
        if self._check_running():
            self._check_task.cancel()
        self._check_task = None
        self._checking = False

    def _start_check(self, *, visible: bool) -> None:
        """Запустить проверку домена фоном. visible — клиент видит `checking`
        и получит итог, даже если он не изменился."""
        if not self.domain:
            return
        if self._check_running():
            self._checking = self._checking or visible
            return
        self._checking = visible
        self._check_started = self.clock()
        self._check_task = asyncio.create_task(
            self._run_check(self.domain, visible), name="app-domain-check")

    @staticmethod
    def _substance(check: dict | None) -> tuple:
        c = check or {}
        return (c.get("status"), c.get("root"), c.get("wildcard"),
                bool(c.get("proxied")))

    async def _run_check(self, domain: str, visible: bool) -> None:
        try:
            result = await self.check_domain(domain)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 — сбой проверки = «не проверено»
            log.error("app_domain.check_failed", err=repr(e))
            now = self.clock()
            result = {"status": "dns_error", "root": _empty_side(),
                      "wildcard": _empty_side(), "proxied": False, "ours": [],
                      "resolver": "public", "checkedAt": now, "nextCheckAt": now + self.RECHECK_NOT_OK}
        if self.domain != domain:
            return
        visible = visible or self._checking
        before = self._substance(self._state["check"])
        self._state["check"] = result
        self._checking = False
        self._save()
        log.info("app_domain.checked", domain=domain, status=result["status"],
                 proxied=result["proxied"])
        if visible or self._substance(result) != before:
            await self._send_domain()
        if self._state["routes"]:
            await self.check_routes()

    async def _resolve(self, name: str, rtype: str) -> list[str] | None:
        """Адреса или None, если резолверы не ответили."""
        try:
            return await self.dns.resolve(name, rtype)
        except DnsError as e:
            log.info("app_domain.dns_error", rtype=rtype, err=str(e))
            return None

    @staticmethod
    def _judge(result, secret: str) -> tuple[bool, bool]:
        """Ответ на запрос метки → (адрес наш, ответ пришёл через прокси)."""
        if isinstance(result, BaseException) or not secret:
            return False, False              # недоступен = не наш
        status, headers, body = result
        if status != 200 or body.strip() != secret:
            return False, False
        return True, app_ingress.looks_proxied(headers)

    async def check_domain(self, domain: str) -> dict:
        """Проверка 25.2: DNS (корень и wildcard, A и AAAA раздельно) и
        доступность каждого публичного адреса через метку в Caddy."""
        wild_name = f"{CHECK_LABEL_PREFIX}{secrets.token_hex(6)}.{domain}"
        names = [domain, domain]
        if len(wild_name) <= MAX_DOMAIN_LEN:
            names += [wild_name, wild_name]
        answers = await asyncio.gather(*(
            self._resolve(n, t) for n, t in zip(names, ("A", "AAAA", "A", "AAAA"))))
        answers = list(answers) + [[], []] * (2 - len(names) // 2)
        root_a, root_aaaa, wild_a, wild_aaaa = answers
        root_error = root_a is None or root_aaaa is None
        system = any(getattr(a, "system", False) for a in answers)
        # не больше MAX_PROBE_ADDRS адресов на сторону: остальные не
        # запрашиваем и считаем чужими (DNS с сотней записей — не наш сервер)
        cap = self.MAX_PROBE_ADDRS
        probed = (list(root_a or []) + list(root_aaaa or []))[:cap] \
            + (list(wild_a or []) + list(wild_aaaa or []))[:cap]
        public = sorted({a for a in probed if app_ingress.is_public_address(a)})

        ours: set[str] = set()
        proxied = False
        caddy_ok = True
        if public:
            # метка на месте (обычно без записи); корень занят чужим сайтом —
            # метки нет, проверять нечем
            caddy_ok = await self.reconcile() and domain not in self._conflicts
            if caddy_ok:
                results = await self.http_probe_many(
                    public, domain,
                    app_ingress.CHECK_PATH_PREFIX + (self._state["checkId"] or ""))
                for addr, res in zip(public, results):
                    mine, via_proxy = self._judge(res, self._state["checkToken"])
                    if mine:
                        ours.add(addr)
                        proxied = proxied or via_proxy

        def side(a, aaaa) -> dict:
            addrs = list(a or []) + list(aaaa or [])
            if caddy_ok:
                foreign = [x for x in addrs if x not in ours]
            else:                       # проверить доступность было нечем
                foreign = [x for x in addrs if x not in public]
            complete = a is not None and aaaa is not None
            return {"a": list(a or []), "aaaa": list(aaaa or []),
                    "matches": bool(addrs) and complete and caddy_ok
                    and not foreign,
                    "foreign": foreign}

        root, wildcard = side(root_a, root_aaaa), side(wild_a, wild_aaaa)
        if root_error:
            status = "dns_error"
        elif not root["a"] and not root["aaaa"]:
            status = "dns_missing"
        elif root["foreign"]:
            status = "dns_mismatch"
        elif not caddy_ok:
            status = "checking"         # DNS есть, доступность проверить нечем
        else:
            status = "ok"
        now = self.clock()
        wait = {"ok": self.RECHECK_OK,
                "checking": self.RECHECK_NO_CADDY}.get(status, self.RECHECK_NOT_OK)
        return {"status": status, "root": root, "wildcard": wildcard,
                "proxied": proxied, "ours": sorted(ours),
                "resolver": "system" if system else "public",
                "checkedAt": now, "nextCheckAt": now + wait}

    # ------------------------------------------------------------ маршруты

    def _find(self, ref: str) -> dict | None:
        ref = (ref or "").strip()
        if not ref:
            return None
        for r in self._state["routes"]:
            if r["routeId"] == ref:
                return r
        needle = ref.lower()
        if "://" in needle:
            needle = urlsplit(needle).hostname or ""
        needle = needle.split("/", 1)[0].rstrip(".")
        for r in self._state["routes"]:
            if self._host_of(r) == needle or (r.get("name") and r["name"] == needle):
                return r
        return None

    @staticmethod
    def _as_port(port) -> int | None:
        if isinstance(port, bool):
            return None
        if isinstance(port, float) and port.is_integer():
            port = int(port)
        if isinstance(port, str) and port.strip().isdigit():
            port = int(port.strip())
        return port if isinstance(port, int) else None

    def _publish_status(self, caddy_ok: bool) -> str:
        return "active" if caddy_ok else "caddy_unavailable"

    async def publish(self, chat_id: str | None, port, name=None) -> dict:
        """app_publish: завести маршрут <name>.<домен> (без name — корень) на
        порт хоста. Повтор с тем же портом возвращает существующий маршрут."""
        port_n = self._as_port(port)
        if port_n is None or not self.PORT_MIN <= port_n <= self.PORT_MAX:
            raise AppError("BAD_PORT", f"port must be an integer in "
                           f"{self.PORT_MIN}-{self.PORT_MAX} (a port of the "
                           "docker host that the app container publishes)")
        async with self._lock:
            domain = self.domain
            if not domain:
                raise AppError(
                    "NO_DOMAIN", "No domain is configured for this server. Ask "
                    "the user to set a domain in the server settings of the "
                    "Hedgehog app (Server settings -> Domain); you cannot set "
                    "it yourself.")
            label = None
            if name is not None and str(name).strip():
                try:
                    label = normalize_app_name(str(name), domain)
                except InvalidDomain as e:
                    raise AppError(
                        "BAD_NAME", "name must be a single DNS label: letters, "
                        f"digits and '-', 1-63 chars, no dots ({e.reason})") from e
            host = f"{label}.{domain}" if label else domain
            clash = await self._conflict_of(host)
            if clash:
                raise AppError(
                    Err.ROUTE_CONFLICT, f"{host} is already served by another "
                    "site configured in this server's Caddy; publishing here "
                    "would hijack it. Pick another name" + (
                        "" if label else " (the domain root is taken)")
                    + f" ({clash})")
            created = False
            route = next((r for r in self._state["routes"]
                          if (r.get("name") or None) == label), None)
            if route is not None:
                if route["port"] != port_n:
                    raise AppError(
                        Err.ROUTE_CONFLICT, f"{host} is already published to "
                        f"port {route['port']} (routeId {route['routeId']}); "
                        "unpublish it first or pick another name")
            else:
                now = self.clock()
                if len(self._state["routes"]) >= self.ROUTE_LIMIT:
                    raise AppError(
                        Err.RATE_LIMITED, f"route limit reached "
                        f"({self.ROUTE_LIMIT}); unpublish an unused app first",
                        retryAt=None)
                self._admit_hosts(now, [host], daily=True)
                route = {"routeId": new_ulid(), "name": label, "port": port_n,
                         "chatId": chat_id, "createdAt": now, "hostSince": now,
                         "certStatus": "pending", "certError": None,
                         "certFailures": 0, "certNextProbe": 0,
                         "upstreamOk": None, "checkedAt": None}
                self._state["routes"].append(route)
                self._save()
                created = True
                log.info("app_domain.published", host=host, port=port_n,
                         chat=chat_id)
        caddy_ok = await self.reconcile()
        if created:
            await self._send_routes()
            self._spawn(self.check_routes())
        out = {"routeId": route["routeId"], "url": f"https://{host}",
               "host": host, "port": port_n,
               "status": self._publish_status(caddy_ok)}
        if not caddy_ok:
            out["reason"] = self._caddy_reason
        return out

    async def remove_route(self, ref: str) -> tuple[dict, bool]:
        """Снять маршрут по routeId/хосту. → (вид маршрута, Caddy применён).
        AppError(NOT_FOUND) — нет такого."""
        async with self._lock:
            route = self._find(ref)
            if route is None:
                raise AppError(Err.NOT_FOUND, f"no such route: {ref}")
            view = self.route_payload(route)
            self._state["routes"].remove(route)
            self._save()
            log.info("app_domain.unpublished", route=route["routeId"],
                     host=view["host"])
        return view, await self.reconcile()

    async def unpublish(self, ref: str) -> dict:
        """app_unpublish для агента."""
        view, caddy_ok = await self.remove_route(ref)
        await self._send_routes()
        out = {"routeId": view["routeId"], "host": view["host"],
               "status": "removed" if caddy_ok else "caddy_unavailable"}
        if not caddy_ok:
            out["reason"] = self._caddy_reason
        return out

    def list_for_agent(self) -> dict:
        payload = self.domain_payload()
        return {"domain": payload["domain"], "domainStatus": payload["status"],
                "wildcardDns": payload["wildcard"]["matches"],
                "portRange": [self.PORT_MIN, self.PORT_MAX],
                **self.routes_payload()}

    async def forget_chat(self, chat_id: str) -> None:
        """Чат удалён: его маршруты остаются (приложение работает), chatId → null."""
        async with self._lock:
            mine = [r for r in self._state["routes"] if r.get("chatId") == chat_id]
            if not mine:
                return
            for r in mine:
                r["chatId"] = None
            self._save()
        await self._send_routes()

    async def _host_is_ours(self, route: dict) -> bool:
        """DNS хоста маршрута ведёт на этот сервер (иначе сертификат не
        запрашиваем — не тратим попытки Let's Encrypt)."""
        check = self._state["check"] or {}
        if check.get("status") != "ok":
            return False
        if not route.get("name") or (check.get("wildcard") or {}).get("matches"):
            return True
        ours = set(check.get("ours") or [])
        addrs: list[str] = []
        for rtype in ("A", "AAAA"):
            part = await self._resolve(self._host_of(route), rtype)
            if part is None:
                return False
            addrs += part
        return bool(addrs) and all(a in ours for a in addrs)

    async def check_routes(self) -> None:
        """upstreamOk (порт приложения отвечает) и certStatus каждого маршрута;
        при изменении — рассылка app_routes."""
        caddy_host = urlsplit(self.config.caddy_admin_url or "").hostname \
            or "127.0.0.1"

        async def one(route: dict) -> bool:
            before = (route.get("upstreamOk"), route.get("certStatus"),
                      route.get("certError"))
            fqdn = self._host_of(route)
            up = bool(await self.tcp_probe(self.upstream_host, route["port"]))
            cert, cert_err = None, None
            fails, next_probe = route.get("certFailures") or 0, \
                route.get("certNextProbe") or 0
            if fqdn:
                cert = "pending"
                if fqdn in self._conflicts:
                    cert, cert_err = "error", self._conflicts[fqdn]
                elif self._applied and await self._host_is_ours(route):
                    now = self.clock()
                    if now < next_probe:
                        # пауза после сбоя: каждый запрос — попытка выпуска у
                        # Let's Encrypt (5 неудач на хост в час), не частим
                        cert, cert_err = before[1], before[2]
                    else:
                        ok, err = await self.tls_probe(fqdn, caddy_host)
                        since = route.get("hostSince") or route.get("createdAt") or 0
                        if ok:
                            cert, fails, next_probe = "ok", 0, 0
                        else:
                            fails += 1
                            next_probe = now + min(
                                self.CERT_RETRY_BASE * 4 ** (fails - 1),
                                self.CERT_RETRY_MAX)
                            if now - since >= self.CERT_GRACE:
                                cert, cert_err = "error", (err or "tls failed")[:200]
            if route not in self._state["routes"] or self._host_of(route) != fqdn:
                return False                # сняли/домен сменили, пока проверяли
            route["certFailures"], route["certNextProbe"] = fails, next_probe
            route["upstreamOk"] = up
            route["certStatus"] = cert
            route["certError"] = cert_err
            route["checkedAt"] = self.clock()
            return before != (up, cert, cert_err)

        async with self._health_lock:
            self._last_health = self.clock()
            results = await asyncio.gather(
                *(one(r) for r in list(self._state["routes"])))
            if any(results):
                self._save()
                await self._send_routes()

    # ------------------------------------------------------------ кадры клиента

    async def _error(self, conn_id: int, frame, code: str, key: str, **args):
        await self.hub.send_global(conn_id, make_error(
            code, i18n.Msg(key, **args), related=frame.id))

    async def _h_get_app_domain(self, conn_id, frame, p):
        if (p.recheck and self.domain and not self._checking
                and self.clock() - self._check_started >= self.RECHECK_MIN_INTERVAL):
            self._start_check(visible=True)
        await self._send_domain(conn_id, frame.id, others=False)

    async def _h_set_app_domain(self, conn_id, frame, p):
        had_routes = bool(self._state["routes"])
        try:
            changed = await self.set_domain(p.domain)
        except InvalidDomain as e:
            await self._error(conn_id, frame, Err.INVALID_DOMAIN,
                              "app_domain.invalid_domain", reason=e.reason)
            return
        except AppError as e:
            await self._error(conn_id, frame, e.code, "app_domain.rate_limited",
                              retryAt=e.extra.get("retryAt"))
            return
        caddy_ok = True
        if changed:
            caddy_ok = await self.reconcile()
            if self.domain:
                self._start_check(visible=True)
        elif (self.domain and not self._checking and self.clock()
              - self._check_started >= self.RECHECK_MIN_INTERVAL):
            self._start_check(visible=True)      # тот же домен = перепроверка
        if caddy_ok:
            await self._send_domain(conn_id, frame.id)
        else:
            # Состояние сохранено и разослано всем; запросившему ответ — ошибка.
            await self._send_domain()
            await self._error(conn_id, frame, Err.CADDY_UNAVAILABLE,
                              "app_domain.caddy_unavailable")
        if changed and had_routes:
            await self._send_routes()            # host/url/active изменились

    async def _h_list_app_routes(self, conn_id, frame, p):
        await self._send_routes(conn_id, frame.id, others=False)

    async def _h_delete_app_route(self, conn_id, frame, p):
        try:
            _, caddy_ok = await self.remove_route(p.routeId)
        except AppError:
            await self._error(conn_id, frame, Err.NOT_FOUND,
                              "app_domain.route_not_found")
            return
        if caddy_ok:
            await self._send_routes(conn_id, frame.id)
        else:
            await self._send_routes()
            await self._error(conn_id, frame, Err.CADDY_UNAVAILABLE,
                              "app_domain.caddy_unavailable")
