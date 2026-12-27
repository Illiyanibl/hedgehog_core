"""Runtime configuration for Ёжик.

Everything comes from environment variables with sane defaults for the
Phase 1a test bench (plain ws:// behind an SSH tunnel, data dir next to
the process). The bearer token is generated on first start and persisted
under the data dir so restarts keep the credential stable.
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path


def write_secret_file(path: Path, text: str) -> None:
    """Записать секрет (токен/ключи) с правами 0o600 БЕЗ окна world-readable.
    `write_text` создаёт файл по umask (обычно 0644) и лишь потом chmod — на
    общем хосте другой юзер успел бы прочитать. Здесь режим задаётся при создании
    (os.open) + fchmod форсит 0o600 и для уже существующего (более слабого) файла."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def ensure_secure_dir(path: Path) -> None:
    """Создать каталог данных с правами 0o700. Внутри лежат секреты (auth_token/
    auth.json — 0o600), но сам каталог `mkdir` создаёт по umask (обычно 0o755) →
    чужой юзер на общем хосте мог бы листать имена файлов/траверсить. Форсим
    chmod и для уже существующего (более слабого) каталога. Best-effort."""
    # mode=0o700 при создании → лист рождается без окна (0o700 не расширить
    # umask'ом); chmod добивает уже существующий более слабый каталог (mkdir
    # игнорирует mode для существующего). parents создаются по umask — не секрет.
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _env_int(name: str, default: int) -> int:
    """int из env с фолбэком на default при пустом/битом значении (L: кривой
    HEDGEHOG_PORT=abc не должен ронять старт непонятным ValueError из поля)."""
    raw = os.environ.get(name, "")
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        import sys
        print(f"hedgehog.config: некорректный int {name}={raw!r}, беру {default}",
              file=sys.stderr)
        return default


def default_internal_host(dockerenv: str = "/.dockerenv",
                          netdir: str = "/sys/class/net",
                          resolve=None) -> str:
    """Где по умолчанию слушает внутренний порт (ask для Caddy). 0.0.0.0 —
    только в контейнере с собственной сетью: там это интерфейсы контейнера, а
    порт на хост не публикуется. Вне Docker и в контейнере с `--network host`
    (сетевое пространство хоста: 0.0.0.0 был бы виден снаружи) — 127.0.0.1.

    Признаки своей сети: есть /.dockerenv, нет интерфейса docker0 (он виден
    только из пространства хоста), имя контейнера резолвится в частный адрес."""
    import ipaddress
    import socket
    if not os.path.exists(dockerenv):
        return "127.0.0.1"
    if os.path.exists(os.path.join(netdir, "docker0")):
        return "127.0.0.1"
    try:
        ip = ipaddress.ip_address(
            (resolve or socket.gethostbyname)(socket.gethostname()))
    except (OSError, ValueError):
        return "127.0.0.1"
    nets = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    private = any(ip in ipaddress.ip_network(n) for n in nets
                  if ipaddress.ip_network(n).version == ip.version)
    return "0.0.0.0" if private else "127.0.0.1"


def _caddy_admin_from_env() -> str | None:
    """HEDGEHOG_CADDY_ADMIN: не задана → адрес по умолчанию; пустая строка,
    off/none/false/0 → управление Caddy выключено."""
    raw = os.environ.get("HEDGEHOG_CADDY_ADMIN")
    if raw is None:
        return "http://hedgehog-caddy:2019"
    raw = raw.strip()
    if raw.lower() in ("", "off", "none", "false", "0", "disabled"):
        return None
    return raw


@dataclass
class Config:
    host: str = field(default_factory=lambda: os.environ.get("HEDGEHOG_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _env_int("HEDGEHOG_PORT", 8765))
    # §7 Файлы — ОТДЕЛЬНЫЙ aiohttp-порт (WS-чаты не трогаем). Общий токен+серт.
    file_port: int = field(default_factory=lambda: _env_int("HEDGEHOG_FILE_PORT", 8767))
    # TLS для файл-сервера (в бою без туннеля обязателен). Локально за
    # туннелем можно оставить выключенным (plain http). HEDGEHOG_TLS=1 → on.
    tls_enabled: bool = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_TLS", "").lower() in ("1", "true", "yes", "on"))
    # Лимит размера одной загрузки.
    max_upload_bytes: int = 512 * 1024 * 1024  # 512 МБ
    data_dir: Path = field(default_factory=lambda: Path(
        os.environ.get("HEDGEHOG_DATA_DIR", "./data")).resolve())
    # Дефолтный рабочий каталог новых чатов (если create_chat.cwd = null).
    # None → каждый чат в своём /data/chats/<id>/ (изоляция). Если задан
    # (напр. /root/projects) — все чаты работают там, видят реальные проекты.
    default_cwd: str | None = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_DEFAULT_CWD") or None)
    # §16 Files: потолок обзора файл-браузера. По умолчанию "/" — корень
    # контейнера (проект изолирован в Docker, вся его ФС доступна владельцу).
    # На голом сервере можно ужать (напр. /root/projects). Пути выше потолка
    # сервер отдаёт 403. Родитель проектов (projects_root) клиент красит
    # красным как «вышел из своих проектов» — но обзор не блокирует.
    browse_root: str = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_BROWSE_ROOT", "/"))

    # §17 Neko-браузер — общий Chromium в контейнере, стрим по WebRTC, доступ
    # по TLS-пиннингу (тем же сертом, что файл-сервер), без SSH. Ставится Ёжиком
    # через docker CLI + socket-proxy. Один общий инстанс на сервер, opt-in.
    neko_image: str = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_NEKO_IMAGE", "ghcr.io/illiyanibl/devolution-neko:latest"))
    # Таймаут `docker pull` neko-образа. Холодная скачка (~1 ГБ сжато) на слабом
    # канале идёт 15-25 мин; дефолтные 600с её НЕ покрывали — pull убивался по
    # таймауту, а provision игнорировал код возврата и шёл в обречённый deploy.
    # 1800с = 30 мин с запасом (переопределяется HEDGEHOG_NEKO_PULL_TIMEOUT).
    neko_pull_timeout: int = field(default_factory=lambda: _env_int(
        "HEDGEHOG_NEKO_PULL_TIMEOUT", 1800))
    # S5-M7: образ для ПРИВИЛЕГИРОВАННОГО one-shot swap (nsenter в PID1 хоста).
    # НЕ neko-образ: компрометация часто-обновляемого CI-тега = root на хосте.
    # Минимальный доверенный alpine (busybox даёт nsenter; сам swap-скрипт идёт
    # бинарями ХОСТА через nsenter -m, образу нужен лишь nsenter).
    neko_swap_image: str = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_NEKO_SWAP_IMAGE", "alpine:3"))
    # Порт HTTPS/WSS-сигналинга neko (TLS терминирует сам neko нашим сертом).
    neko_https_port: int = field(default_factory=lambda: _env_int("HEDGEHOG_NEKO_PORT", 8766))
    # WebRTC одним портом: udp-mux (медиа) + tcp-mux (fallback на строгих сетях).
    neko_udpmux_port: int = field(default_factory=lambda: _env_int("HEDGEHOG_NEKO_UDPMUX", 59000))
    neko_tcpmux_port: int = field(default_factory=lambda: _env_int("HEDGEHOG_NEKO_TCPMUX", 59000))
    # §AI-control: порт MCP-плейна @playwright/mcp внутри контейнера neko. НЕ
    # публикуется наружу (-p) — доступен только агенту по ВЫДЕЛЕННОЙ docker-сети
    # hedgehog↔neko (см. neko._ensure_network). Агент ходит на
    # http://hedgehog-neko:<port>/mcp.
    neko_mcp_port: int = field(default_factory=lambda: _env_int("HEDGEHOG_NEKO_MCP_PORT", 9250))
    # §AI-control: swap на ХОСТЕ под neko (браузер память-тяжёлый; без swap на
    # слабых серверах OOM убивает chrome). Ставится Ёжиком через привилегированный
    # one-shot контейнер (host-ресурс — контейнер сам не создаст). 0 = выключить.
    neko_swap_mb: int = field(default_factory=lambda: _env_int("HEDGEHOG_NEKO_SWAP_MB", 1024))
    # §AI-control: порог neko-watchdog — сколько секунд отсутствия ГЛАВНОГО процесса
    # браузера подряд до рестарта контейнера (чистый boot). Дефолт образа — 45с;
    # 18с заметно ускоряет возврат браузера после закрытия окна (крестиком),
    # оставаясь выше кратких исчезновений; старт защищает GRACE_BOOT (75с).
    neko_watchdog_miss: int = field(default_factory=lambda: _env_int(
        "HEDGEHOG_NEKO_WATCHDOG_MISS", 18))
    # 15 fps по умолчанию: удалённый браузер смотрят в основном с мобилы по
    # нестабильному каналу — 15 к/с заметно режут битрейт/CPU стрима без ущерба
    # для веб-форм (переопределяется HEDGEHOG_NEKO_SCREEN).
    neko_screen: str = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_NEKO_SCREEN", "1280x800@15"))
    # Публичный IP сервера — для NEKO_NAT1TO1 (ICE-кандидат WebRTC). В контейнере
    # bootstrap выставляет SERVER_IP; иначе neko сам заберёт через ipfetch.
    server_ip: str | None = field(default_factory=lambda: os.environ.get(
        "SERVER_IP") or None)

    server_version: str = "0.1.0"
    protocol_versions: tuple[int, ...] = (1,)
    # netwait (§netwait): сервер шлёт op_slow при долгой операции и принимает
    # op_abort; клиент включает индикатор/алерт/abort только при этой capability.
    # §client-caps: сервер умеет принимать client_hello/client_caps_update
    # (клиент объявляет свои возможности рендера, напр. формулы). Клиент шлёт
    # эти кадры ТОЛЬКО при наличии этого флага (иначе старый сервер → BAD_FRAME).
    capabilities: tuple[str, ...] = (
        "claude", "broker_shell", "picker", "netwait", "client_caps",
        "i18n", "multi_cli", "changes", "changes_edit")
    # `app_domain` (§25) объявляется в hello не отсюда, а по факту: когда
    # управление Caddy включено и его admin API ответил (wss/server.py).

    # §app_domain (§25). Admin API Caddy (контейнер hedgehog-caddy в сети Ёжика).
    # Пусто / off / none / 0 → Ёжик не обращается к Caddy вообще (None).
    caddy_admin_url: str | None = field(default_factory=_caddy_admin_from_env)
    # HEDGEHOG_CADDY_TAKEOVER=1 — явный выход из пассивного режима (§25.9 п. 15):
    # пока задана, экземпляр не уступает Caddy другому Ёжику.
    caddy_takeover: bool = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_CADDY_TAKEOVER", "").strip().lower() in ("1", "true", "yes", "on"))
    # Внутренний слушатель (ask для on-demand TLS): порт НЕ публикуется наружу,
    # достижим только из docker-сети. caddy_ask_url — как его видит Caddy.
    # Адрес привязки — НЕ host публичных портов: 0.0.0.0 только в контейнере
    # с собственной (bridge) сетью, иначе 127.0.0.1 (default_internal_host).
    internal_host: str = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_INTERNAL_HOST") or default_internal_host())
    internal_port: int = field(default_factory=lambda: _env_int(
        "HEDGEHOG_INTERNAL_PORT", 8768))
    caddy_ask_url: str = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_CADDY_ASK_URL") or "http://hedgehog:{}/caddy/ask".format(
            _env_int("HEDGEHOG_INTERNAL_PORT", 8768)))
    # Адрес docker-хоста, каким его видит Caddy (на нём порты приложений
    # 8000–8099). Пусто → шлюз по умолчанию контейнера, затем SERVER_IP.
    app_upstream_host: str | None = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_APP_UPSTREAM") or None)
    # Домен из установки (bootstrap): применяется как set_app_domain, если
    # домен ещё не задан.
    app_domain_env: str | None = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_APP_DOMAIN") or None)

    # screen_snapshot aggregation window, seconds (broker overflow pattern)
    snapshot_interval: float = 0.08
    # user has this long to answer permission_request / picker_request
    permission_timeout: float = 300.0
    # §ui S2-M2: интерактивное ask_ui-окно (игра/форма/мультишаг) юзер держит
    # ДОЛЬШЕ 300с permission_timeout — отдельный большой лимит; по нему ask_ui
    # graceful-таймаутит (не роняет тул), окно юзер закрывает сам.
    ui_timeout: float = 3600.0
    # user has this long to open the OAuth link and paste the code back (§13)
    auth_timeout: float = 600.0

    # §netwait: долгая сетевая операция (login-ссылка/обмен кодом/omni/apikey).
    # Нет ответа за op_slow_after → шлём клиенту op_slow («>10с, прервать?»),
    # операция продолжается; нет ответа за op_hard_timeout → сервер сам
    # прерывает и шлёт ошибку. Задел под пользовательские настройки.
    op_slow_after: float = 10.0
    op_hard_timeout: float = 30.0

    # Лог приложения-клиента (§14 client_log): накопительный файл, лимит.
    client_log_cap: int = 512 * 1024 * 1024  # 512 МБ

    # §push: СВЯЗКА релеев APNs (active-active, разные хостеры EU). Ёžik сам в
    # APNs не ходит — при агентском notify с оффлайн-клиентом просит релей(и)
    # отправить пуш; список = failover (push.send идёт по нему до первого,
    # кто отправил). Env HEDGEHOG_PUSH_RELAY — через запятую/пробел (список из
    # одного = обратная совместимость).
    push_relay_urls: tuple[str, ...] = field(default_factory=lambda: tuple(
        u.strip() for u in os.environ.get(
            "HEDGEHOG_PUSH_RELAY",
            "https://eupush.hedgehog.devolution.dev,"
            "https://eupush2.hedgehog.devolution.dev,"
            "https://eupush3.hedgehog.devolution.dev",
        ).replace(" ", ",").split(",") if u.strip()))
    push_enabled: bool = field(default_factory=lambda: os.environ.get(
        "HEDGEHOG_PUSH_ENABLED", "1").lower() in ("1", "true", "yes", "on"))

    @property
    def chats_dir(self) -> Path:
        return self.data_dir / "chats"

    @property
    def projects_root(self) -> Path:
        """«Домашняя» зона файл-браузера — родитель рабочих папок проектов.
        Если задан HEDGEHOG_DEFAULT_CWD (все чаты работают там) — это он;
        иначе изоляция: /data/chats. Внутри — «свои проекты», снаружи (но
        в пределах browse_root) клиент красит путь красным."""
        base = self.default_cwd or self.chats_dir
        return Path(base).resolve()

    @property
    def client_log_file(self) -> Path:
        return self.data_dir / "client.log"

    @property
    def push_keys_file(self) -> Path:
        """§push: notifyKey'и устройств (секреты отправки), полученные фреймом
        register_push. Нужны, чтобы пушить, когда клиент уже отключился."""
        return self.data_dir / "push_keys.json"

    @property
    def oauth_token_file(self) -> Path:
        """Долгоживущий OAuth-токен из auth-флоу (§13); подкладывается
        SDK-сессиям через env CLAUDE_CODE_OAUTH_TOKEN."""
        return self.data_dir / "oauth_token"

    def load_oauth_token(self) -> str | None:
        try:
            token = self.oauth_token_file.read_text().strip()
        except OSError:
            return None
        return token or None

    # --- альтернативная авторизация Claude (§altauth): API-ключ / OmniRoute ---
    # Выбранный способ и его секреты хранятся в data/auth.json. Активный режим
    # ЗАМЕНЯЕТ прошлый (запись перезаписывает файл целиком → «стирая прошлые
    # настройки»). Пустой/битый файл или mode=oauth → поведение как раньше
    # (подписка через OAuth-токен).
    @property
    def auth_config_file(self) -> Path:
        return self.data_dir / "auth.json"

    def load_auth_config(self) -> dict:
        """Конфиг альт-авторизации. {} если файла нет/битый (⇒ режим oauth)."""
        try:
            data = json.loads(self.auth_config_file.read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def save_auth_config(self, data: dict) -> None:
        """Записать выбранный способ (перезаписывая прошлый). chmod 600 — секрет."""
        ensure_secure_dir(self.data_dir)   # 0o700: внутри секреты
        tmp = self.auth_config_file.with_suffix(".json.tmp")
        write_secret_file(tmp, json.dumps(data, ensure_ascii=False))  # 0o600 без окна
        tmp.replace(self.auth_config_file)
        from .core.secrets_redact import invalidate   # ленивый импорт: без цикла
        invalidate()

    def clear_auth_config(self) -> None:
        """Сбросить альт-авторизацию (logout) → возврат к OAuth."""
        try:
            self.auth_config_file.unlink(missing_ok=True)
        except OSError:
            pass
        from .core.secrets_redact import invalidate
        invalidate()

    # --- §image: генерация картинок (per-server) -----------------------------
    # Настройки генератора картинок живут в data/image.json (по одному на сервер,
    # как auth.json). Секрет (api_key) → 0600. {} если файла нет/битый ⇒ тул
    # generate_image объявляет себя ненастроенным (агент его не зовёт).
    @property
    def image_config_file(self) -> Path:
        return self.data_dir / "image.json"

    def load_image_config(self) -> dict:
        """Конфиг генерации картинок. {} если файла нет/битый."""
        try:
            data = json.loads(self.image_config_file.read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def save_image_config(self, data: dict) -> None:
        """Записать конфиг картинок. chmod 600 — внутри api_key."""
        ensure_secure_dir(self.data_dir)   # 0o700: внутри секреты
        tmp = self.image_config_file.with_suffix(".json.tmp")
        write_secret_file(tmp, json.dumps(data, ensure_ascii=False))  # 0o600 без окна
        tmp.replace(self.image_config_file)

    def clear_image_config(self) -> None:
        """Выключить генерацию картинок (удалить image.json)."""
        try:
            self.image_config_file.unlink(missing_ok=True)
        except OSError:
            pass

    @property
    def token_file(self) -> Path:
        return self.data_dir / "auth_token"

    @property
    def auth_log_file(self) -> Path:
        """Стабильный лог неудачных авторизаций для fail2ban (§security).
        В контейнере виден с хоста через том /data."""
        return self.data_dir / "auth_failures.log"

    # §7 TLS: self-signed серт/ключ Ёжика (Ёжик — единый авторитет). Клиент
    # пинит SHA-256 отпечаток, провижининг — по bootstrap-SSH.
    @property
    def tls_dir(self) -> Path:
        return self.data_dir / "tls"

    @property
    def tls_cert_file(self) -> Path:
        return self.tls_dir / "cert.pem"

    @property
    def tls_key_file(self) -> Path:
        return self.tls_dir / "key.pem"

    def load_token(self) -> str:
        """Explicit env override, else persisted file, else generate+persist."""
        env_token = os.environ.get("HEDGEHOG_TOKEN")
        if env_token:
            return env_token
        if self.token_file.exists():
            token = self.token_file.read_text().strip()
            if token:
                return token
        token = secrets.token_urlsafe(32)
        ensure_secure_dir(self.data_dir)   # 0o700: внутри секреты
        write_secret_file(self.token_file, token + "\n")   # 0o600 без окна
        return token

    def rotate_token(self) -> str:
        """§tls-migration: выпустить НОВЫЙ bearer (старый инвалидируется).
        Зовётся при включении TLS — прежний токен ходил по plain ws и мог
        утечь. ВНИМАНИЕ: env HEDGEHOG_TOKEN перекрывает файл (load_token) —
        при деплое через env токен ротируется на стороне env, не здесь."""
        token = secrets.token_urlsafe(32)
        ensure_secure_dir(self.data_dir)   # 0o700: внутри секреты
        write_secret_file(self.token_file, token + "\n")   # 0o600 без окна
        return token
