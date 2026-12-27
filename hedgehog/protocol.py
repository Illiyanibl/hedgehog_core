"""WS-протокол v1 — pydantic-модели фреймов.

Source of truth: protocol/messages.md. Этот модуль — его дословный перевод
в код; любое расхождение чинится в сторону messages.md.

Входящие фреймы валидируются через `parse_client_frame` (typed union по
`type`), исходящие собираются через `make_frame`. Неизвестный `type` /
битый payload → BadFrame, отправитель получает error BAD_FRAME (§2, §9.4).
"""

from __future__ import annotations

import json
import time
from typing import Any, Literal

from pydantic import (BaseModel, ConfigDict, Field, StrictBool, StrictInt,
                      ValidationError, field_validator)

from .ids import new_ulid

PROTOCOL_V = 1


# ---------- коды ошибок (§8) ----------

class Err:
    AUTH_FAILED = "AUTH_FAILED"
    BAD_FRAME = "BAD_FRAME"
    CHAT_NOT_FOUND = "CHAT_NOT_FOUND"
    CHAT_BUSY = "CHAT_BUSY"
    PERMISSION_TIMEOUT = "PERMISSION_TIMEOUT"
    AGENT_CRASH = "AGENT_CRASH"
    AUTH_REQUIRED = "AUTH_REQUIRED"
    FILE_NOT_FOUND = "FILE_NOT_FOUND"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    RATE_LIMITED = "RATE_LIMITED"
    INTERNAL = "INTERNAL"
    # §netwait: операция сама превысила серверный hard-timeout / прервана клиентом.
    OP_TIMEOUT = "OP_TIMEOUT"
    OP_ABORTED = "OP_ABORTED"
    # §multi-cli (§18.9): неизвестный тип CLI / CLI не установлен на сервере.
    CLI_UNKNOWN = "CLI_UNKNOWN"
    CLI_UNAVAILABLE = "CLI_UNAVAILABLE"
    # §cli-pins: фоновая установка CLI (set_cli/create_chat на неустановленный) не удалась.
    CLI_INSTALL_FAILED = "CLI_INSTALL_FAILED"
    # §auth: способ входа не поддерживается этим CLI / недопустимый base_url.
    AUTH_METHOD_UNSUPPORTED = "AUTH_METHOD_UNSUPPORTED"
    BAD_BASE_URL = "BAD_BASE_URL"
    # §auth: способ входа сменили — текущий ход прерван (отправьте сообщение снова).
    AUTH_CHANGED = "AUTH_CHANGED"
    # §changes (§24): «Изменения» выключены / не отслеживаются для чата или хода /
    # ход вытеснен квотой, очищен или noContent / неизвестный ход или путь.
    CHANGES_DISABLED = "CHANGES_DISABLED"
    CHANGES_UNAVAILABLE = "CHANGES_UNAVAILABLE"
    HISTORY_GONE = "HISTORY_GONE"
    NOT_FOUND = "NOT_FOUND"
    # §changes этап 2 (§24.14): откат/правка текущей версии файла.
    CONFLICT = "CONFLICT"
    AGENT_BUSY = "AGENT_BUSY"
    NO_PREVIOUS = "NO_PREVIOUS"
    NOT_TEXT = "NOT_TEXT"
    UNSAFE_PATH = "UNSAFE_PATH"
    WRITE_FAILED = "WRITE_FAILED"
    # §app_domain (§25): ввод не проходит 25.4 / Caddy недоступен (реестр
    # сохранён) / имя занято другим портом (только инструментам агента).
    INVALID_DOMAIN = "INVALID_DOMAIN"
    CADDY_UNAVAILABLE = "CADDY_UNAVAILABLE"
    ROUTE_CONFLICT = "ROUTE_CONFLICT"
    # Caddy на этом сервере управляет другой Ёжик — экземпляр пассивен (25.9 п. 15).
    APP_DOMAIN_UNAVAILABLE = "APP_DOMAIN_UNAVAILABLE"


class BadFrame(Exception):
    """Невалидный входящий фрейм; message уходит клиенту в error BAD_FRAME."""


# ---------- payload-модели client→server (§3) ----------

class _Payload(BaseModel):
    # Forward-compat (§9.4): неизвестные поля игнорируем, не падаем.
    model_config = ConfigDict(extra="ignore")


class Attachment(_Payload):
    fileId: str
    mime: str
    name: str


class UserMsgPayload(_Payload):
    content: str
    attachments: list[Attachment] = Field(default_factory=list)
    # Метка отправителя для user_msg_echo (§4.15): "tg", "cli", "cron", ...
    sender: str | None = None
    # §draw: id view, чью сохранённую разметку подложить в промпт (скриншот +
    # координаты + HTML окна). None — обычное сообщение без рисунка.
    draw_view_id: str | None = None


class PermissionResponsePayload(_Payload):
    related: str
    decision: Literal["allow", "deny", "allow_always"]


class PickerResponsePayload(_Payload):
    related: str
    option_id: str


class UiResponsePayload(_Payload):
    """§ui: результат взаимодействия пользователя с интерактивным HTML-экраном
    (ask_ui). related — id ui_request; data — payload из hedgehog.submit(...)
    (обычно JSON-строка), уезжает агенту как результат инструмента."""
    related: str
    data: str = ""


class UiEventPayload(_Payload):
    """§ui async: событие из постоянного окна (hedgehog.notify) — инжектится
    агенту как ОБЫЧНОЕ сообщение (полноценный ход: чат/bash/docker/ui_update).
    data — что прислала страница."""
    data: str = ""


class UiReopenPayload(_Payload):
    """§views: переоткрыть сохранённое окно по id (детерминированный пушер —
    сервер повторно шлёт ui_request без хода агента)."""
    id: str = Field(min_length=1)


class UiForgetPayload(_Payload):
    """§views: удалить закрытое окно из истории чата."""
    id: str = Field(min_length=1)


class UiCallPayload(_Payload):
    """§handlers Ф-2: окно зовёт серверную ручку (hedgehog.call). name — имя
    из реестра ручек чата; args — JSON-аргументы СТРОКОЙ (raw); callId —
    корреляция ответа ui_call_result. Результат вернётся тем же callId."""
    name: str = Field(min_length=1)
    args: str = "{}"
    callId: str = Field(min_length=1)


# §draw: разметка поверх окна (рисунок пользователя → Claude).

class UiNewBlankPayload(_Payload):
    """§draw: пользователь нажал ＋ — создать пустое белое §views-окно (холст)."""
    # §i18n: пусто → сервер подставит «Blank canvas» на языке соединения.
    title: str = ""


class UiDrawApplyPayload(_Payload):
    """§draw: «Применить» — сохранить рисунок на view. figures — raw-JSON строка
    [[{x,y}, …], …] (одна фигура = одно движение). width/height — размер вью в
    CSS-px (для маппинга на HTML). image_id — fileId загруженного скриншота
    (снимок webview + рисунок), пусто — без картинки."""
    view_id: str = Field(min_length=1)
    width: float = 0
    height: float = 0
    figures: str = "[]"
    image_id: str = ""
    image_name: str = "drawing.png"


class UiDrawClearPayload(_Payload):
    """§draw: «Очистить/Стереть» — снять рисунок с view."""
    view_id: str = Field(min_length=1)


class PtyWritePayload(_Payload):
    data: str


class PtyResizePayload(_Payload):
    rows: int = Field(ge=1, le=500)
    cols: int = Field(ge=1, le=1000)


class EmptyPayload(_Payload):
    pass


class CreateChatPayload(_Payload):
    name: str
    addressee: Literal["claude", "broker_shell"]
    # §cli-types: тип CLI-агента для agent-чатов (addressee="claude").
    # Дефолт "claude"; задел под codex и др. Игнорируется для broker_shell.
    # Неизвестный тип сервер клампит к дефолту (см. create_chat).
    cliType: str = Field(default="claude", max_length=40)
    cwd: str | None = None
    # §3.7 (non-breaking): MCP по именам из реестра + пресет прав.
    mcp: list[str] = Field(default_factory=list)
    permission_mode: Literal[
        "default", "acceptEdits", "bypassPermissions"] = "default"
    # §3.7 log_kb: размер транскрипта чата в КиБ. None → серверный дефолт
    # (TRANSCRIPT_DEFAULT_BYTES), 0 → транскрипт не пишется вовсе.
    log_kb: int | None = Field(default=None, ge=0)


class SetModePayload(_Payload):
    permission_mode: Literal["default", "acceptEdits", "bypassPermissions"]


class SetCliPayload(_Payload):
    """§multi-cli (§18.5): сделать активным другой CLI в чате. Контекст между
    CLI не переносится; сессия нового CLI поднимается на следующем user_msg."""
    cliType: str = Field(min_length=1, max_length=40)


class SetModelPayload(_Payload):
    # §models: выбор модели чата. Пустая строка → сброс к дефолту CLI.
    # Значение — алиас (sonnet/opus/…) или полный id; не валидируем против
    # списка (CLI сам принимает и алиасы, и полные имена).
    model: str = Field(default="", max_length=200)
    # §20: уровень рассуждения (Codex: low…ultra из models_list.efforts) для
    # активного CLI чата; None — не менять, "" — сбросить к умолчанию модели.
    effort: str | None = Field(default=None, max_length=20)


class ListModelsPayload(_Payload):
    # §cli-types: запрос списка моделей для конкретного типа CLI. Дефолт
    # "claude" (старый клиент без поля). Сервер отдаёт кэш этого типа.
    cliType: str = Field(default="claude", max_length=40)


class ScheduleMessagePayload(_Payload):
    # §defer: отложить сообщение до сброса лимита. fireAt — целевой unix-ts
    # (сервер клампит now+1…now+7д). Вложения — как у user_msg (fileId).
    text: str = Field(default="", max_length=100_000)
    attachments: list[Attachment] = Field(default_factory=list)
    fireAt: float


class CancelScheduledPayload(_Payload):
    # §defer: отменить отложенное сообщение по id задания (крестик до отправки).
    jobId: str = Field(min_length=1, max_length=64)


class InstallSkillPayload(_Payload):
    # §skills v2: ссылка на git-репозиторий (github). default_for_new —
    # сразу пометить группу «по умолчанию для новых чатов».
    url: str = Field(min_length=1)
    default_for_new: bool = False


class SetSkillGroupPayload(_Payload):
    # Групповое вкл/выкл источника в ТЕКУЩЕМ чате (все скиллы группы вместе).
    source: str = Field(min_length=1)
    enabled: bool


class SetSkillDefaultPayload(_Payload):
    # Флаг «по умолчанию для новых чатов» у источника (глобально).
    source: str = Field(min_length=1)
    default_for_new: bool


class GetLogPayload(_Payload):
    tail: int = 50


class AuthCodePayload(_Payload):
    code: str = Field(min_length=1)
    # §multi-cli (§18.7): чей это вход; без поля — claude (как до фичи).
    cliType: str = Field(default="claude", max_length=40)


class CliTypePayload(_Payload):
    """§multi-cli (§18.7): auth_start / logout / get_limits с необязательным
    cliType. Старые клиенты шлют пустой payload → claude/активный CLI чата."""
    cliType: str | None = Field(default=None, max_length=40)


class OpAbortPayload(_Payload):
    """§netwait: «заверши операцию». opId — id инициирующего клиентского
    фрейма (login/omni/apikey), который ранее прислал op_slow."""
    opId: str = Field(min_length=1)


class AuthApiKeyPayload(_Payload):
    """§altauth: авторизация прямым API-ключом (заголовок x-api-key).
    base_url — опционально (кастомный Anthropic-совместимый endpoint;
    None → api.anthropic.com)."""
    api_key: str = Field(min_length=1, max_length=4096)
    base_url: str | None = Field(default=None, max_length=500)
    # §auth: чей это ключ; без поля — claude (как до фичи)
    cliType: str = Field(default="claude", max_length=40)


class OmniModel(_Payload):
    """§omni: выбранная пользователем модель шлюза. id — полный id шлюза
    (`cc/claude-opus-4-8`); name — человеческое имя (≤15, клампим защитно —
    основной лимит на клиенте)."""
    id: str = Field(min_length=1, max_length=200)
    name: str = Field(default="", max_length=64)


class AuthOmniRoutePayload(_Payload):
    """§altauth/§omni: авторизация через шлюз (OmniRoute и т.п.).

    Новый вид (шаг 1): ключ + base_url + `models` (выбранные + имена) + `active_id`
    (активная) + `small_fast_id` (быстрая для фоновых задач). Без допущений про
    Anthropic — модели любые.

    Легаси-вид (совместимость): `opus_model/sonnet_model/haiku_model` + `default_tier`
    → мигрируется в новый (см. _activate_omniroute / build_auth_env)."""
    api_key: str = Field(min_length=1)
    base_url: str = Field(min_length=1)
    # новый вид
    models: list[OmniModel] = Field(default_factory=list, max_length=200)
    active_id: str = Field(default="", max_length=200)
    small_fast_id: str = Field(default="", max_length=200)
    # легаси-вид (опционально — старый клиент)
    opus_model: str = ""
    sonnet_model: str = ""
    haiku_model: str = ""
    default_tier: str = "haiku"


class AuthTokenPayload(_Payload):
    """§auth: готовый долгоживущий токен подписки (Claude: вывод `claude setup-token`,
    sk-ant-oat…) — вставляется вместо ссылки+кода."""
    cliType: str = Field(default="claude", max_length=40)
    token: str = Field(min_length=20, max_length=4096)


class AuthGatewayPayload(_Payload):
    """§auth: шлюз/свой endpoint для любого CLI (обобщение §omni): ключ + base_url
    + выбранные модели. Для Claude — то же, что auth_omniroute."""
    cliType: str = Field(default="claude", max_length=40)
    api_key: str = Field(min_length=1, max_length=4096)
    base_url: str = Field(min_length=1, max_length=500)
    models: list[OmniModel] = Field(default_factory=list, max_length=200)
    active_id: str = Field(default="", max_length=200)
    small_fast_id: str = Field(default="", max_length=200)
    api_backend: str = Field(default="", max_length=40)


class OmniRouteProbeModelsPayload(_Payload):
    """§omni шаг 1: запросить каталог моделей у шлюза (GET {base}/v1/models).
    base_url/api_key ОПЦИОНАЛЬНЫ: если пусто и omniroute уже активен — сервер
    берёт их из auth.json (редактирование списка без повторного ввода ключа).
    cliType — задел под несколько CLI (сейчас claude)."""
    base_url: str = Field(default="", max_length=500)
    api_key: str = Field(default="", max_length=500)
    cliType: str = Field(default="claude", max_length=40)


class OmniRouteSetKeyPayload(_Payload):
    """§omni: сменить ТОЛЬКО ключ активного omniroute-подключения (юзер выпустил
    новый). Модели/active/small_fast/base_url сохраняются, без ре-onboarding'а."""
    api_key: str = Field(min_length=1, max_length=500)


class OmniRouteSetModelsPayload(_Payload):
    """§omni шаг 1: сохранить выбор моделей (без лимита — тир режет клиент на
    шаге 2). Переиспользует api_key/base_url из активного auth-конфига."""
    cliType: str = Field(default="claude", max_length=40)
    models: list[OmniModel] = Field(default_factory=list, max_length=200)
    active_id: str = Field(min_length=1, max_length=200)
    small_fast_id: str = Field(min_length=1, max_length=200)


class ClientLogPayload(_Payload):
    # §14: строка(и) лога приложения. Ограничим размер одного кадра.
    text: str = Field(max_length=64 * 1024)


class DeleteChatPayload(_Payload):
    # §3.8: снести и рабочую папку чата (cwd), не только data/chats/<id>.
    delete_cwd: bool = False


class RenameChatPayload(_Payload):
    name: str = Field(min_length=1, max_length=200)


class AckPayload(_Payload):
    last_seen_id: str


class ResumePayload(_Payload):
    last_seen_id: str | None = None


# §mcp: управление MCP-серверами чата. Реестр (data/mcp.json) хранит секреты
# и в протокол НЕ отдаётся — клиент видит только имя+тип (list_mcp).
class AddMcpPayload(_Payload):
    # Добавить MCP-сервер в реестр и включить его в ТЕКУЩЕМ чате.
    name: str = Field(min_length=1, max_length=64)
    transport: Literal["http", "sse", "stdio"] = "http"
    url: str | None = None            # http/sse
    command: str | None = None        # stdio
    args: list[str] = Field(default_factory=list)
    # Опциональный заголовок авторизации (http/sse), напр. Authorization: Bearer …
    header_name: str | None = None
    header_value: str | None = None


class SetMcpEnabledPayload(_Payload):
    # Вкл/выкл MCP-сервер в ТЕКУЩЕМ чате (правит meta.mcp + рестарт агента).
    name: str = Field(min_length=1)
    enabled: bool


class RemoveMcpPayload(_Payload):
    # Удалить MCP-сервер из реестра (и из meta.mcp текущего чата).
    name: str = Field(min_length=1)


class RegisterPushPayload(_Payload):
    """§push: клиент сообщает свой notifyKey (секрет ОТПРАВКИ) — Ёžik запоминает
    его и при агентском notify с ОФФЛАЙН-устройством просит релей push.hedgehog.devolution.dev
    отправить APNs-пуш. accountId (секрет регистрации) сюда НЕ передаётся.

    deviceId — несекретный стабильный id устройства (per-install UUID): по нему
    маршрутизируем per-device (один аккаунт = несколько устройств; онлайн получат
    напрямую по WS, оффлайн — пушем). Опционален (старый клиент — без него)."""
    notifyKey: str = Field(min_length=1, max_length=200)
    deviceId: str = Field(default="", max_length=200,
                          pattern=r"^[A-Za-z0-9._-]*$")
    # §i18n: язык устройства — на нём серверные уведомления уходят оффлайн-пушем
    # (на лету обновляется set_language). Без поля — язык текущего соединения.
    lang: str | None = Field(default=None, max_length=35)


class ClientCapsPayload(_Payload):
    """§client-caps: клиент объявляет свои возможности отображения (что умеет
    рендерить), чтобы агент подстраивал вывод. Пилот: формулы.
      `math`    — типографский рендер LaTeX ($…$, $$…$$) в пузыре.
      `webview` — умеет рисовать окна ui_request (ui_open).
    Шлётся в `client_hello` (сразу после hello, один раз на соединение) и в
    `client_caps_update` (при смене пользовательской настройки, на лету).
    Полный список (не дельта). Неизвестные строки сервер игнорирует."""
    clientCapabilities: list[str] = Field(default_factory=list, max_length=32)
    # §i18n (§19): язык интерфейса клиента (BCP-47-подобный тег) — только в
    # client_hello; на лету язык меняется фреймом set_language. Сервер
    # нормализует (i18n.normalize_lang); не пришёл/не поддержан → en.
    lang: str | None = Field(default=None, max_length=35)


class SetLanguagePayload(_Payload):
    """§i18n (§19): клиент сменил язык интерфейса — сервер локализует под него
    последующие пользовательские сообщения этого соединения."""
    lang: str = Field(min_length=1, max_length=35)


class NekoOpenViewPayload(_Payload):
    """§17: открыть новую вкладку/окно браузера neko (playwright-mcp
    browser_tabs:new). url пустой → пустая вкладка. Схему валидирует хендлер
    (только http/https — не пускаем file:// в общий браузер)."""
    url: str = Field(default="", max_length=2000)


# ---------- §changes (§24): изменения файлов за ход ----------

_ULID = r"^[0-9A-HJKMNP-TV-Z]{26}$"


class SetChangesConfigPayload(_Payload):
    """§24.5: настройки «Изменений» уровня сервера; вне диапазона → BAD_FRAME."""
    enabled: StrictBool | None = None
    maxTurns: StrictInt | None = Field(default=None, ge=1, le=20)
    maxMB: StrictInt | None = Field(default=None, ge=1, le=25)


class ClearChangesPayload(_Payload):
    """§24.11: без chatId — история всех чатов."""
    chatId: str | None = Field(default=None, pattern=r"^[A-Za-z0-9]{1,64}$")


class ListChangesPayload(_Payload):
    before: str | None = Field(default=None, pattern=_ULID)
    limit: StrictInt = Field(default=20, ge=1, le=20)


def _check_change_path(v: str) -> str:
    """§24.10: путь — относительный, без NUL и компонентов '..'."""
    if (not v or len(v) > 4096 or "\0" in v or v.startswith("/")
            or any(part == ".." for part in v.split("/"))):
        raise ValueError("bad path")
    return v


# ---------- §app_domain (§25): домен веб-приложений ----------

class GetAppDomainPayload(_Payload):
    """§25.3: recheck — перепроверить сейчас (сервер ограничивает частоту)."""
    recheck: StrictBool = False


class SetAppDomainPayload(_Payload):
    """§25.3: domain обязателен; null — снять домен. Правила 25.4 проверяет
    сервис (нарушение → INVALID_DOMAIN, а не BAD_FRAME)."""
    domain: str | None = Field(max_length=2048)


class DeleteAppRoutePayload(_Payload):
    routeId: str = Field(min_length=1, max_length=64)


class GetFileDiffPayload(_Payload):
    turnId: str = Field(pattern=_ULID)
    path: str

    _path = field_validator("path")(_check_change_path)


class GetFileVersionPayload(GetFileDiffPayload):
    side: Literal["before", "after"]


class GetFileStatePayload(_Payload):
    """§24.14: текущее состояние файла (путь — из списка любого хранимого хода)."""
    path: str

    _path = field_validator("path")(_check_change_path)


class RestorePreviousPayload(GetFileStatePayload):
    """§24.14: сделать предыдущую версию текущей."""
    expectRev: str = Field(min_length=1, max_length=64)
    force: StrictBool = False


class SaveCurrentPayload(RestorePreviousPayload):
    """§24.14: записать content текущей версией. Размер (≤ 256 КБ UTF-8)
    проверяет сервис — FILE_TOO_LARGE, не BAD_FRAME; содержимое не логируется."""
    content: str


# type → (payload-модель, нужен ли chatId в обёртке)
CLIENT_FRAME_TYPES: dict[str, tuple[type[_Payload], bool]] = {
    "user_msg": (UserMsgPayload, True),
    "permission_response": (PermissionResponsePayload, True),
    "picker_response": (PickerResponsePayload, True),
    "ui_response": (UiResponsePayload, True),
    "ui_event": (UiEventPayload, True),
    # §views: реестр GUI-окон — список/переоткрытие/удаление (per-chat)
    "ui_list": (EmptyPayload, True),
    "ui_reopen": (UiReopenPayload, True),
    "ui_forget": (UiForgetPayload, True),
    # §views: пользователь закрыл ПОСТОЯННОЕ окно с телефона (крестик) —
    # сервер архивирует текущее в историю (per-chat).
    "ui_closed": (EmptyPayload, True),
    # §handlers Ф-2: окно зовёт серверную ручку (детерминированно, без агента)
    "ui_call": (UiCallPayload, True),
    # §draw: разметка поверх окна (пустой холст / сохранить / очистить)
    "ui_new_blank": (UiNewBlankPayload, True),
    "ui_draw_apply": (UiDrawApplyPayload, True),
    "ui_draw_clear": (UiDrawClearPayload, True),
    "pty_write": (PtyWritePayload, True),
    "pty_resize": (PtyResizePayload, True),
    "subscribe_chat": (EmptyPayload, True),
    "unsubscribe_chat": (EmptyPayload, True),
    "create_chat": (CreateChatPayload, False),
    "set_mode": (SetModePayload, True),
    "set_model": (SetModelPayload, True),
    "set_cli": (SetCliPayload, True),
    "list_models": (ListModelsPayload, False),
    "schedule_message": (ScheduleMessagePayload, True),
    "cancel_scheduled": (CancelScheduledPayload, True),
    "list_scheduled": (EmptyPayload, True),
    "list_skills": (EmptyPayload, True),
    "install_skill": (InstallSkillPayload, False),
    "set_skill_group": (SetSkillGroupPayload, True),
    "set_skill_default": (SetSkillDefaultPayload, False),
    "get_log": (GetLogPayload, True),
    "get_status": (EmptyPayload, True),
    "delete_chat": (DeleteChatPayload, True),
    "rename_chat": (RenameChatPayload, True),
    "list_chats": (EmptyPayload, False),
    "ack": (AckPayload, True),
    "resume": (ResumePayload, True),
    "ping": (EmptyPayload, False),
    # §13: авторизация Claude на сервере (глобальные, без chatId)
    "auth_start": (CliTypePayload, False),
    "auth_code": (AuthCodePayload, False),
    "auth_apikey": (AuthApiKeyPayload, False),
    "auth_omniroute": (AuthOmniRoutePayload, False),
    "auth_gateway": (AuthGatewayPayload, False),
    "auth_token": (AuthTokenPayload, False),
    # §omni: каталог моделей шлюза (шаг 1) + сохранение выбора (шаг 1)
    "omniroute_probe_models": (OmniRouteProbeModelsPayload, False),
    "omniroute_set_models": (OmniRouteSetModelsPayload, False),
    "omniroute_set_key": (OmniRouteSetKeyPayload, False),
    # §netwait: прервать долгую операцию (глобальный, без chatId)
    "op_abort": (OpAbortPayload, False),
    "logout": (CliTypePayload, False),
    # §14: лог приложения-клиента (глобальный, без chatId)
    "client_log": (ClientLogPayload, False),
    # §push: клиент сообщает notifyKey для APNs-пушей (глобальный, без chatId)
    "register_push": (RegisterPushPayload, False),
    # §client-caps: клиент объявляет возможности рендера (connect + на лету;
    # глобальные, без chatId). Общий payload для обоих.
    "client_hello": (ClientCapsPayload, False),
    "client_caps_update": (ClientCapsPayload, False),
    # §i18n: смена языка клиента на лету (глобальный, без chatId)
    "set_language": (SetLanguagePayload, False),
    # §15: самообновление Ёжика (git pull + рестарт; глобальный, без chatId)
    "update_self": (EmptyPayload, False),
    # §17: Neko-браузер (провижининг/статус/снос; глобальные, без chatId)
    "install_neko": (EmptyPayload, False),
    "get_neko": (EmptyPayload, False),
    "remove_neko": (EmptyPayload, False),
    "neko_open_view": (NekoOpenViewPayload, False),  # новая вкладка/окно браузера
    # §mcp: перезапуск агента чата + управление MCP-серверами (per-chat)
    "restart_agent": (EmptyPayload, True),
    # §clear: сброс контекста чата — забыть session_id CLI (свежая сессия на
    # следующем user_msg). Управляющий фрейм, минует модель/фильтр.
    "clear_session": (EmptyPayload, True),
    "list_mcp": (EmptyPayload, True),
    "add_mcp": (AddMcpPayload, True),
    "set_mcp_enabled": (SetMcpEnabledPayload, True),
    "remove_mcp": (RemoveMcpPayload, True),
    # §limits: лимиты подписки (5ч/недельное окна). per-chat — ответ приходит
    # в активный чат карточкой.
    "get_limits": (CliTypePayload, True),
    # §changes (§24): настройки/очистка — глобальные; список/diff/версия — per-chat
    # §app_domain (§25): домен веб-приложений и их маршруты — глобальные
    "get_app_domain": (GetAppDomainPayload, False),
    "set_app_domain": (SetAppDomainPayload, False),
    "list_app_routes": (EmptyPayload, False),
    "delete_app_route": (DeleteAppRoutePayload, False),
    "get_changes_config": (EmptyPayload, False),
    "set_changes_config": (SetChangesConfigPayload, False),
    "clear_changes": (ClearChangesPayload, False),
    "list_changes": (ListChangesPayload, True),
    "get_file_diff": (GetFileDiffPayload, True),
    "get_file_version": (GetFileVersionPayload, True),
    # §changes этап 2 (§24.14): откат и правка текущей версии файла
    "get_file_state": (GetFileStatePayload, True),
    "restore_previous": (RestorePreviousPayload, True),
    "save_current": (SaveCurrentPayload, True),
}


class ClientFrame(BaseModel):
    """Распарсенный и провалидированный входящий фрейм."""
    model_config = ConfigDict(extra="ignore")

    v: int
    id: str
    ts: float
    chatId: str | None = None
    type: str
    payload: Any  # конкретная модель из CLIENT_FRAME_TYPES


def parse_client_frame(raw: str | bytes) -> ClientFrame:
    """JSON → ClientFrame с типизированным payload. Кидает BadFrame."""
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as e:
        raise BadFrame(f"invalid JSON: {e}") from e
    if not isinstance(obj, dict):
        raise BadFrame("frame must be a JSON object")

    # Версию проверяем ПЕРВОЙ: на несовместимой версии набор/семантика типов
    # может отличаться, и «unknown type» ввёл бы в заблуждение — правильный
    # диагноз «unsupported protocol version».
    if obj.get("v") != PROTOCOL_V:
        raise BadFrame(f"unsupported protocol version: {obj.get('v')!r}")

    ftype = obj.get("type")
    if not isinstance(ftype, str) or ftype not in CLIENT_FRAME_TYPES:
        raise BadFrame(f"unknown type: {ftype!r}")

    payload_model, needs_chat = CLIENT_FRAME_TYPES[ftype]
    try:
        frame = ClientFrame.model_validate(obj)
        frame.payload = payload_model.model_validate(obj.get("payload") or {})
    except ValidationError as e:
        # НЕ включаем input_value/url в сообщение: у auth_apikey/auth_omniroute/
        # register_push там лежит секрет (api_key/notifyKey), а сообщение эхом
        # уходит клиенту и в лог. Оставляем только loc+type невалидных полей.
        detail = "; ".join(
            f"{'.'.join(str(x) for x in er.get('loc', ())) or '?'}: "
            f"{er.get('type', '?')}"
            for er in e.errors(include_input=False, include_url=False))
        raise BadFrame(
            f"payload validation failed for {ftype}: {detail}") from e

    if needs_chat and not frame.chatId:
        raise BadFrame(f"{ftype} requires chatId")
    return frame


# ---------- сборка исходящих фреймов server→client (§4) ----------

def make_frame(ftype: str, payload: dict, chat_id: str | None = None) -> dict:
    """Готовый к json.dumps фрейм с обёрткой v/id/ts."""
    frame: dict[str, Any] = {
        "v": PROTOCOL_V,
        "id": new_ulid(),
        "ts": time.time(),
        "type": ftype,
        "payload": payload,
    }
    if chat_id is not None:
        frame["chatId"] = chat_id
    return frame


def make_error(code: str, message: str, chat_id: str | None = None,
               related: str | None = None) -> dict:
    payload: dict[str, Any] = {"code": code, "message": message}
    if related is not None:
        payload["related"] = related
    return make_frame("error", payload, chat_id)


def dumps(frame: dict) -> str:
    return json.dumps(frame, ensure_ascii=False, separators=(",", ":"))
