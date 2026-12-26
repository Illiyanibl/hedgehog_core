"""Hub — шина событий между core-сессиями и WS-соединениями.

Жизненный цикл события server→client (§5.1): сессия зовёт publish() →
append в pending.jsonl → отправка во все подписанные соединения. Если
подписчиков нет, событие просто остаётся в журнале и уедет при resume.

Соединение регистрирует send-callback; подписки — множество chatId на
соединение (§3.6: без подписки события чата по этому соединению не идут,
но в журнал пишутся).
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable

import structlog

from .. import i18n
from ..core import secrets_redact
from ..protocol import make_frame
from ..store.chats import ChatStore

log = structlog.get_logger("hub")

SendFn = Callable[[dict], Awaitable[None]]
CloseFn = Callable[[], Awaitable[None]]


class Hub:
    def __init__(self, store: ChatStore):
        self._store = store
        # conn_id → (send, множество подписанных chatId)
        self._conns: dict[int, tuple[SendFn, set[str]]] = {}
        # conn_id → deviceId (§push: несекретный id устройства, для per-device
        # маршрутизации пуша). Отдельный dict, чтобы не менять кортеж _conns.
        self._conn_device: dict[int, str] = {}
        # §client-caps: conn_id → объявленные возможности рендера (client_hello /
        # client_caps_update). Отдельный dict (кортеж _conns не трогаем).
        self._conn_caps: dict[int, frozenset[str]] = {}
        # §i18n: conn_id → язык клиента (client_hello.lang / set_language).
        # Нет записи → DEFAULT_LANG (en). Локализация — в _safe_send.
        self._conn_lang: dict[int, str] = {}
        # conn_id → close (закрыть WS): backpressure-таймаут не только снимает
        # соединение из шины, но и закрывает сокет — иначе ожившее после столла
        # соединение осталось бы «живым, но глухим» (мы на него не шлём).
        self._conn_close: dict[int, CloseFn] = {}
        self._close_tasks: set[asyncio.Task] = set()   # держим ссылки на fire-and-forget
        self._next_conn_id = 1
        # §publish hot-path: журнальные записи (append pending/transcript, вкл.
        # _shed_pending — перезапись до 100МБ) выносим в поток, чтобы диск-I/O не
        # держал общий event loop. Но порядок записей в ОДИН чат должен
        # сохраняться (resume реплеит по порядку), а в чат параллельно пишут
        # воркер сессии и серверные хендлеры → сериализуем per-chat. asyncio.Lock
        # FIFO + отсутствие await между make_frame и acquire → файл в ULID-порядке.
        self._write_locks: dict[str, asyncio.Lock] = {}

    # ---------- соединения ----------

    def register(self, send: SendFn, close: CloseFn | None = None) -> int:
        conn_id = self._next_conn_id
        self._next_conn_id += 1
        self._conns[conn_id] = (send, set())
        if close is not None:
            self._conn_close[conn_id] = close
        log.info("conn.register", conn_id=conn_id, total=len(self._conns))
        return conn_id

    def unregister(self, conn_id: int):
        self._conns.pop(conn_id, None)
        self._conn_device.pop(conn_id, None)
        self._conn_close.pop(conn_id, None)
        self._conn_caps.pop(conn_id, None)
        self._conn_lang.pop(conn_id, None)
        log.info("conn.unregister", conn_id=conn_id, total=len(self._conns))

    def set_device(self, conn_id: int, device_id: str):
        """§push: привязать deviceId к соединению (из фрейма register_push)."""
        if conn_id in self._conns and device_id:
            self._conn_device[conn_id] = device_id

    # ---------- §client-caps: возможности рендера клиента ----------

    def set_conn_caps(self, conn_id: int, caps) -> None:
        """Запомнить возможности рендера соединения (client_hello/_update)."""
        if conn_id in self._conns:
            self._conn_caps[conn_id] = frozenset(caps)

    # ---------- §i18n: язык клиента ----------

    def set_conn_lang(self, conn_id: int, lang: str) -> None:
        """Запомнить (уже нормализованный) язык соединения."""
        if conn_id in self._conns:
            self._conn_lang[conn_id] = lang

    def conn_lang(self, conn_id: int) -> str:
        return self._conn_lang.get(conn_id, i18n.DEFAULT_LANG)

    def conn_lang_explicit(self, conn_id: int) -> str | None:
        """Язык, который клиент реально прислал (None — не присылал)."""
        return self._conn_lang.get(conn_id)

    def conn_device(self, conn_id: int) -> str | None:
        return self._conn_device.get(conn_id)

    def conn_has_cap(self, conn_id: int, cap: str) -> bool:
        """§multi-cli гейт: объявило ли соединение возможность cap."""
        return cap in self._conn_caps.get(conn_id, frozenset())

    def any_conn_has_cap(self, cap: str) -> bool:
        return any(cap in c for c in self._conn_caps.values())

    def conn_subs(self, conn_id: int) -> set[str]:
        """Чаты, на которые подписано соединение (для пересчёта при caps-апдейте)."""
        entry = self._conns.get(conn_id)
        return set(entry[1]) if entry else set()

    def caps_for_chat(self, chat_id: str) -> frozenset[str]:
        """Эффективный набор = UNION возможностей всех соединений, подписанных на
        этот чат (Fable: union безопаснее «инициатора» — нет флаппинга; на
        неумеющем клиенте вывод деградирует, не ломается). Пусто → вызывающий
        (сессия) держит sticky последний непустой."""
        out: set[str] = set()
        for cid, (_, subs) in self._conns.items():
            if chat_id in subs:
                out |= self._conn_caps.get(cid, frozenset())
        return frozenset(out)

    def subscribe(self, conn_id: int, chat_id: str):
        if conn_id in self._conns:
            self._conns[conn_id][1].add(chat_id)

    def unsubscribe(self, conn_id: int, chat_id: str):
        if conn_id in self._conns:
            self._conns[conn_id][1].discard(chat_id)

    def devices_subscribed(self, chat_id: str) -> set[str]:
        """§push: deviceId устройств с живым соединением, ПОДПИСАННЫМ на этот чат
        (т.е. получат событие напрямую по WS). Соединения без известного deviceId
        не попадают — им пуш не адресуется (у них нет notifyKey в реестре)."""
        out: set[str] = set()
        for conn_id, (_, subs) in self._conns.items():
            if chat_id in subs:
                dev = self._conn_device.get(conn_id)
                if dev:
                    out.add(dev)
        return out

    # ---------- публикация ----------

    # Типы, которые НЕ пишем в постоянный транскрипт: снапшоты экрана
    # перерисовываются десятки раз/сек — это шум для наблюдения задним числом
    # (у shell-чатов уже есть plain-text transcript.log от HistoryWriter).
    _TRANSCRIPT_SKIP = {"screen_snapshot"}
    # S5-H2: screen_snapshot НЕ кладём в pending. Shell гонит до ~12 снапшотов/с;
    # оффлайн-клиент раздул бы pending.jsonl (~90 МБ/час) до hard-cap, после чего
    # каждый append делает shed ~100 МБ синхронно в event loop, а resume реплеит
    # тысячи устаревших кадров. Клиенту нужен только ПОСЛЕДНИЙ экран: живому — по
    # fanout ниже; реконнектнувшемуся сервер шлёт текущий снапшот при subscribe
    # (wss subscribe_chat). transcript и так пропускает snapshot.
    _PENDING_SKIP = {"screen_snapshot"}

    def _write_lock(self, chat_id: str) -> asyncio.Lock:
        lock = self._write_locks.get(chat_id)
        if lock is None:
            lock = asyncio.Lock()
            self._write_locks[chat_id] = lock
        return lock

    def _journal(self, chat_id: str, ftype: str, frame: dict) -> None:
        """Синхронные журнальные записи — исполняются в фоновом потоке (to_thread).
        Порядок per-chat гарантирует lock вызывающего; append в РАЗНЫЕ chat-файлы
        тред-безопасен (отдельные файлы, без общего изменяемого состояния)."""
        if ftype not in self._PENDING_SKIP:
            try:
                self._store.append_pending(chat_id, frame)
            except OSError as e:
                # Чат могли удалить под ногами — событие только в сокеты.
                log.warning("journal.append_failed", chat_id=chat_id, err=str(e))
        if ftype not in self._TRANSCRIPT_SKIP:
            self._store.append_transcript(chat_id, frame)

    async def publish(self, chat_id: str, ftype: str, payload: dict[str, Any],
                      journal: bool = True,
                      require_cap: str | None = None) -> dict:
        """Событие чата: журнал + постоянный транскрипт + рассылка подписчикам.

        require_cap (§multi-cli): фрейм журналится для всех, но по живым
        сокетам идёт только соединениям с этой возможностью (остальные получат
        его на resume — тоже с фильтром, см. сервер)."""
        # §i18n: Msg → английский текст + <f>_key/<f>_args — ключ переживает
        # запись в журнал (локализуется под язык соединения при отправке/resume).
        frame = make_frame(
            ftype, secrets_redact.redact_payload(i18n.expand_msgs(payload)), chat_id)
        # Фреймы, пропускаемые ОБОИМИ журналами (snapshot, ~12/с в shell-чате),
        # не берут lock и не прыгают в поток — у них нет претензии на порядок
        # файлов, иначе они копились бы за идущим _shed_pending (до ~100МБ).
        if journal and (ftype not in self._PENDING_SKIP
                        or ftype not in self._TRANSCRIPT_SKIP):
            # Сериализуем журнал чата и выносим его в поток: _shed_pending и
            # обычный append больше не держат общий loop; порядок — под per-chat
            # lock. fanout — ПОСЛЕ (инвариант §5.1 «журнал до отправки»).
            async with self._write_lock(chat_id):
                await asyncio.to_thread(self._journal, chat_id, ftype, frame)
        delivered = await self._fanout(chat_id, frame, require_cap)
        # §obs: кадр сгенерён, но подписчиков нет → лёг только в журнал (уедет
        # на resume). Рост таких строк = очередь копится (клиент отвалился/в фоне).
        if journal and delivered == 0 and ftype not in self._TRANSCRIPT_SKIP:
            log.info("publish.journaled_only", chat_id=chat_id, type=ftype,
                     id=frame.get("id", "")[-6:])
        return frame

    async def ack(self, chat_id: str, last_seen_id: str) -> None:
        """§5.1 шаг 6: подрезать pending. ПОД ТЕМ ЖЕ per-chat lock, что и журнал:
        иначе ack-rewrite (read → tmp+replace = НОВЫЙ inode) гонялся бы с append в
        потоке (open("a") держит СТАРЫЙ inode) → добавленная строка ушла бы в
        осиротевший inode и пропала для оффлайн-устройства. Сам rewrite (до ~100МБ)
        — тот же класс loop-блокирующего I/O, тоже в поток."""
        async with self._write_lock(chat_id):
            await asyncio.to_thread(self._store.ack, chat_id, last_seen_id)

    # M(backpressure): медленный/зависший подписчик (полный TCP-буфер, ушёл в
    # фон без чтения) не должен держать publish и блокировать доставку остальным.
    # Каждый send ограничен таймаутом; по нему соединение снимается (его
    # handler-loop доснимет себя сам). Fanout идёт КОНКУРЕНТНО, чтобы один
    # тормозящий сокет не сериализовал доставку всем прочим.
    _SEND_TIMEOUT = 15.0

    def has_conn(self, conn_id: int) -> bool:
        """Соединение ещё зарегистрировано (не закрыто)."""
        return conn_id in self._conns

    @staticmethod
    def _redact_frame(frame: dict) -> dict:
        """§auth: редакция секретов в глобальных кадрах (у publish — своя, до
        журнала). Копия; оригинал не меняется."""
        payload = frame.get("payload")
        if not isinstance(payload, dict):
            return frame
        return {**frame, "payload": secrets_redact.redact_payload(payload)}

    async def send_global(self, conn_id: int, frame: dict, *,
                          redact: bool = True):
        """Системный фрейм (hello, chat_list, pong, error) одному соединению.
        redact=False — для кадров-реплеев журнала (resume_response/log_response):
        события в журнале уже редактированы при publish, а повторный regex по
        всему хвосту транскрипта стопорил бы event loop."""
        entry = self._conns.get(conn_id)
        if entry:
            await self._safe_send(conn_id, entry[0],
                                  self._redact_frame(frame) if redact else frame)

    async def broadcast_variants(self, legacy: dict, capable: dict,
                                 cap: str) -> None:
        """§multi-cli: глобальная рассылка в двух вариантах — соединениям с cap
        уходит `capable`, остальным `legacy` (wire как до фичи)."""
        targets = list(self._conns.items())
        if targets:
            legacy, capable = self._redact_frame(legacy), self._redact_frame(capable)
            await asyncio.gather(*(
                self._safe_send(cid, send,
                                capable if self.conn_has_cap(cid, cap) else legacy)
                for cid, (send, _) in targets))

    async def broadcast_global(self, frame: dict, require_cap: str | None = None,
                               *, exclude: int | None = None):
        """Системная нотификация всем соединениям (chat_created и т.п.).
        exclude — кроме этого соединения (ему ответ ушёл отдельно, с related)."""
        targets = [(cid, send) for cid, (send, _) in list(self._conns.items())
                   if cid != exclude
                   and (require_cap is None or self.conn_has_cap(cid, require_cap))]
        if targets:
            frame = self._redact_frame(frame)
            await asyncio.gather(*(self._safe_send(cid, send, frame)
                                   for cid, send in targets))

    async def _fanout(self, chat_id: str, frame: dict,
                      require_cap: str | None = None) -> int:
        targets = [(cid, send) for cid, (send, subs) in list(self._conns.items())
                   if chat_id in subs
                   and (require_cap is None
                        or self.conn_has_cap(cid, require_cap))]
        if targets:
            # gather: зависший подписчик не задержит доставку остальным (его send
            # отвалится по таймауту в _safe_send). delivered = число адресатов
            # (как и раньше — считали попытки; _safe_send глотает сбои сам).
            await asyncio.gather(*(self._safe_send(cid, send, frame)
                                   for cid, send in targets))
        return len(targets)

    async def _safe_send(self, conn_id: int, send: SendFn, frame: dict):
        # §i18n: единая точка исходящих — подставляем язык этого соединения.
        frame = i18n.localize_frame(frame, self.conn_lang(conn_id))
        try:
            await asyncio.wait_for(send(frame), self._SEND_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            # Клиент не вычитывает (завис/полный буфер) — не держим шину, снимаем
            # соединение И закрываем сокет. Без close ожившее после столла
            # соединение остаётся открытым (keepalive доволен), но из шины
            # выкинуто → «живой, но глухой» зомби. close захватываем ДО unregister
            # (он его снимет); закрываем фоном — ws.close сам ограничен таймаутом.
            log.warning("send.timeout", conn_id=conn_id)
            close = self._conn_close.get(conn_id)
            self.unregister(conn_id)
            if close is not None:
                task = asyncio.create_task(self._close_quietly(conn_id, close))
                self._close_tasks.add(task)
                task.add_done_callback(self._close_tasks.discard)
        except Exception as e:
            # Обрыв WS одного подписчика не должен ронять publish()
            # у сессии — соединение снимет себя само в handler'е.
            log.info("send.failed", conn_id=conn_id, err=str(e))

    async def _close_quietly(self, conn_id: int, close: CloseFn):
        try:
            await close()
        except Exception as e:  # noqa: BLE001 — закрытие не должно всплывать
            log.info("close.failed", conn_id=conn_id, err=str(e))

    async def aclose(self):
        """Shutdown: погасить фоновые close-задачи (backpressure-таймаут), иначе
        на выходе возможен «Task was destroyed but it is pending»."""
        if self._close_tasks:
            for t in list(self._close_tasks):
                t.cancel()
            await asyncio.gather(*self._close_tasks, return_exceptions=True)
