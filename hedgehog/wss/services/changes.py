"""ChangesService (§changes, protocol/messages.md §24): Ёжик сам (без модели)
фиксирует файлы, изменённые за каждый ход агента, и отдаёт клиенту список,
diff и версии «до/после».

Две роли:
- регистратор ходов для сессий (attach_changes в core/tool_host.py):
  begin_turn — снимок «до» фоном (ход ждёт не дольше мягкого бюджета, иначе
  baseInexact), finish_turn — снимок «после», запись хода, квоты и кадр
  turn_changes (возвращает задачу; при отмене хода она доезжает фоном);
- хендлеры кадров get/set_changes_config, clear_changes, list_changes,
  get_file_diff, get_file_version;
- этап 2 (§24.14): get_file_state, restore_previous, save_current — откат и
  правка ТЕКУЩЕЙ версии файла. Запись идёт не через очередь воркера: под
  замком хранилища чата, «воротами» папки (enter_turn/exit_turn — ход агента
  не начнётся посреди записи, а при идущем ходе запись получит AGENT_BUSY;
  папки-предки/потомки считаются той же папкой) и замком realpath(cwd).
  Присланное содержимое не логируется и не журналируется; file_state,
  file_diff, file_version уходят без маскировки секретов (redact=False):
  клиент правит и сохраняет именно то, что лежит на диске.

Синхронный движок (core/changes_engine.py) — только через asyncio.to_thread.
Снимки идут под замком чата (одно хранилище — одна запись за раз) и замком
realpath(cwd) (два чата с общим cwd не снимают его одновременно). Задачи
снимков не отменяются посреди потока (иначе замок отпустился бы раньше, чем
поток закончил писать). Логи — только chatId, счётчики и длительности.

Хост (сервер, services/base.ChangesHost) передаётся в конструктор; wss.server
не импортируем.
"""

from __future__ import annotations

import asyncio
import base64
import json
import mimetypes
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import structlog

from ... import i18n
from ...core import changes_engine as ce
from ...ids import new_ulid
from ...protocol import Err, make_error, make_frame
from .base import ChangesHost

log = structlog.get_logger("changes")

DEFAULT_CONFIG = {"enabled": True, "maxTurns": 3, "maxMB": 25}
CONFIG_FILE = "changes_config.json"
EXPORT_SWEEP_INTERVAL = 3600.0
EDIT_SEEN_TTL = 600.0                   # §24.14: память о выполненных записях
EDIT_SEEN_MAX = 256
SHUTDOWN_WAIT = 5.0
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _same_folder(a: str, b: str) -> bool:
    """Папки совпадают или одна лежит внутри другой (обе — realpath)."""
    a, b = a.rstrip("/") or "/", b.rstrip("/") or "/"
    return (a == b or a == "/" or b == "/" or a.startswith(b + "/")
            or b.startswith(a + "/"))


def load_config(data_dir: Path) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    try:
        raw = json.loads((Path(data_dir) / CONFIG_FILE).read_text())
    except (OSError, ValueError):
        return cfg
    if not isinstance(raw, dict):
        return cfg
    if isinstance(raw.get("enabled"), bool):
        cfg["enabled"] = raw["enabled"]
    for k, hi in (("maxTurns", 20), ("maxMB", 25)):
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= hi:
            cfg[k] = v
    return cfg


def _save_config(data_dir: Path, cfg: dict) -> None:
    p = Path(data_dir) / CONFIG_FILE
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg))
    tmp.replace(p)


@dataclass
class _Turn:
    chat_id: str
    cwd: str
    turn_id: str
    started_at: float
    gen: tuple[int, int]
    pre_task: asyncio.Task | None = None
    base_inexact: bool = False
    t0: float = field(default_factory=time.monotonic)


class ChangesService:
    def __init__(self, host: ChangesHost):
        self.host = host
        self._cfg: dict = load_config(host.config.data_dir)
        # замок хранилища чата (снимок/запись хода/очистка) и замок realpath(cwd)
        self._store_locks: dict[str, asyncio.Lock] = {}
        self._cwd_locks: dict[str, asyncio.Lock] = {}
        # поколения: clear_changes/выключение/удаление чата инвалидируют ходы,
        # начатые раньше (их снимки не воскрешают удалённое хранилище)
        self._gen: dict[str, int] = {}
        self._gen_all = 0
        # идущие ходы (их ссылки не считать осиротевшими)
        self._active: dict[str, set[str]] = {}
        # сильные ссылки на фоновые задачи (снимки, запись хода, квоты)
        self._tasks: set[asyncio.Task] = set()
        # периодическая уборка копий больших версий (TTL 24 ч), ленивый старт
        self._janitor: asyncio.Task | None = None
        self._closing = False                   # shutdown: новых ходов нет
        # §24.14: «ворота» папок — идущие ручные записи (realpath(cwd) → future
        # конца записи): ход агента в той же/вложенной/объемлющей папке на
        # входе ждёт; счётчик идущих ходов по чатам (AGENT_BUSY)
        self._edits: dict[str, asyncio.Future] = {}
        self._running: dict[str, int] = {}
        # выполненные записи по (chatId, id кадра): повтор кадра (ресенд после
        # обрыва) не откатывает второй шаг — отвечаем текущим состоянием
        self._edit_seen: dict[tuple[str, str], float] = {}

    # прокси на хост
    @property
    def config(self):
        return self.host.config

    @property
    def hub(self):
        return self.host.hub

    @property
    def store(self):
        return self.host.store

    # ---------- общее ----------

    @property
    def enabled(self) -> bool:
        return bool(self._cfg["enabled"])

    def config_payload(self) -> dict:
        return dict(self._cfg)

    def _root(self) -> Path:
        return Path(self.config.data_dir) / "changes"

    def _store_for(self, chat_id: str) -> ce.ChangeStore:
        if not chat_id or not chat_id.isalnum():
            raise ValueError("bad chatId")
        return ce.ChangeStore(self._root() / chat_id)

    def _max_bytes(self) -> int:
        return int(self._cfg["maxMB"]) * 1024 * 1024

    def _store_lock(self, chat_id: str) -> asyncio.Lock:
        return self._store_locks.setdefault(chat_id, asyncio.Lock())

    def _cwd_lock(self, real: str) -> asyncio.Lock:
        return self._cwd_locks.setdefault(real, asyncio.Lock())

    def _gen_of(self, chat_id: str) -> tuple[int, int]:
        return (self._gen_all, self._gen.get(chat_id, 0))

    def _live(self, t: _Turn) -> bool:
        return self.enabled and self._gen_of(t.chat_id) == t.gen

    def _spawn(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    def _ensure_janitor(self) -> None:
        if self._closing:                # shutdown: уборку не перезапускаем
            return
        if self._janitor is None or self._janitor.done():
            self._janitor = self._spawn(self._janitor_loop())

    async def _janitor_loop(self) -> None:
        while True:
            await self._sweep_exports()
            await asyncio.sleep(EXPORT_SWEEP_INTERVAL)

    async def _sweep_exports(self) -> None:
        def sweep() -> int:
            return sum(self._store_for(cid).sweep_exports()
                       for cid in self._store_ids())
        try:
            n = await asyncio.to_thread(sweep)
            if n:
                log.info("changes.exports_swept", files=n)
        except Exception as e:  # noqa: BLE001
            log.warning("changes.sweep_failed", err=type(e).__name__)

    async def shutdown(self) -> None:
        """Новые ходы не начинаются; идущие снимки/записи/квоты дожидаемся
        (до SHUTDOWN_WAIT) — их потоки to_thread не отменить, а отмена
        посреди отпустила бы замки раньше, чем поток допишет. Не успевшие —
        отменяются; уборка копий — сразу."""
        self._closing = True
        if self._janitor is not None:
            self._janitor.cancel()
        tasks = [t for t in self._tasks
                 if not t.done() and t is not self._janitor]
        if tasks:
            _done, rest = await asyncio.wait(tasks, timeout=SHUTDOWN_WAIT)
            for t in rest:
                t.cancel()
        left = [t for t in self._tasks if not t.done()]
        if left:
            await asyncio.gather(*left, return_exceptions=True)

    async def drain(self) -> None:
        """Дождаться фоновых снимков/записей/квот (без уборки) — для тестов."""
        while True:
            tasks = [t for t in self._tasks
                     if not t.done() and t is not self._janitor]
            if not tasks:
                return
            await asyncio.gather(*tasks, return_exceptions=True)

    # ---------- регистратор хода (зовёт _turn_scope сессии) ----------

    async def _wait_edits(self, real: str) -> None:
        """Дождаться конца ручных записей в той же/вложенной/объемлющей папке.
        После возврата (без await) таких записей нет."""
        while True:
            fut = next((f for r, f in self._edits.items()
                        if _same_folder(r, real)), None)
            if fut is None:
                return
            await asyncio.shield(fut)

    async def enter_turn(self, chat_id: str, cwd: str) -> str:
        """§24.14: ход агента входит в папку. Если в ней (или во вложенной/
        объемлющей) прямо сейчас идёт ручная запись — дождаться её конца.
        Работает и при выключенных «Изменениях». Между ожиданием ворот и
        счётчиком нет await: запись, закрывшая ворота следом, уже увидит ход
        (AGENT_BUSY)."""
        real = await asyncio.to_thread(os.path.realpath, cwd or "/")
        await self._wait_edits(real)
        self._running[chat_id] = self._running.get(chat_id, 0) + 1
        return chat_id

    def exit_turn(self, chat_id: str) -> None:
        n = self._running.get(chat_id, 0) - 1
        if n > 0:
            self._running[chat_id] = n
        else:
            self._running.pop(chat_id, None)

    async def begin_turn(self, chat_id: str, cwd: str) -> _Turn | None:
        if (not self.enabled or self._closing or not chat_id
                or not chat_id.isalnum()):
            return None
        self._ensure_janitor()
        t = _Turn(chat_id, cwd, new_ulid(), time.time(), self._gen_of(chat_id))
        self._active.setdefault(chat_id, set()).add(t.turn_id)
        t.pre_task = self._spawn(self._snap(t, "pre"))
        try:
            done, _ = await asyncio.wait({t.pre_task}, timeout=ce.SOFT_BUDGET)
        except asyncio.CancelledError:
            self._spawn(self._finish(t, interrupted=False, aborted=True,
                                     after_id=None, publish=False))
            raise
        t.base_inexact = not done
        return t

    def finish_turn(self, t: _Turn | None, *, interrupted: bool,
                    aborted: bool, after_id: str | None) -> asyncio.Task | None:
        if t is None:
            return None
        return self._spawn(self._finish(t, interrupted=interrupted,
                                        aborted=aborted, after_id=after_id))

    async def _snap(self, t: _Turn, side: str):
        """Snap или ce.Unavailable (исключений наружу не бросает). Жёсткий
        бюджет считается ПОСЛЕ взятия замков: ожидание чужого снимка общего
        cwd/квоты не съедает бюджет этого снимка."""
        t0 = time.monotonic()
        try:
            if not ce.git_available():
                raise ce.Unavailable("noGit")
            data_dir = self.config.data_dir
            real = await asyncio.to_thread(ce.check_cwd, t.cwd, data_dir)
            chat_dir = ce.is_chat_dir(real, data_dir)
            async with self._store_lock(t.chat_id):
                if not self._live(t):
                    raise ce.Unavailable("cleared")
                async with self._cwd_lock(real):
                    store = self._store_for(t.chat_id)
                    deadline = time.monotonic() + ce.HARD_BUDGET
                    snap = await asyncio.to_thread(
                        store.snapshot, real, deadline=deadline,
                        ref=f"refs/turns/{t.turn_id}/{side}",
                        max_bytes=self._max_bytes(), chat_dir=chat_dir)
        except ce.Unavailable as u:
            snap = u
        except Exception as e:  # noqa: BLE001
            log.warning("changes.snapshot_failed", chat=t.chat_id, side=side,
                        err=type(e).__name__)
            snap = ce.Unavailable("error")
        ms = int((time.monotonic() - t0) * 1000)
        if isinstance(snap, ce.Snap):
            log.info("changes.snapshot", chat=t.chat_id, side=side, ms=ms,
                     files=snap.nfiles, hashed=snap.hashed,
                     content=snap.tree is not None)
        else:
            log.info("changes.snapshot_unavailable", chat=t.chat_id,
                     side=side, ms=ms, reason=snap.reason)
        return snap

    async def _shared(self, t: _Turn) -> bool:
        """cwd чата используют и другие чаты (их правки могли попасть в ход)."""
        others = [m.cwd for m in self.store.list() if m.chatId != t.chat_id]
        if not others:
            return False

        def same() -> bool:
            mine = os.path.realpath(t.cwd)
            return any(os.path.realpath(c) == mine for c in others if c)
        return await asyncio.to_thread(same)

    async def _finish(self, t: _Turn, *, interrupted: bool, aborted: bool,
                      after_id: str | None, publish: bool = True) -> None:
        try:
            pre = await t.pre_task if t.pre_task is not None else None
            if not publish or not self._live(t):
                await self._drop_turn(t)
                return
            post = await self._snap(t, "post")
            cleared = [s for s in (pre, post) if isinstance(s, ce.Unavailable)
                       and s.reason == "cleared"]
            if cleared or not self._live(t):
                await self._drop_turn(t)
                return
            flags = []
            if interrupted:
                flags.append("interrupted")
            if aborted:
                flags.append("aborted")
            if t.base_inexact:
                flags.append("baseInexact")
            try:
                if await self._shared(t):
                    flags.append("shared")
            except Exception:  # noqa: BLE001
                pass
            unavailable = next((s.reason for s in (pre, post)
                                if isinstance(s, ce.Unavailable)), None)
            info = ce.TurnInfo(t.turn_id, after_id, t.started_at, time.time(),
                               flags, drift=getattr(pre, "drift", None))
            async with self._store_lock(t.chat_id):
                if not self._live(t):
                    await self._drop_turn(t, locked=True)
                    return
                store = self._store_for(t.chat_id)
                try:
                    rec = await asyncio.to_thread(
                        store.record_turn, info, pre, post,
                        unavailable=unavailable)
                except Exception as e:  # noqa: BLE001
                    log.warning("changes.record_failed", chat=t.chat_id,
                                err=type(e).__name__)
                    # запись того же хода заменяется, не дублируется
                    rec = await asyncio.to_thread(
                        store.record_turn, info, None, None,
                        unavailable="error")
            # квота и gc — фоном под замком хранилища: конец хода их не ждёт
            # (noContent от квоты увидит list_changes; turn_changes — подсказка)
            self._spawn(self._quota(t.chat_id))
            if self.store.get(t.chat_id) is None or not self._live(t):
                return
            await self.hub.publish(t.chat_id, "turn_changes", {
                "chatId": t.chat_id, "turnId": t.turn_id, "afterId": after_id,
                "count": rec["count"], "adds": rec["adds"],
                "dels": rec["dels"], "flags": rec["flags"]})
            log.info("changes.turn", chat=t.chat_id, count=rec["count"],
                     flags=len(rec["flags"]), drift=rec["driftCount"],
                     ms=int((time.monotonic() - t.t0) * 1000))
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            log.warning("changes.finish_failed", chat=t.chat_id,
                        err=type(e).__name__)
        finally:
            act = self._active.get(t.chat_id)
            if act is not None:
                act.discard(t.turn_id)
                if not act:
                    self._active.pop(t.chat_id, None)

    async def _drop_turn(self, t: _Turn, locked: bool = False) -> None:
        """Ход не записывается: убрать его ссылки (если хранилище живо)."""
        async def drop():
            if not self._live(t):
                return                       # хранилище очищено/удалено
            store = self._store_for(t.chat_id)
            if store.exists():
                await asyncio.to_thread(store.drop_refs, [t.turn_id])
        try:
            if locked:
                await drop()
            else:
                async with self._store_lock(t.chat_id):
                    await drop()
        except Exception:  # noqa: BLE001
            pass

    # ---------- кадры: настройки ----------

    async def _h_get_changes_config(self, conn_id, frame, p):
        await self.hub.send_global(conn_id, make_frame(
            "changes_config", self.config_payload()))

    async def _h_set_changes_config(self, conn_id, frame, p):
        new = dict(self._cfg)
        if p.enabled is not None:
            new["enabled"] = p.enabled
        if p.maxTurns is not None:
            new["maxTurns"] = p.maxTurns
        if p.maxMB is not None:
            new["maxMB"] = p.maxMB
        old, self._cfg = self._cfg, new
        await asyncio.to_thread(_save_config, self.config.data_dir, new)
        log.info("changes.config", enabled=new["enabled"],
                 max_turns=new["maxTurns"], max_mb=new["maxMB"])
        await self.hub.broadcast_global(make_frame(
            "changes_config", self.config_payload()))
        await self._after_config_change(old, new)

    async def _after_config_change(self, old: dict, new: dict) -> None:
        """Снижение квот применяется ко всем чатам сразу (фоном). Выключение
        только останавливает снимки — история остаётся (удаляет её лишь
        clear_changes и удаление чата)."""
        if (new["maxTurns"] < old["maxTurns"]
                or new["maxMB"] < old["maxMB"]):
            self._spawn(self._enforce_all())

    def _store_ids(self) -> list[str]:
        root = self._root()
        try:
            return sorted(d.name for d in root.iterdir()
                          if d.is_dir() and d.name.isalnum())
        except OSError:
            return []

    async def _quota(self, cid: str) -> None:
        """Квота одного хранилища (под его замком; сбой не роняет ничего)."""
        t0 = time.monotonic()
        try:
            async with self._store_lock(cid):
                store = self._store_for(cid)
                if not store.exists():
                    return
                changed = await asyncio.to_thread(
                    store.enforce_quota, int(self._cfg["maxTurns"]),
                    self._max_bytes(), keep=set(self._active.get(cid, ())))
            if changed:
                log.info("changes.quota", chat=cid,
                         ms=int((time.monotonic() - t0) * 1000))
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            log.warning("changes.quota_failed", chat=cid,
                        err=type(e).__name__)

    async def _enforce_all(self) -> None:
        for cid in await asyncio.to_thread(self._store_ids):
            await self._quota(cid)

    # ---------- очистка / удаление чата ----------

    async def clear(self, chat_id: str | None) -> None:
        """Удалить историю чата (None — всех). Идущие ходы инвалидируются
        поколением: их снимки не воскресят хранилище, turn_changes не уйдёт."""
        if chat_id is None:
            self._gen_all += 1
            ids = await asyncio.to_thread(self._store_ids)
        else:
            if not chat_id.isalnum():
                return
            self._gen[chat_id] = self._gen.get(chat_id, 0) + 1
            ids = [chat_id]
        for cid in ids:
            async with self._store_lock(cid):
                await asyncio.to_thread(self._store_for(cid).destroy)
        log.info("changes.cleared", chat=chat_id, stores=len(ids))

    async def forget_chat(self, chat_id: str) -> None:
        """delete_chat: удалить data/changes/<chatId>/."""
        await self.clear(chat_id)
        lock = self._store_locks.get(chat_id)
        if lock is not None and not lock.locked():
            self._store_locks.pop(chat_id, None)
        # поколение чата нужно, только пока его ходы в полёте (иначе старый ход
        # совпал бы с обнулённым поколением и воскресил хранилище)
        if not self._active.get(chat_id):
            self._gen.pop(chat_id, None)
        # замки cwd не трогаем: их могут ждать ходы других чатов (утечка мала)

    async def _h_clear_changes(self, conn_id, frame, p):
        await self.clear(p.chatId)
        await self.hub.broadcast_global(make_frame(
            "changes_cleared", {"chatId": p.chatId} if p.chatId else {}))

    # ---------- кадры: чтение ----------

    async def _err(self, conn_id, frame, code: str, key: str, **args) -> None:
        await self.hub.send_global(conn_id, make_error(
            code, i18n.Msg(key, **args), chat_id=frame.chatId,
            related=frame.id))

    async def _h_list_changes(self, conn_id, frame, p, meta):
        if meta.addressee != "claude":
            await self._err(conn_id, frame, Err.CHANGES_UNAVAILABLE,
                            "changes.unavailable")
            return
        payload: dict[str, Any] = {"chatId": frame.chatId,
                                   "related": frame.id,
                                   "enabled": self.enabled,
                                   "turns": [], "oldestTurnId": None}
        # выключено — снимков нет, но сохранённая история отдаётся
        store = self._store_for(frame.chatId)
        turns = (await asyncio.to_thread(store.load_turns)
                 if store.exists() else [])
        if turns:
            payload["oldestTurnId"] = turns[0]["turnId"]
        sel = [t for t in reversed(turns)
               if p.before is None or t["turnId"] < p.before]
        payload["turns"] = [ce.public_turn(t) for t in sel[:p.limit]]
        await self.hub.send_global(conn_id, make_frame(
            "changes_list", payload, frame.chatId))

    async def _resolve(self, conn_id, frame, p, meta):
        """(store, turn, entry) или None — ошибка уже отправлена. История
        отдаётся и при выключенной функции."""
        if meta.addressee != "claude":
            await self._err(conn_id, frame, Err.CHANGES_UNAVAILABLE,
                            "changes.unavailable")
            return None
        store = self._store_for(frame.chatId)
        turn, gone = await asyncio.to_thread(store.find_turn, p.turnId)
        if turn is None:
            if gone:
                await self._err(conn_id, frame, Err.HISTORY_GONE,
                                "changes.history_gone")
            else:
                await self._err(conn_id, frame, Err.NOT_FOUND,
                                "changes.not_found")
            return None
        if any(f.startswith("unavailable") for f in turn.get("flags", [])):
            await self._err(conn_id, frame, Err.CHANGES_UNAVAILABLE,
                            "changes.unavailable")
            return None
        entry = next((e for e in turn.get("files", [])
                      if e["path"] == p.path or e.get("oldPath") == p.path),
                     None)
        if entry is None:
            await self._err(conn_id, frame, Err.NOT_FOUND, "changes.not_found")
            return None
        if entry.get("tooLarge"):
            await self._err(conn_id, frame, Err.FILE_TOO_LARGE,
                            "changes.too_large")
            return None
        if "noContent" in turn.get("flags", []) or not turn.get("_post"):
            await self._err(conn_id, frame, Err.HISTORY_GONE,
                            "changes.history_gone")
            return None
        return store, turn, entry

    async def _h_get_file_diff(self, conn_id, frame, p, meta):
        r = await self._resolve(conn_id, frame, p, meta)
        if r is None:
            return
        store, turn, entry = r
        diff, truncated = "", False
        if not entry.get("binary"):
            try:
                diff, truncated = await asyncio.to_thread(
                    store.file_diff, turn, entry)
            except ce.GitError:            # ход вытеснили между чтением и git
                await self._err(conn_id, frame, Err.HISTORY_GONE,
                                "changes.history_gone")
                return
        await self.hub.send_global(conn_id, make_frame("file_diff", {
            "chatId": frame.chatId, "turnId": p.turnId, "path": p.path,
            "related": frame.id, "diff": diff, "truncated": truncated,
            "binary": bool(entry.get("binary"))}, frame.chatId),
            redact=False)                  # §24: содержимое — как есть

    async def _h_get_file_version(self, conn_id, frame, p, meta):
        r = await self._resolve(conn_id, frame, p, meta)
        if r is None:
            return
        store, turn, entry = r
        sha = entry.get("_a") if p.side == "before" else entry.get("_b")
        out: dict[str, Any] = {
            "chatId": frame.chatId, "turnId": p.turnId, "path": p.path,
            "related": frame.id, "side": p.side, "exists": bool(sha),
            "symlink": bool(entry.get("symlink"))}
        if sha:
            try:
                data = await asyncio.to_thread(store.read_blob, sha)
            except ce.GitError:
                await self._err(conn_id, frame, Err.HISTORY_GONE,
                                "changes.history_gone")
                return
            out["size"] = len(data)
            if len(data) <= ce.INLINE_MAX:
                text = None
                if b"\0" not in data:
                    try:
                        text = data.decode("utf-8")
                    except UnicodeDecodeError:
                        text = None
                if text is not None:
                    out.update(content=text, encoding="utf-8")
                else:
                    out.update(content=base64.b64encode(data).decode(),
                               encoding="base64")
            else:
                src = entry.get("oldPath") if p.side == "before" and \
                    entry.get("oldPath") else entry["path"]
                self._ensure_janitor()
                out.update(await asyncio.to_thread(
                    self._export_file, store, sha, p.side, turn["turnId"],
                    src, data))
        await self.hub.send_global(conn_id, make_frame(
            "file_version", out, frame.chatId), redact=False)

    @staticmethod
    def _export_file(store: ce.ChangeStore, sha: str, side: str,
                     turn_id: str, path: str, data: bytes) -> dict:
        """Версия > INLINE_MAX — копия в data/changes/<chatId>/export/ (НЕ во
        вложения чата): отдаёт файл-сервер §7 по fileId; удаляется при
        вытеснении хода, clear_changes и по TTL 24 ч."""
        name = (_SAFE.sub("_", os.path.basename(path).strip()) or "file")[:120]
        file_id = store.export_blob(sha, side, turn_id, name, data)
        return {"fileId": file_id, "name": name,
                "mime": mimetypes.guess_type(name)[0]
                or "application/octet-stream"}

    # ---------- этап 2 (§24.14): откат и правка текущей версии ----------

    async def _busy(self, real: str, chat_id: str) -> bool:
        """Идёт ход агента в этом чате или в любом чате, чья папка — та же,
        вложенная или объемлющая (по realpath(cwd)): считаются ходы внутри
        _turn_scope, незаписанные (фоновые) концы ходов и занятые/с непустой
        очередью сессии агентов."""
        metas = [(m.chatId, m.cwd) for m in self.store.list()
                 if m.addressee == "claude"]

        def same() -> set[str]:
            return {cid for cid, cwd in metas
                    if cwd and _same_folder(os.path.realpath(cwd), real)}
        ids = await asyncio.to_thread(same) | {chat_id}
        sessions = self.host.sessions
        for cid in ids:
            if self._running.get(cid) or self._active.get(cid):
                return True
            s = sessions.get(cid)
            if (s is not None and hasattr(s, "attach_changes")
                    and getattr(s, "status", "idle") == "busy"):
                return True
        return False

    async def _edit_ctx(self, conn_id, frame, meta):
        """(store, real) или None — ошибка уже отправлена."""
        try:
            if meta.addressee != "claude" or not ce.git_available():
                raise ce.Unavailable("chat")
            real = await asyncio.to_thread(
                ce.check_cwd, meta.cwd, self.config.data_dir)
        except ce.Unavailable:
            await self._err(conn_id, frame, Err.CHANGES_UNAVAILABLE,
                            "changes.unavailable")
            return None
        return self._store_for(frame.chatId), real

    @staticmethod
    def _locate(store: ce.ChangeStore, real: str, path: str):
        """(chain, disk, manifest) или _Refuse. Синхронно (поток)."""
        if not store.exists():
            raise _Refuse(Err.NOT_FOUND, "changes.not_found")
        chain = store.file_chain(path)
        if chain is None:
            raise _Refuse(Err.NOT_FOUND, "changes.not_found")
        m = store.load_manifest()
        if m.get("cwd") and m.get("cwd") != real:
            raise _Refuse(Err.HISTORY_GONE, "changes.history_gone")
        try:
            disk = ce.read_disk(real, path)
        except ce.Unavailable:
            raise _Refuse(Err.CHANGES_UNAVAILABLE,
                          "changes.unavailable") from None
        return chain, disk, m

    @staticmethod
    def _previous(chain: ce.Chain, disk: ce.DiskFile) -> ce.Version | None:
        """Версия «Было»: при дрейфе (диск ≠ версия в позиции) — сама версия
        в позиции, иначе — версия перед ней."""
        if chain.pos < 0:
            return None
        cur = chain.versions[chain.pos]
        if cur.sha != disk.sha:
            return cur
        return chain.versions[chain.pos - 1] if chain.pos > 0 else None

    def _prev_of(self, store, chain, disk) -> ce.Version | None:
        pv = self._previous(chain, disk)
        if pv is not None:
            store.settle_large(pv)
        return pv

    def _ver(self, store: ce.ChangeStore, path: str, data: bytes | None, *,
             rev: str, exists: bool, size: int, large: bool, symlink: bool,
             sha: str | None, side: str, turn: str) -> dict:
        v: dict[str, Any] = {"rev": rev, "exists": exists, "size": size,
                             "binary": False, "tooLarge": large,
                             "symlink": symlink, "eol": None, "bom": False}
        if data is None:
            return v
        v["binary"] = b"\0" in data
        text = None
        if not v["binary"]:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = None
        if text is not None:
            v["bom"] = data.startswith(b"\xef\xbb\xbf")
            crlf = data.count(b"\r\n")
            lf = data.count(b"\n")
            v["eol"] = (None if not lf else "crlf" if crlf == lf
                        else "lf" if not crlf else "mixed")
        v["_text"] = text is not None
        if text is not None and len(data) <= ce.INLINE_MAX:
            v["content"] = text
        elif sha:
            v.update(self._export_file(store, sha, side, turn, path, data))
        return v

    def _state_sync(self, store: ce.ChangeStore, real: str, path: str) -> dict:
        """Состояние файла (поток, под замком хранилища). Внутренние поля с
        «_» снимает вызывающий."""
        chain, disk, m = self._locate(store, real, path)
        at = chain.versions[chain.pos] if chain.pos >= 0 else None
        cur = self._ver(
            store, path, disk.blob if not disk.large else None, rev=disk.rev,
            exists=disk.exists, size=disk.size, large=disk.large,
            symlink=disk.symlink, sha=disk.sha, side="after", turn="disk")
        if at is not None and at.sha == disk.sha and at.turn_id:
            cur.update(turnId=at.turn_id, kind=at.kind)
        pv = self._prev_of(store, chain, disk)
        prev = None
        pdata = None
        if pv is not None:
            if pv.sha and not pv.large:
                try:
                    pdata = store.read_blob(pv.sha)
                except ce.GitError:
                    pv = None                    # вытеснена между чтением и git
        if pv is not None:
            prev = self._ver(
                store, path, pdata, rev=pv.rev, exists=pv.sha is not None,
                size=len(pdata) if pdata is not None else 0, large=pv.large,
                symlink=pv.is_link, sha=pv.sha, side=pv.side,
                turn=pv.src_turn)
            if pv.turn_id:
                prev.update(turnId=pv.turn_id, kind=pv.kind)
        diff, cut = "", False
        if (prev is not None and not disk.large and not disk.symlink
                and not disk.unsafe and not pv.large and not pv.is_link
                and not cur["binary"] and not prev["binary"]):
            try:
                a = pv.sha
                b = store._write_blob(disk.blob) if disk.blob is not None \
                    else None
                diff, cut = store.blob_diff(a, b, path)
            except (ce.GitError, OSError):
                diff, cut = "", False
        reason = None
        if not store.ensure_index():             # без содержимого / индекс не собрать
            reason = "CHANGES_UNAVAILABLE"
        elif disk.symlink or disk.unsafe:
            reason = "SYMLINK"
        elif disk.large or disk.size > ce.INLINE_MAX:
            reason = "FILE_TOO_LARGE"
        elif disk.exists and not cur.get("_text"):
            reason = "NOT_TEXT"
        elif chain.pos < 0:
            reason = "NO_HISTORY"
        for v in (cur, prev):
            if v is not None:
                v.pop("_text", None)
        return {"current": cur, "previous": prev, "diff": diff,
                "diffTruncated": cut, "_reason": reason}

    async def _state(self, frame, store, real, path, busy: bool) -> dict:
        """Кадр file_state (считается под замком хранилища; отправка — после)."""
        st = await asyncio.to_thread(self._state_sync, store, real, path)
        reason = st.pop("_reason")
        if not self.enabled:
            reason = "CHANGES_DISABLED"
        elif busy:
            reason = "AGENT_BUSY"
        payload = {"chatId": frame.chatId, "path": path, "related": frame.id,
                   **st, "editable": reason is None}
        if reason is not None:
            payload["reason"] = reason
        self._ensure_janitor()
        return make_frame("file_state", payload, frame.chatId)

    async def _reply(self, conn_id, frame, out) -> None:
        """file_state — без маскировки секретов (redact=False): клиент правит
        и сохраняет это содержимое, «***» вместо ключа ушло бы в файл."""
        if isinstance(out, _Refuse):
            await self._err(conn_id, frame, out.code, out.key, **out.kw)
        else:
            await self.hub.send_global(conn_id, out, redact=False)

    async def _h_get_file_state(self, conn_id, frame, p, meta):
        ctx = await self._edit_ctx(conn_id, frame, meta)
        if ctx is None:
            return
        store, real = ctx
        busy = await self._busy(real, frame.chatId)
        try:
            async with self._store_lock(frame.chatId):
                out = await self._state(frame, store, real, p.path, busy)
        except _Refuse as r:
            out = r
        await self._reply(conn_id, frame, out)

    async def _h_restore_previous(self, conn_id, frame, p, meta):
        await self._edit(conn_id, frame, p, meta, "restore", None)

    async def _h_save_current(self, conn_id, frame, p, meta):
        try:
            data = p.content.encode("utf-8")
        except UnicodeEncodeError:               # одиночные суррогаты
            data = None
        if data is None or b"\0" in data:
            await self._err(conn_id, frame, Err.NOT_TEXT, "changes.not_text")
            return
        if len(data) > ce.INLINE_MAX:
            await self._err(conn_id, frame, Err.FILE_TOO_LARGE,
                            "changes.edit_too_large")
            return
        await self._edit(conn_id, frame, p, meta, "save", data)

    async def _edit(self, conn_id, frame, p, meta, op: str,
                    data: bytes | None) -> None:
        if not self.enabled:
            await self._err(conn_id, frame, Err.CHANGES_DISABLED,
                            "changes.disabled")
            return
        if self._closing:                # сервер останавливается: не начинаем
            await self._err(conn_id, frame, Err.CHANGES_UNAVAILABLE,
                            "changes.unavailable")
            return
        ctx = await self._edit_ctx(conn_id, frame, meta)
        if ctx is None:
            return
        # отдельной задачей под shield: отмена хендлера (обрыв соединения)
        # не бросает запись посередине; shutdown её дожидается (_tasks)
        task = self._spawn(self._edit_run(conn_id, frame, p, op, data, *ctx))
        await asyncio.shield(task)

    def _seen(self, key: tuple[str, str]) -> bool:
        now = time.monotonic()
        if len(self._edit_seen) > EDIT_SEEN_MAX:
            self._edit_seen = {k: t for k, t in self._edit_seen.items()
                               if now - t < EDIT_SEEN_TTL}
            while len(self._edit_seen) > EDIT_SEEN_MAX:
                self._edit_seen.pop(next(iter(self._edit_seen)))
        t = self._edit_seen.get(key)
        return t is not None and now - t < EDIT_SEEN_TTL

    async def _edit_run(self, conn_id, frame, p, op: str, data: bytes | None,
                        store: ce.ChangeStore, real: str) -> None:
        """Общий путь отката/сохранения. Порядок замков: хранилище чата →
        ворота папки → realpath(cwd) (снимки берут хранилище → cwd; ход агента
        ворота не удерживает) — взаимной блокировки нет. Клиенту отвечаем
        ПОСЛЕ отпускания замков; turn_changes и квота от ответа не зависят."""
        chat_id = frame.chatId
        turn_id = new_ulid()
        t0 = time.monotonic()
        rec = None
        # повтор распознаём только по непустому id кадра
        key = (chat_id, frame.id) if frame.id else None
        try:
            async with self._store_lock(chat_id):
                if key is None or not self._seen(key):   # повтор — без записи
                    await self._wait_edits(real)
                    fut = asyncio.get_running_loop().create_future()
                    self._edits[real] = fut      # ворота закрыты (без await)
                    try:
                        if await self._busy(real, chat_id):
                            raise _Refuse(Err.AGENT_BUSY, "changes.agent_busy")
                        async with self._cwd_lock(real):
                            rec, info = await asyncio.to_thread(
                                self._edit_sync, store, real, p.path, op,
                                data, p.expectRev, p.force, turn_id)
                    finally:
                        self._edits.pop(real, None)
                        fut.set_result(None)
                    if key is not None:
                        self._edit_seen[key] = time.monotonic()
                    log.info("changes.manual", chat=chat_id, op=op,
                             forced=bool(p.force), recorded=rec is not None,
                             ms=int((time.monotonic() - t0) * 1000), **info)
                # занятость — настоящая: пока шла запись (или к повтору
                # кадра), в папке мог встать в очередь ход агента
                out = await self._state(frame, store, real, p.path,
                                        await self._busy(real, chat_id))
        except _Refuse as r:
            out = r
        if rec is not None:
            self._spawn(self._quota(chat_id))
            if self.store.get(chat_id) is not None:
                try:
                    await self.hub.publish(chat_id, "turn_changes", {
                        "chatId": chat_id, "turnId": turn_id, "afterId": None,
                        "count": rec["count"], "adds": rec["adds"],
                        "dels": rec["dels"], "flags": rec["flags"]})
                except Exception as e:  # noqa: BLE001
                    log.warning("changes.publish_failed", chat=chat_id,
                                err=type(e).__name__)
        await self._reply(conn_id, frame, out)

    def _edit_sync(self, store: ce.ChangeStore, real: str, path: str, op: str,
                   data: bytes | None, expect: str, force: bool,
                   turn_id: str) -> tuple[dict | None, dict]:
        """Проверки + запись на диск + ручной ход (поток, под всеми замками).
        (запись хода | None, поля для лога — только размеры и rev)."""
        chain, disk, m = self._locate(store, real, path)
        if not store.ensure_index():             # пропавший индекс пересобирается
            raise _Refuse(Err.CHANGES_UNAVAILABLE, "changes.unavailable")
        if disk.symlink or disk.unsafe:
            raise _Refuse(Err.UNSAFE_PATH, "changes.unsafe_path")
        if disk.large:
            # > 2 МБ: содержимое не читается и в хранилище легла бы заглушка —
            # перезапись (в т. ч. с force) уничтожила бы файл безвозвратно
            raise _Refuse(Err.FILE_TOO_LARGE, "changes.edit_too_large")
        if not force and expect != disk.rev:
            raise _Refuse(Err.CONFLICT, "changes.conflict")
        exec_bit: bool | None = None
        if op == "restore":
            pv = self._prev_of(store, chain, disk)
            if pv is None:
                if chain.gone:
                    raise _Refuse(Err.HISTORY_GONE, "changes.previous_gone")
                raise _Refuse(Err.NO_PREVIOUS, "changes.no_previous")
            if pv.is_link:
                raise _Refuse(Err.UNSAFE_PATH, "changes.unsafe_path")
            if pv.large:
                raise _Refuse(Err.FILE_TOO_LARGE, "changes.edit_too_large")
            if pv.sha is None:
                data = None
            else:
                try:
                    data = store.read_blob(pv.sha)
                except ce.GitError:
                    raise _Refuse(Err.HISTORY_GONE,
                                  "changes.previous_gone") from None
                if pv.mode in (ce.MODE_FILE, ce.MODE_EXEC):
                    exec_bit = pv.mode == ce.MODE_EXEC
        new_sha = ce.blob_sha(data) if data is not None else None
        info = {"size": len(data) if data is not None else 0,
                "rev": (new_sha or "absent")[:12], "was": disk.rev[:12]}
        if new_sha == disk.sha and (
                exec_bit is None or new_sha is None
                or disk.gmode == (ce.MODE_EXEC if exec_bit else ce.MODE_FILE)):
            return None, info                    # на диске уже это содержимое
        # обе стороны — в хранилище ДО записи на диск: если не вышло, диск не
        # трогаем (содержимое, которое сейчас на диске, не должно пропасть)
        try:
            if disk.blob is not None:
                store._write_blob(disk.blob)
            if data is not None:
                store._write_blob(data)
        except Exception as e:  # noqa: BLE001
            log.warning("changes.manual_store_failed", err=type(e).__name__)
            raise _Refuse(Err.WRITE_FAILED, "changes.write_failed",
                          reason="store") from None
        try:
            st = ce.write_disk(real, path, data, exec_bit=exec_bit)
        except ce.UnsafePath:
            raise _Refuse(Err.UNSAFE_PATH, "changes.unsafe_path") from None
        except ce.WriteFailed as e:
            raise _Refuse(Err.WRITE_FAILED, "changes.write_failed",
                          reason=e.reason) from None
        try:
            after_mode = ce._git_mode(st.st_mode) if st is not None else None
            return store.record_manual(
                path, turn_id, op, (disk.sha, disk.gmode),
                (new_sha, after_mode), st, before_large=disk.large), info
        except Exception as e:  # noqa: BLE001
            # файл записан, ход — нет: индекс пересобирается из манифеста
            # (правка всплывёт дрейфом); не вышло — соберёт следующая запись
            # или снимок
            log.warning("changes.manual_record_failed", err=type(e).__name__)
            store.rebuild_index()
            return None, info


class _Refuse(Exception):
    """Отказ с кодом ошибки протокола и ключом сообщения."""

    def __init__(self, code: str, key: str, **args):
        super().__init__(code)
        self.code, self.key, self.kw = code, key, args
