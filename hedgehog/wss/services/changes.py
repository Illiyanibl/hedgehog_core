"""ChangesService (§changes, protocol/messages.md §24): Ёжик сам (без модели)
фиксирует файлы, изменённые за каждый ход агента, и отдаёт клиенту список,
diff и версии «до/после».

Две роли:
- регистратор ходов для сессий (attach_changes в core/tool_host.py):
  begin_turn — снимок «до» фоном (ход ждёт не дольше мягкого бюджета, иначе
  baseInexact), finish_turn — снимок «после», запись хода, квоты и кадр
  turn_changes (возвращает задачу; при отмене хода она доезжает фоном);
- хендлеры кадров get/set_changes_config, clear_changes, list_changes,
  get_file_diff, get_file_version.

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
SHUTDOWN_WAIT = 5.0
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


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

    async def _err(self, conn_id, frame, code: str, key: str) -> None:
        await self.hub.send_global(conn_id, make_error(
            code, i18n.Msg(key), chat_id=frame.chatId, related=frame.id))

    async def _h_list_changes(self, conn_id, frame, p, meta):
        if meta.addressee != "claude":
            await self._err(conn_id, frame, Err.CHANGES_UNAVAILABLE,
                            "changes.unavailable")
            return
        payload: dict[str, Any] = {"chatId": frame.chatId,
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
            "diff": diff, "truncated": truncated,
            "binary": bool(entry.get("binary"))}, frame.chatId))

    async def _h_get_file_version(self, conn_id, frame, p, meta):
        r = await self._resolve(conn_id, frame, p, meta)
        if r is None:
            return
        store, turn, entry = r
        sha = entry.get("_a") if p.side == "before" else entry.get("_b")
        out: dict[str, Any] = {
            "chatId": frame.chatId, "turnId": p.turnId, "path": p.path,
            "side": p.side, "exists": bool(sha),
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
            "file_version", out, frame.chatId))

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
