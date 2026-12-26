"""§changes (§24): движок снимков рабочей папки чата и теневое хранилище.

Без модели: Ёжик сам снимает папку чата (cwd) до и после хода агента и считает
разницу. Синхронный код — вызывающий (wss/services/changes.py) зовёт его через
asyncio.to_thread под замками.

Снимок:
- собственный обход os.scandir без перехода по симлинкам; пропуск `.git` и
  тяжёлых каталогов (EXCLUDED_DIRS), других точек монтирования, сокетов/FIFO/
  устройств; `.claude` НЕ исключается; .gitignore не учитывается (v1);
- манифест path → (size, mtime_ns, ino, mode, sha): хешируются только файлы с
  изменившимся stat (+ «racy»: mtime в пределах 2 с до прошлого снимка);
- файлы > 2 МБ не читаются: в дерево идёт блоб-заглушка по stat (изменение
  видно, содержимого нет — tooLarge); симлинк — блоб с текстом цели (os.readlink,
  цель не читается), mode 120000; исполняемый — 100755;
- блобы пишутся самим движком как loose-объекты git (zlib) — файл открывается
  с O_NOFOLLOW, читается один раз (нет гонки «файл подменили симлинком между
  обходом и git hash-object»); индекс/деревья/ссылки — штатным git.

Хранилище data/changes/<chatId>/ (0700): bare-репо `git/`, отдельный индекс
`index` (GIT_INDEX_FILE), `manifest.json`, `turns.json`. git запускается ТОЛЬКО
с cwd = каталог хранилища и GIT_DIR на него, никогда с --work-tree на папку
пользователя. Логи — только счётчики/длительности (пути и содержимое — нет).
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shutil
import stat as statmod
import subprocess
import threading
import time
import zlib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import structlog

log = structlog.get_logger("changes")


# ---------- пороги (монкипатчатся в тестах) ----------

MAX_FILE = 2 * 1024 * 1024          # больше — tooLarge (не читаем, не храним)
MAX_FILES = 20_000                  # больше — unavailable:tooManyFiles
SOFT_BUDGET = 1.5                   # снимок «до»: дольше — ход не ждёт (baseInexact)
HARD_BUDGET = 3.0                   # снимок целиком: дольше — unavailable:budget
RACY_NS = 2_000_000_000             # mtime ближе 2 с к прошлому снимку — перехешировать
MAX_TURN_FILES = 500                # файлов на ход в списке (truncated)
MAX_MANUAL_TURNS = 50               # ручных ходов (§24.14) на чат, сверх maxTurns
DIFF_MAX_BYTES = 400 * 1024
DIFF_MAX_LINES = 5000
INLINE_MAX = 256 * 1024             # версия файла в кадре; больше — fileId
STAT_ONLY_RAW_FACTOR = 4            # сырой объём папки > maxMB×4 — сразу без содержимого
EXPORT_TTL = 24 * 3600              # копии больших версий (fileId) живут 24 ч
GIT_TIMEOUT = 30.0
GC_TIMEOUT = 120.0

EXCLUDED_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", "build",
    "DerivedData", "Pods", ".build"})
# cwd = собственный каталог чата в data/chats/<id>: служебные файлы Ёжика.
CHAT_DIR_FILES = frozenset({"meta.json", "pending.jsonl"})
CHAT_DIR_PREFIX = "transcript"
CHAT_DIR_DIRS = frozenset({"files"})

MODE_FILE = 0o100644
MODE_EXEC = 0o100755
MODE_LINK = 0o120000
ZERO_SHA = "0" * 40
CURRENT_REF = "refs/hedgehog/current"


class Unavailable(Exception):
    """Изменения не отслеживаются; reason уходит флагом unavailable:<reason>."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class GitError(RuntimeError):
    pass


@dataclass
class Snap:
    """Результат снимка. tree=None — режим «без содержимого» (сравнение по stat)."""
    tree: str | None
    stat: dict[str, tuple]          # path → (size, mtime_ns, ino, mode, ctime_ns)
    large: frozenset[str]
    drift: int | None                             # файлов, изменившихся с прошлого снимка
    nfiles: int
    hashed: int
    raw_bytes: int
    reset: bool = False                            # сменился realpath(cwd) — история сброшена


@dataclass
class TurnInfo:
    turn_id: str
    after_id: str | None
    started_at: float
    ended_at: float
    flags: list[str] = field(default_factory=list)
    drift: int | None = None


# ---------- проверки cwd ----------

def _is_ancestor_or_same(parent: str, child: str) -> bool:
    parent = parent.rstrip("/") or "/"
    return child == parent or child.startswith(parent + "/") or parent == "/"


def check_cwd(cwd: str, data_dir: Path, home: str | None = None) -> str:
    """realpath(cwd) или Unavailable(reason): missing/root/home/dataDir."""
    try:
        if not cwd or not os.path.isdir(cwd):
            raise Unavailable("missing")
        real = os.path.realpath(cwd)
    except OSError:
        raise Unavailable("missing") from None
    if real == "/":
        raise Unavailable("root")
    home = home if home is not None else os.path.expanduser("~")
    if home and home != "~" and real == os.path.realpath(home):
        raise Unavailable("home")
    dd = os.path.realpath(data_dir)
    if _is_ancestor_or_same(real, dd):
        raise Unavailable("dataDir")
    if _is_ancestor_or_same(os.path.join(dd, "changes"), real):
        raise Unavailable("dataDir")
    return real


def is_chat_dir(real_cwd: str, data_dir: Path) -> bool:
    """cwd — собственный каталог чата data/chats/<id> (служебные файлы исключить)."""
    chats = os.path.realpath(Path(data_dir) / "chats")
    return os.path.dirname(real_cwd) == chats


# ---------- обход ----------

_DIR_FLAGS = (os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
              | getattr(os, "O_CLOEXEC", 0))
_FILE_FLAGS = (os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
               | getattr(os, "O_CLOEXEC", 0))
MAX_DEPTH = 256

# stat-ключ файла: (size, mtime_ns, ino, git-mode, ctime_ns)
StatKey = tuple[int, int, int, int, int]


def _git_mode(st_mode: int) -> int:
    return MODE_EXEC if st_mode & 0o100 else MODE_FILE


def _stat_key(st: os.stat_result) -> StatKey | None:
    m = st.st_mode
    if statmod.S_ISREG(m):
        gm = _git_mode(m)
    elif statmod.S_ISLNK(m):
        gm = MODE_LINK
    else:                                        # каталог/сокет/FIFO/устройство
        return None
    return (st.st_size, st.st_mtime_ns, st.st_ino, gm, st.st_ctime_ns)


def _ekey(e: list) -> tuple:
    """stat-ключ записи манифеста [size, mtime, ino, mode, sha, large, ctime]."""
    return (e[0], e[1], e[2], e[3], e[6] if len(e) > 6 else None)


def _open_root(path: str) -> int:
    """Каталог по абсолютному пути — покомпонентно от «/» с O_NOFOLLOW:
    подмена промежуточного компонента симлинком не уводит в другое место."""
    fd = os.open("/", _DIR_FLAGS)
    for comp in path.split("/"):
        if not comp:
            continue
        try:
            nfd = os.open(comp, _DIR_FLAGS, dir_fd=fd)
        finally:
            os.close(fd)
        fd = nfd
    return fd


def scan(root: str, deadline: float, *, chat_dir: bool = False,
         max_files: int | None = None) -> dict[str, StatKey]:
    """path(относительный, '/') → stat-ключ. Только обычные файлы и симлинки.
    Обход по дескрипторам каталогов (openat + O_NOFOLLOW, проверка st_dev/
    st_ino): подмена каталога симлинком посреди обхода не уводит наружу."""
    max_files = MAX_FILES if max_files is None else max_files
    out: dict[str, StatKey] = {}
    try:
        root_fd = _open_root(root)
    except OSError:                  # cwd исчез/подменён после check_cwd
        raise Unavailable("missing") from None
    try:
        root_dev = os.fstat(root_fd).st_dev
        _scan_dir(root_fd, "", root_dev, out, deadline, chat_dir, max_files,
                  [0], 0)
    finally:
        os.close(root_fd)
    return out


def _scan_dir(dfd: int, rel: str, root_dev: int, out: dict, deadline: float,
              chat_dir: bool, max_files: int, counter: list, depth: int) -> None:
    try:
        with os.scandir(dfd) as it:
            entries = list(it)
    except OSError:
        return
    subdirs: list[tuple[str, str, int]] = []
    for e in entries:
        name = e.name
        try:
            name.encode("utf-8")
        except UnicodeEncodeError:              # не UTF-8 имя — пропуск
            continue
        if name == ".git":
            continue
        if chat_dir and not rel and (
                name in CHAT_DIR_FILES or name in CHAT_DIR_DIRS
                or name.startswith(CHAT_DIR_PREFIX)):
            continue
        counter[0] += 1
        if not counter[0] & 0xFF and time.monotonic() > deadline:
            raise Unavailable("budget")
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            continue
        rp = f"{rel}/{name}" if rel else name
        if statmod.S_ISDIR(st.st_mode):
            if name not in EXCLUDED_DIRS and st.st_dev == root_dev:
                subdirs.append((name, rp, st.st_ino))
            continue
        key = _stat_key(st)
        if key is None:
            continue
        out[rp] = key
        if len(out) > max_files:
            raise Unavailable("tooManyFiles")
    if depth >= MAX_DEPTH:
        return
    for name, rp, ino in subdirs:
        try:
            cfd = os.open(name, _DIR_FLAGS, dir_fd=dfd)
        except OSError:                          # исчез / подменён симлинком
            continue
        try:
            cst = os.fstat(cfd)
            if cst.st_dev != root_dev or cst.st_ino != ino:
                continue                         # подменён между stat и open
            _scan_dir(cfd, rp, root_dev, out, deadline, chat_dir, max_files,
                      counter, depth + 1)
        finally:
            os.close(cfd)


class _Opener:
    """Каталоги для чтения файлов — по цепочке openat(O_NOFOLLOW) от корня
    (кэш последнего каталога: файлы идут отсортированными по каталогу)."""

    def __init__(self, root: str):
        try:
            self.root_fd = _open_root(root)
        except OSError:              # cwd исчез/подменён после обхода
            raise Unavailable("missing") from None
        self.root_dev = os.fstat(self.root_fd).st_dev
        self._cur: tuple[str, int] | None = None

    def parent(self, rel_dir: str) -> int | None:
        if not rel_dir:
            return self.root_fd
        if self._cur is not None and self._cur[0] == rel_dir:
            return self._cur[1]
        self._drop()
        cur = self.root_fd
        for comp in rel_dir.split("/"):
            try:
                nfd = os.open(comp, _DIR_FLAGS, dir_fd=cur)
            except OSError:
                if cur != self.root_fd:
                    os.close(cur)
                return None
            if cur != self.root_fd:
                os.close(cur)
            cur = nfd
        if os.fstat(cur).st_dev != self.root_dev:
            os.close(cur)
            return None
        self._cur = (rel_dir, cur)
        return cur

    def _drop(self) -> None:
        if self._cur is not None:
            os.close(self._cur[1])
            self._cur = None

    def close(self) -> None:
        self._drop()
        os.close(self.root_fd)


_PLACEHOLDER_PREFIX = b"hedgehog-changes: file too large (size="


def _placeholder(size: int, mtime_ns: int) -> bytes:
    return b"hedgehog-changes: file too large (size=%d, mtime_ns=%d)\n" % (
        size, mtime_ns)


class _Budget(Exception):
    def __init__(self, partial: dict):
        super().__init__("budget")
        self.partial = partial


class _Rehash(Exception):
    """Индекс/объекты рассинхронизированы — перехешировать с нуля."""


_KEEP = object()        # файл сменил тип/исчез между обходом и чтением

# ---------- этап 2 (§24.14): версии файла, безопасные чтение и запись ----------

@dataclass
class Version:
    """Версия файла в цепочке. sha=None — файла нет."""
    sha: str | None
    mode: int | None                # git-режим (None — неизвестен: старая запись)
    large: bool                     # tooLarge: в хранилище заглушка, не содержимое
    symlink: bool
    turn_id: str | None             # ход, создавший версию (None — база/дрейф)
    kind: str | None                # agent | manual
    src_turn: str                   # ход, в чьих деревьях лежит блоб
    side: str                       # before | after — сторона в src_turn

    @property
    def rev(self) -> str:
        return self.sha or "absent"

    @property
    def is_link(self) -> bool:
        return self.mode == MODE_LINK if self.mode else (
            self.symlink and self.sha is not None)


@dataclass
class Chain:
    versions: list[Version]
    pos: int                        # индекс текущей версии (-1 — цепочка пуста)
    gone: bool                      # история до начала цепочки утрачена


def _match_entry(turn: dict, path: str) -> dict | None:
    files = turn.get("files", [])
    for e in files:
        if e["path"] == path:
            return e
    for e in files:
        if e.get("oldPath") == path:
            return e
    return None


def blob_sha(data: bytes) -> str:
    h = hashlib.sha1(b"blob %d\0" % len(data))
    h.update(data)
    return h.hexdigest()


class UnsafePath(Exception):
    """Симлинк/не каталог в пути, не обычный файл на месте цели, выход за cwd."""


class WriteFailed(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class DiskFile:
    """Состояние пути на диске. blob — то, что легло бы в снимок: содержимое,
    текст цели симлинка или заглушка tooLarge; None — файла нет."""
    exists: bool = False
    symlink: bool = False
    large: bool = False
    unsafe: bool = False            # путь не дойти без симлинков / не файл
    size: int = 0
    gmode: int | None = None        # git-режим
    blob: bytes | None = None

    @property
    def sha(self) -> str | None:
        return blob_sha(self.blob) if self.blob is not None else None

    @property
    def rev(self) -> str:
        return self.sha or "absent"

    @property
    def data(self) -> bytes | None:
        """Содержимое обычного файла (не симлинк, не tooLarge)."""
        return self.blob if self.exists and not self.large else None


def _walk_dirs(root_fd: int, root_dev: int, rel_dir: str, *,
               create: bool = False, created: list[str] | None = None) -> int:
    """Дескриптор каталога rel_dir внутри корня: покомпонентно openat с
    O_NOFOLLOW, без перехода на другую ФС. create — недостающие каталоги
    создаются (0755, владелец — как у родителя, если мы root). Закрывает
    вызывающий (если это не root_fd). FileNotFoundError / UnsafePath."""
    cur = root_fd
    done: list[str] = []
    try:
        for comp in rel_dir.split("/") if rel_dir else ():
            if comp in ("", ".", ".."):
                raise UnsafePath(rel_dir)
            try:
                nfd = os.open(comp, _DIR_FLAGS, dir_fd=cur)
            except FileNotFoundError:
                if not create:
                    raise
                made = True
                try:
                    os.mkdir(comp, 0o755, dir_fd=cur)
                except FileExistsError:          # гонка: кто-то создал раньше
                    made = False
                if made and created is not None:
                    # до открытия: если каталог тут же подменят и open упадёт,
                    # созданное всё равно будет убрано (rmdir — только пустое)
                    created.append("/".join([*done, comp]))
                try:
                    nfd = os.open(comp, _DIR_FLAGS, dir_fd=cur)
                except PermissionError:
                    raise
                except OSError:                  # на месте каталога — симлинк/файл
                    raise UnsafePath(rel_dir) from None
                if made and os.geteuid() == 0:
                    pst = os.fstat(cur)
                    os.fchown(nfd, pst.st_uid, pst.st_gid)
            except OSError as e:                 # ELOOP/ENOTDIR: симлинк, не каталог
                if isinstance(e, PermissionError):
                    raise
                raise UnsafePath(rel_dir) from None
            done.append(comp)
            if cur != root_fd:
                os.close(cur)
            cur = nfd
            if os.fstat(cur).st_dev != root_dev:
                raise UnsafePath(rel_dir)
    except BaseException:
        if cur != root_fd:
            os.close(cur)
        raise
    return cur


def read_disk(real_cwd: str, rel: str) -> DiskFile:
    """Текущее состояние файла на диске — так же, как его видит снимок:
    по дескрипторам каталогов, симлинки не разыменовываются."""
    d, _, name = rel.rpartition("/")
    try:
        root_fd = _open_root(real_cwd)
    except OSError:
        raise Unavailable("missing") from None
    dfd = root_fd
    try:
        try:
            dfd = _walk_dirs(root_fd, os.fstat(root_fd).st_dev, d)
        except FileNotFoundError:
            return DiskFile()
        except (UnsafePath, OSError):
            return DiskFile(unsafe=True)
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            return DiskFile()
        except OSError:
            return DiskFile(unsafe=True)
        if statmod.S_ISLNK(st.st_mode):
            try:
                target = os.fsencode(os.readlink(name, dir_fd=dfd))
            except OSError:
                return DiskFile(unsafe=True)
            return DiskFile(True, True, False, False, len(target), MODE_LINK,
                            target)
        if not statmod.S_ISREG(st.st_mode):
            return DiskFile(unsafe=True)
        gm = _git_mode(st.st_mode)
        if st.st_size > MAX_FILE:
            return DiskFile(True, False, True, False, st.st_size, gm,
                            _placeholder(st.st_size, st.st_mtime_ns))
        try:
            fd = os.open(name, _FILE_FLAGS, dir_fd=dfd)
        except FileNotFoundError:
            return DiskFile()
        except OSError:
            return DiskFile(unsafe=True)
        try:
            fst = os.fstat(fd)
            if not statmod.S_ISREG(fst.st_mode):
                return DiskFile(unsafe=True)
            chunks, left = [], MAX_FILE + 1
            while left > 0:
                b = os.read(fd, min(left, 1 << 20))
                if not b:
                    break
                chunks.append(b)
                left -= len(b)
            data = b"".join(chunks)
        finally:
            os.close(fd)
        gm = _git_mode(fst.st_mode)
        if len(data) > MAX_FILE:
            return DiskFile(True, False, True, False, fst.st_size, gm,
                            _placeholder(fst.st_size, fst.st_mtime_ns))
        return DiskFile(True, False, False, False, len(data), gm, data)
    finally:
        if dfd != root_fd:
            os.close(dfd)
        os.close(root_fd)


def write_disk(real_cwd: str, rel: str, data: bytes | None, *,
               exec_bit: bool | None = None) -> os.stat_result | None:
    """Записать файл (data=None — удалить) внутри real_cwd. Атомарно: временный
    файл в том же каталоге + fsync + rename, всё через дескриптор каталога
    (openat, O_NOFOLLOW). Права/владелец существующего файла сохраняются;
    exec_bit (не None) выставляет бит исполнения как в снимке. Новый файл —
    0644/0755, владелец — как у каталога (если мы root). Возвращает lstat
    записанного файла (None — удалён). UnsafePath / WriteFailed(имя errno)."""
    d, _, name = rel.rpartition("/")
    if not name or name in (".", ".."):
        raise UnsafePath(rel)
    tmp = None
    root_fd = dfd = -1
    root_dev = 0
    created: list[str] = []
    ok = False
    try:
        try:
            root_fd = _open_root(real_cwd)
        except OSError:
            raise UnsafePath(rel) from None
        root_dev = os.fstat(root_fd).st_dev
        try:
            dfd = _walk_dirs(root_fd, root_dev, d, create=data is not None,
                             created=created)
        except FileNotFoundError:
            ok = True
            return None                          # удалять нечего
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None and not statmod.S_ISREG(st.st_mode):
            raise UnsafePath(rel)
        if data is None:
            if st is not None:
                os.unlink(name, dir_fd=dfd)
                os.fsync(dfd)
            ok = True
            return None
        dst = os.fstat(dfd)
        _sweep_tmp(dfd)
        if st is not None:
            # только права доступа: setuid/setgid/sticky на новый файл не переносим
            mode, uid, gid = st.st_mode & 0o777, st.st_uid, st.st_gid
            if exec_bit is True and not mode & 0o100:
                mode |= (mode & 0o444) >> 2      # x там, где есть r
            elif exec_bit is False:
                mode &= ~0o111
        else:
            mode, uid, gid = (0o755 if exec_bit else 0o644), dst.st_uid, dst.st_gid
        tmp = f".hedgehog-{os.getpid()}-{os.urandom(6).hex()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                     | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=dfd)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            if os.geteuid() == 0:
                os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)                  # после chown: он сбрасывает suid
            os.fsync(fd)
        finally:
            os.close(fd)
        # каталог всё ещё на своём месте внутри cwd (его не подменили/не унесли)
        try:
            chk = _walk_dirs(root_fd, root_dev, d)
        except FileNotFoundError:
            raise UnsafePath(rel) from None
        try:
            cst = os.fstat(chk)
        finally:
            if chk != root_fd:
                os.close(chk)
        if (cst.st_dev, cst.st_ino) != (dst.st_dev, dst.st_ino):
            raise UnsafePath(rel)
        try:
            st2 = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            st2 = None
        if st2 is not None and not statmod.S_ISREG(st2.st_mode):
            raise UnsafePath(rel)
        os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
        ok = True
        os.fsync(dfd)
        return os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except OSError as e:
        raise WriteFailed(errno.errorcode.get(e.errno or 0, type(e).__name__)
                          ) from None
    finally:
        if tmp is not None and dfd >= 0:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
        if dfd >= 0 and dfd != root_fd:
            os.close(dfd)
        if root_fd >= 0:
            if not ok:
                _rmdirs(root_fd, root_dev, created)
            os.close(root_fd)


# ровно имена наших временных файлов (.hedgehog-<pid>-<12 hex>.tmp) — чужие
# файлы с похожим именем (.hedgehog-notes.tmp) не трогаем
_TMP_RE = re.compile(r"^\.hedgehog-\d+-[0-9a-f]{12}\.tmp$")
_TMP_STALE = 60.0


def _sweep_tmp(dfd: int) -> None:
    """Брошенные временные файлы прошлых записей (падение между созданием и
    rename) в целевом каталоге: обычные файлы .hedgehog-*.tmp старше минуты."""
    try:
        with os.scandir(dfd) as it:
            names = [e.name for e in it if _TMP_RE.match(e.name)]
    except OSError:
        return
    now = time.time()
    for n in names:
        try:
            st = os.stat(n, dir_fd=dfd, follow_symlinks=False)
            if statmod.S_ISREG(st.st_mode) and now - st.st_mtime > _TMP_STALE:
                os.unlink(n, dir_fd=dfd)
        except OSError:
            pass


def _rmdirs(root_fd: int, root_dev: int, created: list[str]) -> None:
    """Запись не удалась: убрать каталоги, созданные под неё (только пустые —
    rmdir; путь к родителю — снова без симлинков)."""
    for rel in reversed(created):
        parent, _, name = rel.rpartition("/")
        try:
            pfd = _walk_dirs(root_fd, root_dev, parent)
        except (OSError, UnsafePath):
            continue
        try:
            os.rmdir(name, dir_fd=pfd)
        except OSError:
            pass
        finally:
            if pfd != root_fd:
                os.close(pfd)


# ---------- хранилище ----------

def _atomic_json(path: Path, data: Any) -> None:
    tmp = path.with_name(path.name + f".tmp{os.getpid()}.{threading.get_ident()}")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)


def _read_json(path: Path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def git_available() -> bool:
    return shutil.which("git") is not None


class ChangeStore:
    """Теневое хранилище одного чата (data/changes/<chatId>/)."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.git_dir = self.root / "git"
        self.index = self.root / "index"
        self.manifest_path = self.root / "manifest.json"
        self.turns_path = self.root / "turns.json"
        # копии версий > INLINE_MAX для файл-сервера §7: <fileId>__<turnId>__<имя>
        self.export_dir = self.root / "export"
        self._known: set[str] | None = None     # объекты репо (лениво, на снимок)

    # ----- git -----

    def _env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update({
            "GIT_DIR": str(self.git_dir),
            "GIT_INDEX_FILE": str(self.index),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CEILING_DIRECTORIES": str(self.root.parent),
            "GIT_LITERAL_PATHSPECS": "1",
            "LC_ALL": "C",
        })
        return env

    _CFG = ("-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false",
            "-c", "core.fileMode=false", "-c", "gc.auto=0",
            "-c", "core.fsync=none", "-c", "safe.directory=*",
            "-c", "core.quotePath=false")

    def git(self, *args: str, input: bytes | None = None,
            timeout: float = GIT_TIMEOUT) -> bytes:
        try:
            r = subprocess.run(
                ["git", *self._CFG, *args], cwd=str(self.root), env=self._env(),
                input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=max(0.5, timeout), check=False)
        except subprocess.TimeoutExpired:
            raise GitError(f"git {args[0]} timeout") from None
        except OSError as e:
            raise GitError(f"git {args[0]}: {e}") from None
        if r.returncode != 0:
            raise GitError(f"git {args[0]} rc={r.returncode}")
        return r.stdout

    # ----- жизненный цикл -----

    def exists(self) -> bool:
        return self.git_dir.is_dir()

    def ensure(self) -> None:
        if self.exists():
            return
        parent = self.root.parent
        parent.mkdir(parents=True, exist_ok=True)
        os.chmod(parent, 0o700)
        self.root.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.root, 0o700)
        r = subprocess.run(
            ["git", *self._CFG, "-c", "init.defaultBranch=main", "init",
             "--bare", "-q", str(self.git_dir)],
            cwd=str(self.root), env=self._env(), stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, timeout=GIT_TIMEOUT, check=False)
        if r.returncode != 0:
            raise GitError("git init failed")

    def destroy(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    # ----- манифест / ходы -----

    def load_manifest(self) -> dict:
        m = _read_json(self.manifest_path, {})
        return m if isinstance(m, dict) else {}

    def save_manifest(self, m: dict) -> None:
        _atomic_json(self.manifest_path, m)

    def load_turns(self) -> list[dict]:
        t = _read_json(self.turns_path, [])
        return t if isinstance(t, list) else []

    def save_turns(self, turns: list[dict]) -> None:
        _atomic_json(self.turns_path, turns)

    def _reset_history(self) -> None:
        """Сменился realpath(cwd): всё прежнее — в другой папке; начинаем с нуля."""
        self.destroy()
        self.ensure()

    # ----- блобы -----

    def _known_objects(self) -> set[str]:
        """Все объекты репо (loose и в паках) — лениво, раз за снимок."""
        if self._known is None:
            try:
                out = self.git("cat-file", "--batch-all-objects",
                               "--batch-check=%(objectname)")
                self._known = set(out.decode().split())
            except GitError:
                self._known = set()
        return self._known

    def _write_blob(self, data: bytes) -> str:
        header = b"blob %d\0" % len(data)
        h = hashlib.sha1(header)
        h.update(data)
        sha = h.hexdigest()
        d = self.git_dir / "objects" / sha[:2]
        f = d / sha[2:]
        try:
            if f.stat().st_size > 0:             # пустой — недописанный, перезаписать
                return sha
        except OSError:
            if sha in self._known_objects():     # уже в паке (после gc)
                return sha
        d.mkdir(exist_ok=True)
        # tmp_obj_* — штатное имя временных файлов git: git prune их уберёт
        tmp = d / f"tmp_obj_{os.getpid()}_{threading.get_ident()}_{sha[2:10]}"
        c = zlib.compressobj(1)
        with open(tmp, "wb") as fh:
            fh.write(c.compress(header))
            fh.write(c.compress(data))
            fh.write(c.flush())
        os.replace(tmp, f)
        if self._known is not None:
            self._known.add(sha)
        return sha

    def _hash_at(self, dfd: int, name: str, st: StatKey
                 ) -> tuple[str, bool] | None:
        """(sha, large) или None (файл пропал/сменил тип). Читается через
        дескриптор каталога с O_NOFOLLOW — симлинк не разыменовывается."""
        size, mtime_ns, _ino, mode, _ct = st
        if mode == MODE_LINK:
            try:
                target = os.readlink(name, dir_fd=dfd)
            except OSError:
                return None
            return self._write_blob(os.fsencode(target)), False
        if size > MAX_FILE:
            return self._write_blob(_placeholder(size, mtime_ns)), True
        try:
            fd = os.open(name, _FILE_FLAGS, dir_fd=dfd)
        except OSError:
            return None
        try:
            fst = os.fstat(fd)
            if not statmod.S_ISREG(fst.st_mode):
                return None
            if fst.st_size > MAX_FILE:
                return self._write_blob(_placeholder(size, mtime_ns)), True
            chunks = []
            left = MAX_FILE + 1
            while left > 0:
                b = os.read(fd, min(left, 1 << 20))
                if not b:
                    break
                chunks.append(b)
                left -= len(b)
            data = b"".join(chunks)
        except OSError:
            return None
        finally:
            os.close(fd)
        if len(data) > MAX_FILE:
            return self._write_blob(_placeholder(size, mtime_ns)), True
        return self._write_blob(data), False

    def _hash_rel(self, opener: _Opener, p: str, st: StatKey):
        """Запись манифеста, None (файла больше нет) или _KEEP (не прочитался —
        оставить прежнюю запись, не считать удалённым)."""
        d, _, name = p.rpartition("/")
        dfd = opener.parent(d)
        if dfd is None:
            return None                          # каталог исчез/подменён
        r = self._hash_at(dfd, name, st)
        if r is None:
            # исчез или сменил тип между обходом и чтением — повторный stat
            try:
                st2 = _stat_key(os.stat(name, dir_fd=dfd, follow_symlinks=False))
            except FileNotFoundError:
                return None
            except OSError:
                return _KEEP
            if st2 is None:
                return None                      # теперь не файл
            st = st2
            r = self._hash_at(dfd, name, st)
            if r is None:
                return _KEEP
        return [st[0], st[1], st[2], st[3], r[0], 1 if r[1] else 0, st[4]]

    def _hash_all(self, real_cwd: str, stat_map: dict, old_files: dict,
                  prev_ns: int, pend: dict, deadline: float
                  ) -> tuple[dict, int]:
        new_files: dict[str, list] = {}
        hashed = 0
        opener = _Opener(real_cwd)
        try:
            for p in sorted(stat_map, key=lambda x: (x.rpartition("/")[0], x)):
                st = stat_map[p]
                c = old_files.get(p)
                if (c and c[4] and _ekey(c) == st
                        and c[1] < prev_ns - RACY_NS):
                    new_files[p] = c
                    continue
                # недохешированное прошлой попыткой (бюджет): racy — от её времени
                c = pend.get(p)
                if (c and c[4] and len(c) > 7 and _ekey(c) == st
                        and c[1] < c[7] - RACY_NS):
                    new_files[p] = c[:7]
                    continue
                if time.monotonic() > deadline:
                    raise _Budget(new_files)
                res = self._hash_rel(opener, p, st)
                hashed += 1
                if res is _KEEP:
                    old = old_files.get(p)
                    if old and old[4]:
                        new_files[p] = old
                elif res is not None:
                    new_files[p] = res
        finally:
            opener.close()
        return new_files, hashed

    def _commit(self, new_files: dict, old_files: dict, deadline: float) -> str:
        """Индекс ← разница с прошлым состоянием; write-tree. _Rehash — если
        git не смог (объекты пропали/индекс битый)."""
        left = lambda: deadline - time.monotonic() + 2.0  # noqa: E731
        old_comm = {p: (v[3], v[4]) for p, v in old_files.items() if v[4]}
        if not self.index.exists():
            old_comm = {}
        lines = []
        for p, v in new_files.items():
            if old_comm.get(p) != (v[3], v[4]):
                lines.append(b"%o %s\t%s\0" % (v[3], v[4].encode(), p.encode()))
        for p in old_comm:
            if p not in new_files:
                lines.append(b"0 %s\t%s\0" % (ZERO_SHA.encode(), p.encode()))
        try:
            if lines:
                self.git("update-index", "-z", "--index-info",
                         input=b"".join(lines), timeout=left())
            return self.git("write-tree", timeout=left()).decode().strip()
        except GitError:
            raise _Rehash() from None

    # ----- снимок -----

    def snapshot(self, real_cwd: str, *, deadline: float, ref: str | None,
                 max_bytes: int, chat_dir: bool = False) -> Snap:
        """Снять папку. ref (refs/turns/<id>/pre|post) — ссылка на дерево.
        Unavailable — изменения не отслеживаются (budget/tooManyFiles/…)."""
        self.ensure()
        self._known = None
        m = self.load_manifest()
        reset = False
        if m.get("cwd") and m.get("cwd") != real_cwd:
            self._reset_history()
            m, reset = {}, True
        now_ns = time.time_ns()
        stat_map = scan(real_cwd, deadline, chat_dir=chat_dir)
        old_files: dict[str, list] = m.get("files") or {}
        had_prev = "snapNs" in m
        raw = sum(s[0] for s in stat_map.values()
                  if s[3] != MODE_LINK and s[0] <= MAX_FILE)

        # режим «без содержимого»: вход по сырому объёму, выход — когда папка
        # уменьшилась или квоту подняли
        so = m.get("statOnly")
        if so and (max_bytes > so.get("maxBytes", 0)
                   or raw < so.get("raw", 0) * 0.8):
            so = None
        if not so and raw > max_bytes * STAT_ONLY_RAW_FACTOR:
            so = {"raw": raw, "maxBytes": max_bytes}

        if so:
            drift = _drift(old_files, stat_map, None) if had_prev else None
            self._enter_stat_only(m, so)
            m.update({"cwd": real_cwd, "snapNs": now_ns, "statOnly": so,
                      "files": {p: [s[0], s[1], s[2], s[3], None, 0, s[4]]
                                for p, s in stat_map.items()}})
            self.save_manifest(m)
            large = frozenset(p for p, s in stat_map.items()
                              if s[3] != MODE_LINK and s[0] > MAX_FILE)
            return Snap(None, stat_map, large, drift, len(stat_map), 0, raw,
                        reset)

        prev_ns = int(m.get("snapNs") or 0)
        pend: dict[str, list] = m.get("pending") or {}
        if not isinstance(pend, dict):
            pend = {}
        base_files = old_files
        for attempt in (0, 1):
            try:
                new_files, hashed = self._hash_all(
                    real_cwd, stat_map, base_files, prev_ns, pend, deadline)
            except _Budget as b:
                # прогресс не теряем: следующий снимок продолжит (racy — от
                # времени этой попытки). Блобы pending недостижимы — квота
                # сбрасывает pending перед gc.
                pend = {**pend, **{k: [*v[:7], now_ns]
                                   for k, v in b.partial.items()
                                   if old_files.get(k) != v}}
                m["pending"] = pend
                m.setdefault("cwd", real_cwd)
                self.save_manifest(m)
                raise Unavailable("budget") from None
            try:
                tree = self._commit(new_files, old_files if attempt == 0
                                    else {}, deadline)
                break
            except _Rehash:
                if attempt:
                    raise GitError("write-tree failed after rehash") from None
                # объекты из кэша пропали (gc/порча): индекс и sha-кэш в мусор,
                # перехешировать всё один раз
                self.index.unlink(missing_ok=True)
                base_files, pend, prev_ns = {}, {}, 0
                self._known = None
        left = deadline - time.monotonic() + 2.0
        upd = f"update {CURRENT_REF} {tree}\n"
        if ref:
            upd += f"update {ref} {tree}\n"
        self.git("update-ref", "--stdin", input=upd.encode(), timeout=left)
        cur_map = {p: _ekey(v) for p, v in new_files.items()}
        drift = _drift(old_files, cur_map, new_files) if had_prev else None
        m.update({"cwd": real_cwd, "snapNs": now_ns, "statOnly": None,
                  "files": new_files, "pending": {}})
        self.save_manifest(m)
        large = frozenset(p for p, v in new_files.items() if v[5])
        return Snap(tree, cur_map, large, drift, len(new_files), hashed, raw,
                    reset)

    def _enter_stat_only(self, m: dict, so: dict) -> None:
        """Содержимое не храним: индекс и текущая ссылка больше не нужны (блобы
        уйдут при gc); кеш sha сбрасываем — он ссылался бы на удалённые блобы."""
        if m.get("statOnly"):
            return
        self.index.unlink(missing_ok=True)
        try:
            self.git("update-ref", "-d", CURRENT_REF)
        except GitError:
            pass
        m["pending"] = {}
        m["statOnly"] = so

    # ----- ход -----

    def drop_refs(self, turn_ids: list[str]) -> None:
        if not turn_ids:
            return
        lines = "".join(f"delete refs/turns/{t}/{s}\n"
                        for t in turn_ids for s in ("pre", "post"))
        try:
            self.git("update-ref", "--stdin", input=lines.encode())
        except GitError:
            # части ссылок может не быть — удаляем по одной
            for t in turn_ids:
                for s in ("pre", "post"):
                    try:
                        self.git("update-ref", "-d", f"refs/turns/{t}/{s}")
                    except GitError:
                        pass

    def _diff_entries(self, a: str, b: str) -> list[dict]:
        raw = self.git("diff-tree", "-r", "-M", "-z", "--raw", "--no-abbrev",
                       a, b)
        num = self.git("diff-tree", "-r", "-M", "-z", "--numstat", a, b)
        stats: dict[str, tuple[int, int, bool]] = {}
        parts = num.split(b"\0")
        i = 0
        while i < len(parts):
            rec = parts[i]
            if not rec:
                i += 1
                continue
            cols = rec.split(b"\t")
            if len(cols) < 3:
                i += 1
                continue
            add, dele, path = cols[0], cols[1], cols[2]
            if path == b"":            # переименование: old\0new\0
                path = parts[i + 2] if i + 2 < len(parts) else b""
                i += 3
            else:
                i += 1
            binary = add == b"-"
            stats[path.decode("utf-8", "replace")] = (
                0 if binary else int(add), 0 if binary else int(dele), binary)
        out: list[dict] = []
        parts = raw.split(b"\0")
        i = 0
        while i < len(parts):
            head = parts[i]
            if not head.startswith(b":"):
                i += 1
                continue
            am, bm, asha, bsha, st = head[1:].decode().split(" ")
            letter = st[0]
            if letter in "RC":
                old = parts[i + 1].decode("utf-8", "replace")
                path = parts[i + 2].decode("utf-8", "replace")
                i += 3
            else:
                old = None
                path = parts[i + 1].decode("utf-8", "replace")
                i += 2
            status = {"A": "added", "D": "deleted", "R": "renamed",
                      "C": "added"}.get(letter, "modified")
            add, dele, binary = stats.get(path, (0, 0, False))
            e = {"path": path, "status": status, "adds": add, "dels": dele,
                 "binary": binary, "tooLarge": False,
                 "symlink": int(am, 8) == MODE_LINK or int(bm, 8) == MODE_LINK,
                 "_a": asha if asha != ZERO_SHA else None,
                 "_b": bsha if bsha != ZERO_SHA else None,
                 "_am": int(am, 8) or None, "_bm": int(bm, 8) or None}
            if status == "renamed":
                e["oldPath"] = old
            out.append(e)
        return out

    @staticmethod
    def _stat_entries(pre: dict, post: dict) -> list[dict]:
        out = []
        for p in set(pre) | set(post):
            a, b = pre.get(p), post.get(p)
            if a is not None and b is not None and tuple(a) == tuple(b):
                continue
            status = ("added" if a is None else "deleted" if b is None
                      else "modified")
            modes = [x[3] for x in (a, b) if x is not None]
            sizes = [x[0] for x in (a, b) if x is not None and x[3] != MODE_LINK]
            out.append({"path": p, "status": status, "adds": 0, "dels": 0,
                        "binary": False,
                        "tooLarge": any(s > MAX_FILE for s in sizes),
                        "symlink": MODE_LINK in modes, "_a": None, "_b": None})
        return out

    def record_turn(self, info: TurnInfo, pre: Snap | None, post: Snap | None,
                    *, unavailable: str | None = None,
                    extra: dict | None = None) -> dict:
        """Посчитать список хода и сохранить (если есть изменения или флаг
        unavailable). Квота — отдельно (enforce_quota, фоном). Повторная запись
        того же хода заменяет прежнюю. Возвращает публичную запись."""
        self.ensure()
        flags = list(info.flags)
        files: list[dict] = []
        pre_tree = post_tree = None
        if unavailable is None and pre is not None and post is not None:
            if pre.tree and post.tree:
                files = self._diff_entries(pre.tree, post.tree)
                big = pre.large | post.large
                for e in files:
                    if e["path"] in big or e.get("oldPath") in big:
                        e.update(tooLarge=True, adds=0, dels=0, binary=False)
                pre_tree, post_tree = pre.tree, post.tree
            else:
                files = self._stat_entries(pre.stat, post.stat)
                flags.append("noContent")
        elif unavailable is not None:
            flags.append(f"unavailable:{unavailable}")
        files.sort(key=lambda e: e["path"])
        count = len(files)
        adds = sum(e["adds"] for e in files)
        dels = sum(e["dels"] for e in files)
        if count > MAX_TURN_FILES:
            files = files[:MAX_TURN_FILES]
            flags.append("truncated")
        rec = {"turnId": info.turn_id, "afterId": info.after_id,
               "startedAt": info.started_at, "endedAt": info.ended_at,
               "flags": _uniq(flags), "driftCount": info.drift,
               "count": count, "adds": adds, "dels": dels, "files": files,
               "_pre": pre_tree, "_post": post_tree}
        if extra:
            rec.update(extra)
        stored = count > 0 or unavailable is not None
        if pre_tree is None or not stored:
            self.drop_refs([info.turn_id])
        turns = [t for t in self.load_turns() if t["turnId"] != info.turn_id]
        if stored:
            turns.append(rec)
            turns.sort(key=lambda t: t["turnId"])
        self.save_turns(turns)
        return public_turn(rec)

    # ----- выгрузка больших версий (fileId) -----

    def export_blob(self, sha: str, side: str, turn_id: str, name: str,
                    data: bytes) -> str:
        """Копия версии для файл-сервера. fileId — от sha+стороны: повторный
        запрос той же версии переиспользует файл (и продлевает TTL)."""
        file_id = f"{sha}{'B' if side == 'before' else 'A'}"
        self.export_dir.mkdir(mode=0o700, exist_ok=True)
        for f in self.export_dir.glob(f"{file_id}__*"):
            try:
                os.utime(f)
                return file_id
            except OSError:
                pass
        tmp = self.export_dir / f".tmp{file_id}{os.getpid()}{threading.get_ident()}"
        tmp.write_bytes(data)
        os.replace(tmp, self.export_dir / f"{file_id}__{turn_id}__{name}")
        return file_id

    def _exports(self) -> list[Path]:
        try:
            return [f for f in self.export_dir.iterdir()
                    if f.name.count("__") >= 2]
        except OSError:
            return []

    def drop_exports(self, turn_ids) -> int:
        ids = set(turn_ids)
        n = 0
        for f in self._exports():
            if f.name.split("__", 2)[1] in ids:
                f.unlink(missing_ok=True)
                n += 1
        return n

    def sweep_exports(self, max_age: float = EXPORT_TTL,
                      now: float | None = None) -> int:
        """Копии старше TTL и брошенные .tmp* (старше минуты) — удалить."""
        now = time.time() if now is None else now
        n = 0
        try:
            tmps = [f for f in self.export_dir.iterdir()
                    if f.name.startswith(".tmp")]
        except OSError:
            tmps = []
        for f, age in [(f, max_age) for f in self._exports()] + \
                [(f, 60.0) for f in tmps]:
            try:
                if now - f.stat().st_mtime > age:
                    f.unlink(missing_ok=True)
                    n += 1
            except OSError:
                pass
        return n

    # ----- квоты -----

    def objects_size(self) -> int:
        total = 0
        for dp, _dn, fn in os.walk(self.git_dir / "objects"):
            for f in fn:
                try:
                    total += os.lstat(os.path.join(dp, f)).st_size
                except OSError:
                    pass
        return total

    def reachable_size(self) -> int:
        """Сколько на диске занимают объекты, достижимые из ссылок (без мусора,
        который уберёт gc) — мерка квоты без gc на каждом шаге."""
        objs = self.git("rev-list", "--objects", "--all", timeout=GC_TIMEOUT)
        shas = b"\n".join(ln.split(b" ", 1)[0] for ln in objs.splitlines() if ln)
        if not shas:
            return 0
        out = self.git("cat-file", "--batch-check=%(objectsize:disk)",
                       input=shas + b"\n", timeout=GC_TIMEOUT)
        return sum(int(x) for x in out.split() if x.isdigit())

    def gc(self) -> None:
        self.git("gc", "--prune=now", "--quiet", timeout=GC_TIMEOUT)

    def prune_orphan_refs(self, turns: list[dict], keep: set[str]) -> None:
        """Ссылки refs/turns/<id>/… ходов, которых нет в истории и которые не
        идут сейчас (рестарт посреди хода, отмена на входе), — удалить."""
        out = self.git("for-each-ref", "--format=%(refname)", "refs/turns/")
        known = {t["turnId"] for t in turns} | set(keep)
        orphans = sorted({r.split("/")[2] for r in out.decode().split()
                          if r.count("/") >= 3} - known)
        self.drop_refs(orphans)

    def enforce_quota(self, max_turns: int, max_bytes: int,
                      keep: set[str] | None = None) -> bool:
        """Оставить max_turns ходов агента (ручные ходы §24.14 в max_turns не
        считаются, их потолок — MAX_MANUAL_TURNS); затем вытеснять старейшие, пока достижимое
        > max_bytes; ход, который один больше квоты, — noContent (содержимое
        удаляется, чат переходит в режим «без содержимого»). gc — один раз в
        конце и best effort (сбой gc не ломает историю). Pending-блобы (снимок
        не уложился в бюджет) недостижимы — их кэш сбрасывается до gc, иначе
        следующий снимок сослался бы на удалённые объекты. True — что-то
        вытеснено/помечено."""
        if not self.exists():
            return False
        turns = self.load_turns()
        try:
            self.prune_orphan_refs(turns, keep or set())
        except GitError:
            pass
        dropped: list[str] = []
        gone: list[dict] = []

        def manual(t: dict) -> bool:
            return "manual" in t.get("flags", [])

        def pop_head() -> dict:
            gone.append(turns.pop(0))
            dropped.append(gone[-1]["turnId"])
            return gone[-1]

        # maxTurns считает только ходы агента. Вытеснение — всегда с головы
        # списка (из середины ничего не выдёргивается: цепочки версий и
        # evicted.json остаются согласованными): ручные ходы в самом начале,
        # затем старейший ход агента и все ручные ходы до следующего хода агента.
        while sum(not manual(t) for t in turns) > max(1, max_turns):
            while manual(turns[0]):
                pop_head()
            pop_head()
            while turns and manual(turns[0]):
                pop_head()
        # жёсткий потолок ручных ходов на чат — тоже с головы, ходы любого вида
        while (sum(manual(t) for t in turns) > MAX_MANUAL_TURNS
               and len(turns) > 1):
            pop_head()
        self.drop_refs(dropped)
        self.save_turns(turns)            # ссылки вытесненных уже удалены
        state = {"gc": False, "dirty": bool(dropped)}

        def do_gc() -> None:
            # pending-блобы недостижимы — кэш сбрасываем только перед реальным gc
            mm = self.load_manifest()
            if mm.get("pending"):
                mm["pending"] = {}
                self.save_manifest(mm)
            try:
                self.gc()
            except GitError:
                pass                      # best effort
            state["gc"], state["dirty"] = True, False

        try:
            size = self.reachable_size()
            if size > max_bytes:
                # loose-объекты занимают больше, чем после упаковки: сначала gc
                # и повторный замер — только потом вытеснение/noContent
                do_gc()
                size = self.reachable_size()
            while size > max_bytes and len(turns) > 1:
                t = turns.pop(0)
                gone.append(t)
                dropped.append(t["turnId"])
                self.drop_refs([t["turnId"]])
                self.save_turns(turns)
                state["dirty"] = True
                size = self.reachable_size()
        except GitError:
            # замерить не удалось — решений о вытеснении не принимаем
            log.warning("changes.quota_measure_failed", turns=len(turns),
                        dropped=len(dropped))
            self.drop_exports(dropped)
            self._note_evicted(gone, turns)
            if state["dirty"]:
                do_gc()
            return bool(dropped)
        no_content = size > max_bytes
        if no_content:
            m = self.load_manifest()
            self.drop_refs([t["turnId"] for t in turns])
            self.drop_exports([t["turnId"] for t in turns])
            for t in turns:
                if t.get("_post") or t.get("_pre"):
                    t["flags"] = _uniq([*t.get("flags", []), "noContent"])
                    t["_pre"] = t["_post"] = None
            raw = sum(v[0] for v in (m.get("files") or {}).values()
                      if v[3] != MODE_LINK and v[0] <= MAX_FILE)
            self._enter_stat_only(m, {"raw": raw, "maxBytes": max_bytes})
            m["files"] = {p: [v[0], v[1], v[2], v[3], None, 0,
                              v[6] if len(v) > 6 else None]
                          for p, v in (m.get("files") or {}).items()}
            self.save_manifest(m)
            self.save_turns(turns)
            state["dirty"] = True
        self._note_evicted(gone, turns)
        self.drop_exports(dropped)
        if state["dirty"] or (not state["gc"]
                              and self.objects_size() > max_bytes):
            do_gc()
        return bool(dropped) or no_content

    # ----- чтение -----

    def find_turn(self, turn_id: str) -> tuple[dict | None, bool]:
        """(запись, gone): gone — ход старше самого старого хранимого/история
        очищена (HISTORY_GONE), иначе неизвестен (NOT_FOUND)."""
        turns = self.load_turns() if self.exists() else []
        for t in turns:
            if t["turnId"] == turn_id:
                return t, False
        if not turns or turn_id < turns[0]["turnId"]:
            return None, True
        return None, False

    def file_diff(self, turn: dict, entry: dict) -> tuple[str, bool]:
        """(diff, truncated)."""
        paths = [entry["path"]]
        if entry.get("oldPath"):
            paths.append(entry["oldPath"])
        out = self.git("diff-tree", "-p", "-M", "-r", "--no-ext-diff",
                       "--no-textconv", "--no-color", "-U3",
                       turn["_pre"], turn["_post"], "--", *paths)
        return _cut_diff(out)

    def read_blob(self, sha: str) -> bytes:
        return self.git("cat-file", "blob", sha)

    # ----- этап 2 (§24.14): цепочка версий файла, ручной ход -----

    def file_chain(self, path: str, turns: list[dict] | None = None
                   ) -> Chain | None:
        """Цепочка версий пути и позиция в ней — проигрыванием хранимых ходов
        (отдельного состояния нет: вытеснение ходов квотой само укорачивает
        цепочку). None — путь не встречается ни в одном ходе."""
        if turns is None:
            turns = self.load_turns() if self.exists() else []
        ch = Chain([], -1, False)
        known = False
        evicted = path in self.load_evicted()
        for t in turns:
            e = _match_entry(t, path)
            if e is None:
                continue
            known = True
            flags = t.get("flags", [])
            if "noContent" in flags or not t.get("_post"):
                ch = Chain([], -1, True)         # версий до этого хода нет
                continue
            tid = t["turnId"]
            large = bool(e.get("tooLarge"))
            sym = bool(e.get("symlink"))
            manual = "manual" in flags
            before = Version(e.get("_a"), e.get("_am"), large, sym, None, None,
                             tid, "before")
            if e["path"] == path:
                after = Version(e.get("_b"), e.get("_bm"), large, sym, tid,
                                "manual" if manual else "agent", tid, "after")
            else:                                # файл переименован ИЗ path
                after = Version(None, None, False, False, tid,
                                "manual" if manual else "agent", tid, "after")
            v, pos = ch.versions, ch.pos
            if manual and t.get("_op") == "restore":
                if (pos > 0 and v[pos].sha == before.sha
                        and v[pos - 1].sha == after.sha):
                    ch.pos = pos - 1             # обычный откат
                elif pos >= 0 and v[pos].sha == after.sha:
                    pass                         # откат дрейфа: позиция на месте
                else:                            # история под откатом вытеснена
                    after.turn_id = after.kind = None
                    ch = Chain([after], 0, True)
                continue
            v = v[:pos + 1]                      # «вперёд» отбрасывается
            if not v or v[-1].sha != before.sha:
                v.append(before)                 # база / правка вне ходов
            elif before.mode and v[-1].mode != before.mode:
                # права сменили вне ходов (chmod): «до» хода знает точнее
                v[-1] = replace(v[-1], mode=before.mode)
            if v[-1].sha == after.sha:
                # содержимое то же (чистое переименование, только права):
                # новой версии нет — иначе «Было» совпало бы со «Стало»
                if after.mode:
                    v[-1] = replace(v[-1], mode=after.mode)
            else:
                v.append(after)
            ch = Chain(v, len(v) - 1, False)
        if evicted:
            ch.gone = True                       # начало истории вытеснено квотой
        return ch if known else None

    # пути, чьи ходы вытеснила квота (откат «дальше» → HISTORY_GONE)
    def load_evicted(self) -> set[str]:
        e = _read_json(self.root / "evicted.json", [])
        return set(e) if isinstance(e, list) else set()

    def _note_evicted(self, dropped: list[dict], turns: list[dict]) -> None:
        """Запомнить пути вытесненных ходов; пути, которых больше нет ни в
        одном хранимом ходе, забываются (на них и так NOT_FOUND)."""
        def paths(ts):
            return {x for t in ts for e in t.get("files", [])
                    for x in (e.get("path"), e.get("oldPath")) if x}
        old = self.load_evicted()
        if not dropped and not old:
            return
        new = (old | paths(dropped)) & paths(turns)
        if new != old:
            _atomic_json(self.root / "evicted.json", sorted(new))

    def ensure_index(self) -> bool:
        """Индекс пропал (сбой записи ручного хода, порча) — пересобрать из
        манифеста (индекс обязан совпадать с ним: от него считается разница
        следующего снимка). False — хранилище без содержимого/не вышло."""
        m = self.load_manifest()
        if m.get("statOnly") or "snapNs" not in m:
            return False
        if self.index.exists():
            return True
        return self.rebuild_index(m)

    def rebuild_index(self, m: dict | None = None) -> bool:
        m = self.load_manifest() if m is None else m
        self.index.unlink(missing_ok=True)
        lines = [b"%o %s\t%s\0" % (v[3], v[4].encode(), p.encode())
                 for p, v in (m.get("files") or {}).items() if v[4]]
        try:
            if lines:
                self.git("update-index", "-z", "--add", "--index-info",
                         input=b"".join(lines))
            else:
                self.git("read-tree", "--empty")
            return True
        except GitError:
            self.index.unlink(missing_ok=True)
            return False

    def settle_large(self, v: Version) -> None:
        """tooLarge в записи хода — признак файла, а не стороны: уточнить по
        блобу (заглушка или настоящее содержимое)."""
        if v.large and v.sha:
            try:
                v.large = self.read_blob(v.sha).startswith(_PLACEHOLDER_PREFIX)
            except GitError:
                pass

    def blob_diff(self, a: str | None, b: str | None, path: str
                  ) -> tuple[str, bool]:
        """unified diff двух блобов (None — файла нет) с заголовком по path."""
        if a == b:
            return "", False
        empty = self._write_blob(b"")
        out = self.git("diff", "--no-ext-diff", "--no-textconv", "--no-color",
                       "-U3", a or empty, b or empty)
        i = out.find(b"\n@@")
        if not out.startswith(b"@@") and i < 0:
            return "", False                     # бинарные / без отличий
        body = out if out.startswith(b"@@") else out[i + 1:]
        pa = f"a/{path}" if a else "/dev/null"
        pb = f"b/{path}" if b else "/dev/null"
        head = f"diff --git a/{path} b/{path}\n--- {pa}\n+++ {pb}\n"
        return _cut_diff(head.encode() + body)

    def record_manual(self, path: str, turn_id: str, op: str,
                      before: tuple[str | None, int | None],
                      after: tuple[str | None, int | None],
                      st_after: os.stat_result | None, *,
                      before_large: bool = False) -> dict:
        """Ручной ход (откат/сохранение): деревья «до»/«после» = текущее
        дерево снимка с подменой ОДНОГО пути (before — что было на диске перед
        записью, after — что записано). Индекс, CURRENT_REF и манифест
        обновляются, чтобы следующий ход агента не увидел дрейфа. GitError —
        хранилище не в режиме содержимого/сбой git."""
        self._known = None
        m = self.load_manifest()
        if m.get("statOnly") or not self.index.exists():
            raise GitError("no content store")
        pb = path.encode()

        def put(side: tuple[str | None, int | None]) -> str:
            sha, mode = side
            if sha is None:
                line = b"0 %s\t%s\0" % (ZERO_SHA.encode(), pb)
            else:
                line = b"%o %s\t%s\0" % (mode or MODE_FILE, sha.encode(), pb)
            self.git("update-index", "-z", "--index-info", input=line)
            return self.git("write-tree").decode().strip()

        pre = put(before)
        post = put(after)
        self.git("update-ref", "--stdin", input=(
            f"update {CURRENT_REF} {post}\n"
            f"update refs/turns/{turn_id}/pre {pre}\n"
            f"update refs/turns/{turn_id}/post {post}\n").encode())
        files = m.get("files") or {}
        key = _stat_key(st_after) if st_after is not None else None
        if after[0] is None or key is None:
            files.pop(path, None)
        else:
            files[path] = [key[0], key[1], key[2], key[3], after[0], 0, key[4]]
        m["files"] = files
        if isinstance(m.get("pending"), dict):
            m["pending"].pop(path, None)
        self.save_manifest(m)
        now = time.time()
        large = frozenset({path}) if before_large else frozenset()
        info = TurnInfo(turn_id, None, now, now, ["manual"], drift=0)
        return self.record_turn(
            info, Snap(pre, {}, large, 0, 0, 0, 0),
            Snap(post, {}, frozenset(), 0, 0, 0, 0), extra={"_op": op})


def _cut_diff(out: bytes) -> tuple[str, bool]:
    truncated = False
    if len(out) > DIFF_MAX_BYTES:
        out = out[:DIFF_MAX_BYTES]
        truncated = True
    lines = out.split(b"\n")
    if len(lines) > DIFF_MAX_LINES:
        out = b"\n".join(lines[:DIFF_MAX_LINES])
        truncated = True
    return out.decode("utf-8", "replace"), truncated


def _drift(old_files: dict, stat_map: dict, new_files: dict | None) -> int:
    """Сколько файлов отличается от прошлого снимка (по sha, где оба есть, иначе по stat)."""
    n = 0
    for p in set(old_files) | set(stat_map):
        o = old_files.get(p)
        s = stat_map.get(p)
        if o is None or s is None:
            n += 1
            continue
        if o[3] != s[3]:
            n += 1
            continue
        nsha = new_files[p][4] if new_files is not None and p in new_files else None
        if o[4] and nsha:
            n += o[4] != nsha
        else:
            n += _ekey(o) != tuple(s)
    return n


def _uniq(xs: list[str]) -> list[str]:
    seen: list[str] = []
    for x in xs:
        if x not in seen:
            seen.append(x)
    return seen


def public_turn(rec: dict) -> dict:
    """Запись хода без внутренних полей (_pre/_post, _a/_b у файлов)."""
    out = {k: v for k, v in rec.items() if not k.startswith("_")}
    out["files"] = [{k: v for k, v in f.items() if not k.startswith("_")}
                    for f in rec.get("files", [])]
    return out
