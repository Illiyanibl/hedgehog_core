"""§app_domain (§25.4): нормализация и проверка домена пользователя и имени
приложения. Чистые функции, сети нет.

Public Suffix List — снимок `hedgehog/psl/public_suffix_list.dat` в репозитории
(обновляется вручную заменой файла; во время работы сервер за ним в сеть не
ходит). IDN — библиотека `idna` (UTS 46, нестрогая совместимость выключена).
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path

import idna

PSL_FILE = Path(__file__).resolve().parent.parent / "psl" / "public_suffix_list.dat"

MAX_DOMAIN_LEN = 253
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
_PORT_RE = re.compile(r":\d*$")
# Зоны, которые в публичном DNS не живут (RFC 2606/6761/6762, ICANN .internal).
_FORBIDDEN_EXACT = frozenset({"localhost"})
_FORBIDDEN_TLDS = frozenset({"local", "localhost", "internal", "arpa", "test",
                             "invalid"})
# Метка, которой сервер проверяет wildcard (25.2) — приложению не выдаётся.
CHECK_LABEL_PREFIX = "hh-check-"


class InvalidDomain(ValueError):
    """Ввод не проходит 25.4; reason — стабильный код причины."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ---------- Public Suffix List ----------

def _rule_to_ascii(rule: str) -> str | None:
    out = []
    for label in rule.split("."):
        if label == "*":
            out.append(label)
            continue
        if label.isascii():
            out.append(label.lower())
            continue
        try:
            out.append(idna.encode(label, uts46=True).decode("ascii"))
        except idna.IDNAError:
            try:                      # редкие метки вне IDNA 2008 — как в DNS
                out.append(label.encode("idna").decode("ascii"))
            except UnicodeError:
                return None
    return ".".join(out)


def parse_psl(text: str) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Текст списка → (точные правила, wildcard-основания, исключения), ASCII."""
    exact, wild, exc = set(), set(), set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        rule = line.split()[0]
        is_exc = rule.startswith("!")
        if is_exc:
            rule = rule[1:]
        rule = _rule_to_ascii(rule.strip("."))
        if not rule:
            continue
        if is_exc:
            exc.add(rule)
        elif rule.startswith("*."):
            wild.add(rule[2:])
        else:
            exact.add(rule)
    return frozenset(exact), frozenset(wild), frozenset(exc)


@lru_cache(maxsize=1)
def _psl() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    return parse_psl(PSL_FILE.read_text(encoding="utf-8"))


def is_public_suffix(domain: str) -> bool:
    """Домен (ASCII, нижний регистр) целиком является публичным суффиксом."""
    exact, wild, exc = _psl()
    if domain in exc:
        return False
    if domain in exact:
        return True
    _, _, parent = domain.partition(".")
    if parent and parent in wild:
        return True
    return "." not in domain         # правило по умолчанию «*»: одиночная метка


def registrable_domain(host: str) -> str:
    """Регистрируемый домен хоста (публичный суффикс + одна метка): по нему
    Let's Encrypt считает недельную квоту сертификатов."""
    labels = host.split(".")
    for i in range(len(labels)):
        if is_public_suffix(".".join(labels[i:])):
            return ".".join(labels[max(i - 1, 0):])
    return host


APP_NAME_RE = _LABEL_RE


# ---------- домен ----------

def _strip_decorations(raw: str) -> str:
    s = "".join(raw.split())                       # пробелы — все, не только края
    s = _SCHEME_RE.sub("", s)
    for sep in ("/", "?", "#"):
        s = s.split(sep, 1)[0]
    s = s.rsplit("@", 1)[-1]                       # user:pass@
    if s.startswith("["):                          # [IPv6]:порт
        raise InvalidDomain("ip_literal")
    if s.count(":") > 1:                           # голый IPv6
        raise InvalidDomain("ip_literal")
    s = _PORT_RE.sub("", s)
    if s.endswith("."):
        s = s[:-1]
    return s


def normalize_domain(raw: str) -> tuple[str, str]:
    """Ввод пользователя → (домен в punycode, отображаемый Unicode-вид).
    Нарушение правил 25.4 → InvalidDomain."""
    if not isinstance(raw, str):
        raise InvalidDomain("empty")
    s = _strip_decorations(raw)
    if not s:
        raise InvalidDomain("empty")
    if "*" in s:
        raise InvalidDomain("wildcard")
    try:
        ipaddress.ip_address(s)
    except ValueError:
        pass
    else:
        raise InvalidDomain("ip_literal")
    if any(label.startswith("_") for label in s.split(".")):
        raise InvalidDomain("service_label")
    if any(not label for label in s.split(".")):
        raise InvalidDomain("bad_label")
    try:
        ascii_domain = idna.encode(s, uts46=True, std3_rules=True).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        raise InvalidDomain("bad_label") from None
    ascii_domain = ascii_domain.lower()
    labels = ascii_domain.split(".")
    if len(ascii_domain) > MAX_DOMAIN_LEN:
        raise InvalidDomain("too_long")
    if any(not _LABEL_RE.match(label) for label in labels):
        raise InvalidDomain("bad_label")
    if len(labels) < 2:
        raise InvalidDomain("localhost" if ascii_domain in _FORBIDDEN_EXACT
                            else "single_label")
    if labels[-1].isdigit():                       # 1.2.3.4 / 10.1 — не имя
        raise InvalidDomain("ip_literal")
    if labels[-1] in _FORBIDDEN_TLDS:
        raise InvalidDomain("reserved_zone")
    if is_public_suffix(ascii_domain):
        raise InvalidDomain("public_suffix")
    try:
        display = idna.decode(ascii_domain)
    except (idna.IDNAError, UnicodeError):
        display = ascii_domain
    return ascii_domain, display


# ---------- имя приложения (поддомен) ----------

def normalize_app_name(raw: str, domain: str) -> str:
    """Имя приложения → одна метка поддомена (punycode). Точки, служебные
    метки, метка проверки wildcard и превышение длины хоста → InvalidDomain."""
    s = "".join(str(raw).split())
    if not s:
        raise InvalidDomain("empty")
    if "." in s or "*" in s or s.startswith("_"):
        raise InvalidDomain("bad_label")
    try:
        label = idna.encode(s, uts46=True, std3_rules=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError):
        raise InvalidDomain("bad_label") from None
    if not _LABEL_RE.match(label):
        raise InvalidDomain("bad_label")
    if label.startswith(CHECK_LABEL_PREFIX):
        raise InvalidDomain("service_label")
    if len(label) + 1 + len(domain) > MAX_DOMAIN_LEN:
        raise InvalidDomain("too_long")
    return label
