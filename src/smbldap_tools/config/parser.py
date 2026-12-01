# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

r"""Parser for the legacy shell-style smbldap.conf format.

Grammar per line:  key="value"   (double quotes, backslash escapes honored)
                   key='value'   (literal)
                   key=value     (unquoted)
Lines starting with # and trailing " # comment" outside quotes are ignored.
No eval, no includes, no command execution — deliberately unlike the Perl original.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

log = logging.getLogger(__name__)

BS = chr(92)    # backslash, built without a literal backslash in source
NL = chr(10)    # newline
TAB = chr(9)    # tab
WS = BS + "s"   # the two-character regex sequence backslash-s

_KEY_RE = re.compile("^([A-Za-z_][A-Za-z0-9_]*)" + WS + "*=" + WS + "*(.*)$")


class ConfigParseError(ValueError):
    def __init__(self, source: str, line_no: int, raw_line: str, message: str):
        self.source, self.line_no, self.raw_line = source, line_no, raw_line
        super().__init__(f"{source}:{line_no}: {message}: {raw_line!r}")


def _strip_comment(text: str) -> str:
    quote = None
    escaped = False
    for i, ch in enumerate(text):
        if escaped:
            escaped = False
        elif ch == BS and quote == '"':
            escaped = True
        elif quote:
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1] in (" ", TAB)):
            return text[:i]
    return text


_DQ_ESCAPES = {'"': '"', BS: BS, "$": "$", "n": NL, "t": TAB}


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        inner, out, i = value[1:-1], [], 0
        while i < len(inner):
            if inner[i] == BS and i + 1 < len(inner):
                out.append(_DQ_ESCAPES.get(inner[i + 1], inner[i + 1]))
                i += 2
            else:
                out.append(inner[i])
                i += 1
        return "".join(out)
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1]
    return value


def parse_text(text: str, source: str = "<string>") -> dict[str, str]:
    result: dict[str, str] = {}
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = _strip_comment(line).strip()
        if not line:
            continue
        m = _KEY_RE.match(line)
        if not m:
            raise ConfigParseError(source, line_no, raw, 'expected key="value"')
        key, value = m.group(1), _unquote(m.group(2))
        if key in result:
            log.warning("%s:%d: duplicate key %r, last value wins", source, line_no, key)
        result[key] = value
    return result


def parse_file(path: str | Path) -> dict[str, str]:
    p = Path(path)
    return parse_text(p.read_text(encoding="utf-8"), source=str(p))