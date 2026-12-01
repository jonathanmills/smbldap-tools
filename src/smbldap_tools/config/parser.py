# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Parser for the legacy shell-style smbldap.conf format.

Same rules as the Perl read_parameter(), so existing files mean the same:

    key="value"   everything between the first and the LAST double quote,
                  taken literally: no escape processing, so a UNC path
                  such as userSmbHome="<bs><bs>PDC-SRV<bs>%U" keeps all its
                  backslashes (<bs>), and passwords may contain them
    key='value'   the same with single quotes
    key=value     unquoted: the rest of the line, minus a " # comment"

Lines whose first non-blank character is "#" or ";" are comments; text
after the closing quote is ignored. No eval, no includes, no command
execution.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

log = logging.getLogger(__name__)

BS = chr(92)    # backslash, built without a literal backslash in source
TAB = chr(9)    # tab
WS = BS + "s"   # the two-character regex sequence backslash-s

_KEY_RE = re.compile("^([A-Za-z_][A-Za-z0-9_]*)" + WS + "*=" + WS + "*(.*)$")


class ConfigParseError(ValueError):
    def __init__(self, source: str, line_no: int, raw_line: str, message: str):
        self.source, self.line_no, self.raw_line = source, line_no, raw_line
        super().__init__(f"{source}:{line_no}: {message}: {raw_line!r}")


def _strip_comment(text: str) -> str:
    """Drop a ' # comment' (a "#" at the start or after whitespace)."""
    for i, ch in enumerate(text):
        if ch == "#" and (i == 0 or text[i - 1] in (" ", TAB)):
            return text[:i]
    return text


def _value(rest: str) -> str | None:
    """The value part after '='; None if a quote is never closed."""
    rest = rest.strip()
    if rest[:1] in ('"', "'"):
        quote = rest[0]
        end = rest.rfind(quote)
        if end == 0:
            return None
        return rest[1:end]
    return _strip_comment(rest).strip()


def parse_text(text: str, source: str = "<string>") -> dict[str, str]:
    result: dict[str, str] = {}
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = _KEY_RE.match(line)
        if not m:
            raise ConfigParseError(source, line_no, raw, 'expected key="value"')
        key, value = m.group(1), _value(m.group(2))
        if value is None:
            raise ConfigParseError(source, line_no, raw, "unterminated quote")
        if key in result:
            log.warning("%s:%d: duplicate key %r, last value wins", source, line_no, key)
        result[key] = value
    return result


def parse_file(path: str | Path) -> dict[str, str]:
    p = Path(path)
    return parse_text(p.read_text(encoding="utf-8"), source=str(p))
