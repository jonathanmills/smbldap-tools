# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Minimal LDIF (RFC 2849) reading and writing for content records.

Supports what smbldap-populate needs: dn/attribute lines, base64 values
("::"), folded lines, comments, "version: 1" and "changetype: add".
Change records other than add, and URL values (":<"), are rejected.
Values that are not valid UTF-8 are kept as bytes.
"""
from __future__ import annotations

import base64

NL = chr(10)
CR = chr(13)
FOLD_WIDTH = 76

Value = str | bytes
Record = tuple[str, dict[str, list[Value]]]


class LdifError(ValueError):
    def __init__(self, line_no: int, message: str):
        self.line_no = line_no
        super().__init__(f"LDIF line {line_no}: {message}")


def _unfold(text: str) -> list[tuple[int, str]]:
    """Logical lines with the number of their first physical line."""
    lines: list[tuple[int, str]] = []
    for no, raw in enumerate(text.splitlines(), 1):
        if raw.startswith(" ") and lines:
            first, prev = lines[-1]
            lines[-1] = (first, prev + raw[1:])
        else:
            lines.append((no, raw))
    return lines


def _value(no: int, rest: str) -> Value:
    if rest.startswith(":"):
        try:
            raw = base64.b64decode(rest[1:].strip(), validate=True)
        except ValueError as exc:
            raise LdifError(no, f"bad base64 value: {exc}") from exc
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw
    if rest.startswith("<"):
        raise LdifError(no, "URL values (':<') are not supported")
    return rest.lstrip(" ")


def parse(text: str) -> list[Record]:
    records: list[Record] = []
    dn: str | None = None
    attrs: dict[str, list[Value]] = {}

    def finish() -> None:
        nonlocal dn, attrs
        if dn is not None:
            records.append((dn, attrs))
        dn, attrs = None, {}

    for no, line in _unfold(text):
        if line.startswith("#"):
            continue
        if not line.strip():
            finish()
            continue
        name, sep, rest = line.partition(":")
        if not sep or not name.strip():
            raise LdifError(no, f"expected 'attribute: value', got {line!r}")
        name = name.strip()
        value = _value(no, rest)
        if dn is None:
            if name.lower() == "version" and not records:
                continue
            if name.lower() != "dn":
                raise LdifError(no, f"a record must start with 'dn:', got {name!r}")
            if isinstance(value, bytes):
                raise LdifError(no, "the DN is not valid UTF-8")
            dn = value
            continue
        if name.lower() == "changetype":
            if value != "add":
                raise LdifError(no, f"only 'changetype: add' is supported, got {value!r}")
            continue
        for key in attrs:
            if key.lower() == name.lower():
                attrs[key].append(value)
                break
        else:
            attrs[name] = [value]
    finish()
    return records


def _is_safe(value: str) -> bool:
    """RFC 2849 SAFE-STRING (ASCII, no NUL/LF/CR, no leading space ':' '<',
    and no trailing space, which some tools would drop)."""
    if not value:
        return True
    if value[0] in " :<" or value.endswith(" "):
        return False
    return all(0 < ord(c) < 128 and c not in (NL, CR) for c in value)


def _fold(line: str) -> list[str]:
    if len(line) <= FOLD_WIDTH:
        return [line]
    parts = [line[:FOLD_WIDTH]]
    rest = line[FOLD_WIDTH:]
    while rest:
        parts.append(" " + rest[:FOLD_WIDTH - 1])
        rest = rest[FOLD_WIDTH - 1:]
    return parts


def _line(name: str, value: Value) -> list[str]:
    if isinstance(value, str) and _is_safe(value):
        return _fold(f"{name}: {value}")
    raw = value if isinstance(value, bytes) else value.encode("utf-8")
    return _fold(f"{name}:: {base64.b64encode(raw).decode('ascii')}")


def dump(records: list[Record]) -> str:
    out = ["version: 1", ""]
    for dn, attrs in records:
        out += _line("dn", dn)
        for name, values in attrs.items():
            for value in (values if isinstance(values, list) else [values]):
                out += _line(name, value)
        out.append("")
    return NL.join(out)
