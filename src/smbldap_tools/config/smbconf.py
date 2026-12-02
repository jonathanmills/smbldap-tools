# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Settings taken from Samba when smbldap.conf leaves them empty.

As in Perl's get_parameter(), a key that is missing or empty in
smbldap.conf falls back to the [global] section of smb.conf (workgroup,
ldap suffix, ...), and an empty SID to `net getlocalsid`. Unlike Perl, a
missing smb.conf or a failing `net` is not fatal by itself: the commands
that need the value report it.
"""
from __future__ import annotations

import logging
import re
import subprocess
from pathlib import Path

log = logging.getLogger(__name__)

BS = chr(92)

#: smbldap.conf key -> smb.conf [global] parameter (Perl get_parameter calls)
SMB_CONF_KEYS = {
    "sambaDomain": "workgroup",
    "suffix": "ldap suffix",
    "usersdn": "ldap user suffix",
    "groupsdn": "ldap group suffix",
    "computersdn": "ldap machine suffix",
    "idmapdn": "ldap idmap suffix",
}

_NET_SID_RE = re.compile("^SID for domain " + BS + "S+ is: (" + BS + "S+)$")


def normalize(name: str) -> str:
    """Samba ignores case and all whitespace in parameter and section names."""
    return "".join(name.split()).lower()


def parse_smb_conf(text: str) -> dict[str, str]:
    """The [global] parameters of an smb.conf, keyed by normalize(name).

    Comments start with # or ;, a trailing backslash continues a line
    (without the next line's indentation), only the first "=" separates
    name and value. Includes are not followed
    (Perl did not either)."""
    params: dict[str, str] = {}
    in_global = False
    pending = ""
    for raw in text.splitlines():
        if pending:
            raw = raw.lstrip()  # Samba eats the continuation line's indentation
        if raw.endswith(BS):
            pending += raw[:-1]
            continue
        line = (pending + raw).strip()
        pending = ""
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            in_global = normalize(line.partition("]")[0][1:]) == "global"
            continue
        if not in_global or "=" not in line:
            continue
        name, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        params[normalize(name)] = value
    return params


def read_smb_conf(path: Path) -> dict[str, str]:
    """parse_smb_conf() of a file; {} if it cannot be read."""
    try:
        return parse_smb_conf(path.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        log.debug("cannot read %s: %s", path, exc)
        return {}


def local_sid(samba_bindir: Path) -> str | None:
    """The domain SID from `net getlocalsid`, or None (no Samba, not root,
    no SID generated yet...)."""
    try:
        result = subprocess.run([str(samba_bindir / "net"), "getlocalsid"], capture_output=True,
                                text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("net getlocalsid: %s", exc)
        return None
    for line in result.stdout.splitlines():
        m = _NET_SID_RE.match(line.strip())
        if m:
            return m.group(1)
    log.debug("net getlocalsid gave no SID: %s", (result.stderr or result.stdout).strip())
    return None


def fill_from_samba(raw: dict[str, str], smb_conf: Path,
                    samba_bindir: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Fill the empty keys of a parsed smbldap.conf from Samba.

    Returns (values, sources); sources maps each filled key to where its
    value came from, for `config show`."""
    values = dict(raw)
    sources: dict[str, str] = {}
    missing = [key for key in SMB_CONF_KEYS if not values.get(key)]
    if missing:
        params = read_smb_conf(smb_conf)
        for key in missing:
            value = params.get(normalize(SMB_CONF_KEYS[key]), "")
            if value:
                values[key] = value
                sources[key] = f"{smb_conf} ({SMB_CONF_KEYS[key]})"
    if not values.get("SID"):
        sid = local_sid(samba_bindir)
        if sid:
            values["SID"] = sid
            sources["SID"] = f"{samba_bindir / 'net'} getlocalsid"
    return values, sources
