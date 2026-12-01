# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Resolve configuration file locations, mirroring legacy env-var behavior."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

SYSTEM_CONF_DIR = Path("/etc/smbldap-tools")
DEFAULT_SMB_CONF = Path("/etc/samba/smb.conf")
DEFAULT_SAMBA_BINDIR = Path("/usr/bin")


@dataclass(frozen=True)
class ConfigPaths:
    main_conf: Path
    bind_conf: Path
    smb_conf: Path
    samba_bindir: Path
    searched: tuple[Path, ...]  # every main-conf candidate, for error messages


def resolve_paths(env: dict | None = None) -> ConfigPaths:
    env = os.environ if env is None else env

    searched = (SYSTEM_CONF_DIR / "smbldap.conf", Path("smbldap.conf").resolve())
    main_conf = Path(env["SMBLDAP_CONF"]) if env.get("SMBLDAP_CONF") else next(
        (p for p in searched if p.is_file()), searched[0]
    )

    if env.get("SMBLDAP_BIND_CONF"):
        bind_conf = Path(env["SMBLDAP_BIND_CONF"])
    else:
        bind_conf = main_conf.parent / "smbldap_bind.conf"

    smb_conf = Path(
        env.get("SMBLDAP_SMB_CONF") or env.get("SMB_CONF_PATH") or DEFAULT_SMB_CONF
    )
    samba_bindir = Path(env.get("SMBLDAP_SAMBA_BINDIR") or DEFAULT_SAMBA_BINDIR)

    return ConfigPaths(main_conf, bind_conf, smb_conf, samba_bindir, searched)