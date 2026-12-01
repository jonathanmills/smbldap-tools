# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Bind credentials from smbldap_bind.conf, with env overrides and redaction."""
from __future__ import annotations

import logging
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from .parser import parse_file
from .paths import ConfigPaths
from .schema import ConfigError

log = logging.getLogger(__name__)


class SecretStr(str):
    """A str that hides its value in repr(), str() and format()/f-strings.

    Use reveal() at the single point where the real value is needed
    (the LDAP bind). Note that str operations such as concatenation or
    slicing return plain str and therefore expose the value.
    """

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return format("<redacted>", spec)

    def reveal(self) -> str:
        return str.__str__(self)


@dataclass(frozen=True)
class BindCredentials:
    master_dn: str
    master_pw: SecretStr
    slave_dn: str
    slave_pw: SecretStr

    def __repr__(self) -> str:
        return (
            f"BindCredentials(master_dn={self.master_dn!r}, master_pw=<redacted>, "
            f"slave_dn={self.slave_dn!r}, slave_pw=<redacted>)"
        )


def load_bind_credentials(paths: ConfigPaths, env: dict | None = None) -> BindCredentials:
    env = os.environ if env is None else env
    master_dn = env.get("SMBLDAP_MASTER_DN")
    master_pw = env.get("SMBLDAP_MASTER_PW")
    slave_dn = env.get("SMBLDAP_SLAVE_DN")
    slave_pw = env.get("SMBLDAP_SLAVE_PW")

    if not (master_dn and master_pw):
        if not paths.bind_conf.is_file():
            raise ConfigError(
                f"bind credentials not found: set SMBLDAP_MASTER_DN/SMBLDAP_MASTER_PW "
                f"or provide {paths.bind_conf}"
            )
        mode = stat.S_IMODE(paths.bind_conf.stat().st_mode)
        if mode & 0o077:
            log.warning("%s is group/world-accessible (mode %o); chmod 600 recommended",
                        paths.bind_conf, mode)
        bind = parse_file(paths.bind_conf)
        master_dn = master_dn or bind.get("masterDN")
        master_pw = master_pw or bind.get("masterPw")
        slave_dn = slave_dn or bind.get("slaveDN", master_dn)
        slave_pw = slave_pw or bind.get("slavePw", master_pw)

    if not (master_dn and master_pw):
        raise ConfigError("masterDN/masterPw missing (bind conf or env)")
    return BindCredentials(master_dn, SecretStr(master_pw or ""),
                           slave_dn or master_dn, SecretStr(slave_pw or master_pw or ""))