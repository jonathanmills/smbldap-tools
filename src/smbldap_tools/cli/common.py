# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Helpers shared by command handlers: exit codes, config loading, LDAP access."""
from __future__ import annotations

import argparse
import os
import subprocess

from ..config import Config, ConfigError, load_config
from ..ldap_client import LdapClient, Session

EXIT_OK = 0
EXIT_LDAP = 1
EXIT_CONFIG = 2
EXIT_NOT_IMPLEMENTED = 3

PROG = "smbldap"


def load(args: argparse.Namespace, require_bind: bool = True) -> Config:
    env = dict(os.environ)
    if getattr(args, "config", None):
        env["SMBLDAP_CONF"] = args.config
    try:
        return load_config(env, require_bind=require_bind)
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read configuration: {exc}") from exc


def connect(cfg: Config, write: bool = False) -> Session:
    """Bound session: master for writes, slave (replica) for reads.
    Tests replace this function to inject a mock directory."""
    client = LdapClient(cfg)
    return client.connect_master() if write else client.connect_slave()


def nscd_invalidate(cfg: Config, database: str) -> None:
    """Flush the nscd cache for `database` ("passwd", "group") after a change,
    like the Perl nsc_invalidate(). Silently skipped if nscd is not configured
    or not installed; failures are ignored (the cache expires anyway)."""
    path = cfg.values.nscd
    if not path or not os.access(path, os.X_OK):
        return
    try:
        subprocess.run([path, "-i", database], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def is_root() -> bool:
    return os.geteuid() == 0


def current_login() -> str:
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def connect_as(cfg: Config, dn: str, password: str) -> Session:
    """Bound session on the master as `dn` (tests replace this too)."""
    return LdapClient(cfg).connect_as(dn, password)


def connect_anonymous(cfg: Config) -> Session:
    """Anonymous session (tests replace this)."""
    return LdapClient(cfg).connect_anonymous()


def own_dn(cfg: Config, user: str) -> str:
    """The DN a normal user binds as: looked up anonymously, as Perl's
    smbldap-userinfo did, so accounts below sub-OUs work; if anonymous
    search is not allowed (or finds nothing), uid=<user>,<usersdn>."""
    from ..ldap_client import LdapError
    from ..models import Directory, ModelError, escape_rdn_value
    try:
        with connect_anonymous(cfg) as session:
            entry = Directory(session, cfg.values).user(user)
        if entry is not None:
            return entry.dn
    except (LdapError, ModelError):
        pass
    return f"uid={escape_rdn_value(user)},{cfg.values.usersdn}"
