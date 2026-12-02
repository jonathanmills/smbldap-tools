# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Legacy command names (smbldap-useradd, ...) as thin argv translators.

Each shim only prepends the subcommand path and calls cli.main(); there is
no per-shim logic, so every operation has exactly one implementation.
"""
from __future__ import annotations

import sys
from typing import Callable

from . import main


def _shim(*prefix: str) -> Callable[[], int]:
    def run() -> int:
        return main([*prefix, *sys.argv[1:]])
    run.__name__ = "smbldap-" + "".join(prefix)
    run.__doc__ = f"Legacy alias for: smbldap {' '.join(prefix)}"
    return run


#: legacy command name -> subcommand path (also used for man pages and completion)
LEGACY_NAMES: dict[str, tuple[str, ...]] = {
    "smbldap-useradd": ("user", "add"), "smbldap-userdel": ("user", "del"),
    "smbldap-usermod": ("user", "mod"), "smbldap-usershow": ("user", "show"),
    "smbldap-userlist": ("user", "list"), "smbldap-userinfo": ("user", "info"),
    "smbldap-groupadd": ("group", "add"), "smbldap-groupdel": ("group", "del"),
    "smbldap-groupmod": ("group", "mod"), "smbldap-groupshow": ("group", "show"),
    "smbldap-grouplist": ("group", "list"), "smbldap-populate": ("populate",),
    "smbldap-passwd": ("passwd",),
    "smbldap-migrate-unix-accounts": ("migrate", "unix-accounts"),
    "smbldap-migrate-unix-groups": ("migrate", "unix-groups"),
    "smbldap-migrate-pwdump-accounts": ("migrate", "pwdump-accounts"),
    "smbldap-migrate-pwdump-groups": ("migrate", "pwdump-groups"),
}

useradd = _shim("user", "add")
userdel = _shim("user", "del")
usermod = _shim("user", "mod")
usershow = _shim("user", "show")
userlist = _shim("user", "list")
userinfo = _shim("user", "info")
groupadd = _shim("group", "add")
groupdel = _shim("group", "del")
groupmod = _shim("group", "mod")
groupshow = _shim("group", "show")
grouplist = _shim("group", "list")
populate = _shim("populate")
passwd = _shim("passwd")
migrate_unix_accounts = _shim("migrate", "unix-accounts")
migrate_unix_groups = _shim("migrate", "unix-groups")
migrate_pwdump_accounts = _shim("migrate", "pwdump-accounts")
migrate_pwdump_groups = _shim("migrate", "pwdump-groups")
