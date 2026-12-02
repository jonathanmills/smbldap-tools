# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""smbldap user info: show or change your own name, phones and shell
(smbldap-userinfo). Root may name any user and uses the admin bind; a
normal user binds as themselves (asked for their password)."""
from __future__ import annotations

import argparse
import getpass
import sys

from .. import userinfo
from ..ldap_client import LdapError
from ..models import Directory
from ..caches import Invalidation
from . import common
from .read import _days, _local


def add_user_info_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-f", dest="name", metavar="NAME", help="full name")
    p.add_argument("-r", dest="office", metavar="ROOM", help="room number")
    p.add_argument("-w", dest="wphone", metavar="PHONE", help="work phone")
    p.add_argument("-h", dest="hphone", metavar="PHONE", help="home phone (help is -?)")
    p.add_argument("-o", dest="other", metavar="TEXT", help="other information")
    p.add_argument("-s", dest="shell", metavar="SHELL", help="login shell")
    p.add_argument("-l", dest="list", action="store_true", help="only show the information")
    p.add_argument("-v", dest="verbose", action="store_true", help="show the changes made")
    p.add_argument("user", nargs="?", help="login name (default: yourself; others: root only)")


def _fail(message: str, code: int = common.EXIT_LDAP) -> int:
    print(f"{common.PROG}: {message}", file=sys.stderr)
    return code


def _ask(values: dict[str, str]) -> dict[str, str]:
    """Interactive mode (no options): Enter keeps a value, blanks clear it."""
    print("Enter the new value, or press ENTER for the default")
    new = {}
    for field in ("shell",) + userinfo.FIELDS:
        try:
            answer = input(f" {userinfo.LABELS[field]} [{values[field]}]: ")
        except EOFError:
            answer = ""
        if answer == "":
            continue
        new[field] = "" if (answer.strip() == "" and field != "shell") else answer.strip()
    return new


def cmd_user_info(args: argparse.Namespace) -> int:
    root = common.is_root()
    login = common.current_login()
    user = args.user or login
    if not root and user != login:
        return _fail("only root can change another user's information")

    given = {f: getattr(args, f) for f in ("shell",) + userinfo.FIELDS
             if getattr(args, f) is not None}
    try:
        for field, value in given.items():
            userinfo.check_value(field, value)
        if "shell" in given:
            userinfo.check_shell(given["shell"], root, userinfo.allowed_shells())
    except ValueError as exc:
        return _fail(str(exc), common.EXIT_CONFIG)

    cfg = common.load(args, require_bind=root)
    if root:
        session = common.connect(cfg, write=not args.list)
    else:
        dn = common.own_dn(cfg, user)
        password = getpass.getpass("UNIX password: ")
        try:
            session = common.connect_as(cfg, dn, password)
        except LdapError:
            return _fail("authentication failure")

    with session:
        d = Directory(session, cfg.values)
        entry = d.user(user)
        if entry is None:
            return _fail(f"user {user} doesn't exist")
        user = d.login_name(entry) or user
        if args.list:
            print(chr(10).join(userinfo.format_info(
                entry, lambda v: _days(v), lambda v: _local(v, True))))
            return common.EXIT_OK

        if not given:
            print(f"Changing the user information for {user}")
            given = _ask(userinfo.current_values(entry))
            try:
                if given.get("shell"):
                    userinfo.check_shell(given["shell"], root, userinfo.allowed_shells())
            except ValueError as exc:
                return _fail(str(exc), common.EXIT_CONFIG)
        try:
            update = userinfo.plan_update(entry, user, given, ad=d.ad)
        except ValueError as exc:
            return _fail(str(exc), common.EXIT_CONFIG)
        if args.verbose:
            for op, attr, values in update.changes:
                print(f"{attr}: {', '.join(values) if values else '(removed)'}")
        if not update.changes:
            print("nothing to change")
            return common.EXIT_OK
        session.modify(entry.dn, update.changes)
    common.invalidate_caches(cfg, Invalidation().add_users(user))
    print("LDAP updated")
    return common.EXIT_OK


COMMANDS = {
    ("user", "info"): (add_user_info_args, cmd_user_info),
}
