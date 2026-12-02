# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""smbldap passwd: set a user's Unix and/or Samba password (smbldap-passwd).

As root: the admin bind from smbldap_bind.conf, any user, optional -p
(password from stdin). As a normal user: only your own password; you are
asked for the current one and the change is made with your own bind
(your DN is looked up anonymously, falling back to uid=<you>,<usersdn>),
so the server's ACLs decide.
"""
from __future__ import annotations

import argparse
import getpass
import sys
import time

from ..ldap_client import LdapError
from ..models import Directory, ModelError
from ..passwords import password_plan, run_smbpasswd
from ..caches import Invalidation
from . import common


def add_passwd_args(p: argparse.ArgumentParser) -> None:
    which = p.add_mutually_exclusive_group()
    which.add_argument("-s", dest="samba_only", action="store_true",
                       help="change only the Samba password")
    which.add_argument("-u", dest="unix_only", action="store_true",
                       help="change only the Unix password")
    p.add_argument("-B", dest="must_change", action="store_true",
                   help="user must change the Samba password at next logon")
    p.add_argument("-p", dest="stdin", action="store_true",
                   help="read the new password from stdin, without confirmation (root only)")
    p.add_argument("user", nargs="?", help="login name (default: yourself; others: root only)")


def _fail(message: str) -> int:
    print(f"{common.PROG}: {message}", file=sys.stderr)
    return common.EXIT_LDAP


def _new_password(from_stdin: bool) -> str:
    if from_stdin:
        line = sys.stdin.readline()
        return line[:-1] if line.endswith(chr(10)) else line
    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Retype new password: "):
        raise ModelError("new passwords don't match")
    return first


def _ad_password(new: str) -> bytes:
    """AD's unicodePwd value: the password in quotes, UTF-16LE."""
    return ('"' + new + '"').encode("utf-16-le")


def _change_ad_password(session, entry, user: str, root: bool, args: argparse.Namespace,
                        old: str | None) -> int:
    """Active Directory: unicodePwd (an admin reset replaces it; a user's own
    change deletes the old value and adds the new one, as AD requires)."""
    print(f"Changing password for {user}")
    sys.stdout.flush()
    new = _new_password(root and args.stdin)
    if not new:
        return _fail("the new password must not be empty; nothing was changed")
    if root:
        session.modify(entry.dn, [("replace", "unicodePwd", [_ad_password(new)])])
    else:
        session.modify(entry.dn, [("delete", "unicodePwd", [_ad_password(old)]),
                                  ("add", "unicodePwd", [_ad_password(new)])])
    if args.must_change:
        session.modify(entry.dn, [("replace", "pwdLastSet", ["0"])])
    return common.EXIT_OK


def cmd_passwd(args: argparse.Namespace) -> int:
    root = common.is_root()
    login = common.current_login()
    user = args.user or login
    if not root:
        if user != login:
            return _fail("only root can change another user's password")
        if args.stdin:
            return _fail("-p (password from stdin) is only for root")

    cfg = common.load(args, require_bind=root)
    ad = cfg.values.ldapSchema == "ad"
    if ad and (args.samba_only or args.unix_only):
        return _fail("-s/-u: an Active Directory account has one password")
    if ad and not common.encrypted(cfg):
        return _fail("Active Directory only accepts passwords over an encrypted connection: "
                     'use an ldaps:// server or ldapTLS="1"')
    old = None
    if root:
        session = common.connect(cfg, write=True)
    else:
        print("Identity validation...")
        old = getpass.getpass("Enter your UNIX password: ")
        dn = common.own_dn(cfg, user)
        try:
            session = common.connect_as(cfg, dn, old)
        except LdapError:
            return _fail("authentication failure")

    with session:
        d = Directory(session, cfg.values)
        entry = d.user(user)
        if entry is None:
            return _fail(f"user {user} doesn't exist")
        if ad:
            rc = _change_ad_password(session, entry, user, root, args, old)
            if rc:
                return rc
        else:
            samba = entry.has_object_class("sambaSamAccount")
            if args.samba_only and not samba:
                return _fail(f"user {user} has no Samba account")
            do_samba = samba and not args.unix_only
            do_unix = not args.samba_only
            if do_samba and do_unix:
                print(f"Changing UNIX and samba passwords for {user}")
            elif do_samba:
                print(f"Changing samba password for {user}")
            else:
                print(f"Changing UNIX password for {user}")
            sys.stdout.flush()

            new = _new_password(root and args.stdin)
            if not new:
                return _fail("the new password must not be empty; nothing was changed")

            plan = password_plan(cfg.values, entry, new, int(time.time()), as_admin=root,
                                 unix=do_unix, samba_pw=do_samba, must_change=args.must_change)
            if plan.samba_via_smbpasswd:
                run_smbpasswd(cfg.values.smbpasswd, user if root else None, new, old)
            if plan.exop:
                session.password_exop(entry.dn, new, old)
            session.modify(entry.dn, plan.changes)
    common.invalidate_caches(cfg, Invalidation().add_users(user))
    return common.EXIT_OK


COMMANDS = {
    (None, "passwd"): (add_passwd_args, cmd_passwd),
}
