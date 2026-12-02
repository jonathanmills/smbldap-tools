# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""smbldap migrate unix-accounts|unix-groups|pwdump-accounts|pwdump-groups.

Ports of the Perl doc/migration_scripts (smbldap-migrate-unix-accounts,
...); options are the same. Problems with single lines or entries are
warnings, the run continues, and the exit code is 1 if there were any.
"""
from __future__ import annotations

import argparse
import logging
import shlex
import sys

from .. import ldif
from ..caches import Invalidation
from ..ldap_client import LdapError
from ..migrate import (FIRST_NORMAL_RID, Draft, add_group_mapping, add_samba_account,
                       apply_group, apply_passwd, apply_shadow, data_lines, flatten_members,
                       group_draft, parse_group_dumps, parse_pwdump_line, pwdump_changes,
                       split_fields, user_draft, write_draft)
from ..models import Directory, ModelError
from . import common

NL = chr(10)

log = logging.getLogger(__name__)


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _read_inputs(paths: list[str]) -> str:
    """Files named on the command line, or stdin (Perl's <>)."""
    return "".join(_read(p) for p in (paths or ["-"]))


def _usage(message: str) -> int:
    print(f"{common.PROG}: {message}", file=sys.stderr)
    return common.EXIT_CONFIG


def _config_args(args: argparse.Namespace) -> list[str]:
    """The global -c/--config option for a nested main() call, so a subcommand
    spawned here (user add / group add) reads the same smbldap.conf."""
    return ["-c", args.config] if getattr(args, "config", None) else []


def _show(draft: Draft) -> None:
    """Option -v: the entry as an LDIF record."""
    print(ldif.dump([draft.record()]).split(NL + NL, 1)[1], end="")
    print()


def _not_for_ad(args: argparse.Namespace) -> int | None:
    """The migrations build RFC 2307 / Samba entries; not for Active Directory."""
    cfg = common.load(args)
    if cfg.values.ldapSchema == "ad":
        return _usage('migrate is not supported with ldapSchema="ad"')
    return None


def _common_unix_args(p: argparse.ArgumentParser, samba_help: str) -> None:
    p.add_argument("-v", dest="verbose", action="store_true",
                   help="print the resulting entries (LDIF) on stdout")
    p.add_argument("-n", dest="dry_run", action="store_true",
                   help="do everything except updating LDAP (useful with -v)")
    p.add_argument("-a", dest="samba", action="store_true", help=samba_help)


# ----------------------------------------------------- unix-accounts

def add_unix_accounts_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-P", dest="passwd", metavar="FILE", help="import a passwd file")
    p.add_argument("-S", dest="shadow", metavar="FILE",
                   help="import a shadow file (with -P: the shadow data of those users)")
    p.add_argument("-M", dest="master", metavar="FILE", help="import a FreeBSD master.passwd")
    p.add_argument("-d", dest="delete_class", metavar="OBJECTCLASS",
                   help="remove this object class and re-create (delete + add) "
                        "existing entries, e.g. -d account")
    _common_unix_args(p, "add sambaSamAccount with a sambaSID")


def _unix_account(d: Directory, kind: str, line: str, shadow: dict[str, str]) -> Draft:
    if kind == "master":
        f = split_fields(line, 10, "master.passwd")
        draft = user_draft(d, f[0])
        apply_passwd(draft, f[0], f[1], f[2], f[3], f[7], f[8], f[9])
        draft.add_class("shadowAccount")
    elif kind == "passwd":
        f = split_fields(line, 7, "passwd")
        draft = user_draft(d, f[0])
        apply_passwd(draft, *f)
        if f[0] in shadow:
            apply_shadow(draft, *split_fields(shadow[f[0]], 9, "shadow"))
    else:
        f = split_fields(line, 9, "shadow")
        draft = user_draft(d, f[0])
        apply_shadow(draft, *f)
    return draft


def cmd_unix_accounts(args: argparse.Namespace) -> int:
    if (rc := _not_for_ad(args)) is not None:
        return rc
    if not (args.passwd or args.shadow or args.master):
        return _usage("give a file to import with -P, -S or -M")
    if args.master and (args.passwd or args.shadow):
        return _usage("-M cannot be combined with -P or -S")
    kind = "master" if args.master else "passwd" if args.passwd else "shadow"
    cfg = common.load(args)
    lines = data_lines(_read(args.master or args.passwd or args.shadow))
    shadow: dict[str, str] = {}
    if args.passwd and args.shadow:
        shadow = {line.split(":")[0]: line for line in data_lines(_read(args.shadow))}
    errors, touched = 0, []
    with common.connect(cfg, write=not args.dry_run) as session:
        d = Directory(session, cfg.values)
        for line in lines:
            name = line.split(":")[0]
            try:
                draft = _unix_account(d, kind, line, shadow)
                if args.delete_class:
                    draft.remove_class(args.delete_class)
                if args.samba:
                    add_samba_account(d, draft, args.dry_run)
                if args.verbose:
                    _show(draft)
                if not args.dry_run:
                    write_draft(session, draft, recreate=bool(args.delete_class))
                    touched.append(name)
            except (ValueError, LdapError, ModelError) as exc:
                log.warning("%s: %s", name, exc)
                errors += 1
    if touched:
        common.invalidate_caches(cfg, Invalidation().add_users(*touched))
    return common.EXIT_LDAP if errors else common.EXIT_OK


# ------------------------------------------------------- unix-groups

def add_unix_groups_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-G", dest="group_file", metavar="FILE", help="import a group file")
    _common_unix_args(p, "add sambaGroupMapping (domain group) with a sambaSID")


def cmd_unix_groups(args: argparse.Namespace) -> int:
    if (rc := _not_for_ad(args)) is not None:
        return rc
    if not args.group_file:
        return _usage("give a group file to import with -G")
    cfg = common.load(args)
    lines = data_lines(_read(args.group_file))
    errors, touched, members = 0, [], []
    with common.connect(cfg, write=not args.dry_run) as session:
        d = Directory(session, cfg.values)
        for line in lines:
            name = line.split(":")[0]
            try:
                f = split_fields(line, 4, "group")
                draft = group_draft(d, name)
                names = apply_group(draft, *f, d=d)
                if args.samba:
                    add_group_mapping(d, draft, args.dry_run)
                if args.verbose:
                    _show(draft)
                if not args.dry_run:
                    write_draft(session, draft)
                    touched.append(name)
                    members.extend(names)
            except (ValueError, LdapError, ModelError) as exc:
                log.warning("%s: %s", name, exc)
                errors += 1
    if touched:
        common.invalidate_caches(cfg, Invalidation().add_groups(*touched).add_users(*members))
    return common.EXIT_LDAP if errors else common.EXIT_OK


# --------------------------------------------------- pwdump-accounts

def add_pwdump_accounts_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("files", nargs="*", metavar="FILE", help="pwdump output (default: stdin)")
    p.add_argument("-a", dest="users_only", action="store_true",
                   help="process only people, ignore computers")
    p.add_argument("-w", dest="computers_only", action="store_true",
                   help="process only computers, ignore people")
    p.add_argument("-A", dest="user_opts", metavar="OPTS", default="",
                   help='options for `user add` when creating people, e.g. "-m -x"')
    p.add_argument("-W", dest="computer_opts", metavar="OPTS", default="",
                   help="options for `user add` when creating computers")
    p.add_argument("-C", dest="no_create", action="store_true",
                   help="do not create missing accounts, print their lines on stdout")
    p.add_argument("-U", dest="no_update", action="store_true",
                   help="do not update existing accounts, print their lines on stdout")


def cmd_pwdump_accounts(args: argparse.Namespace) -> int:
    if (rc := _not_for_ad(args)) is not None:
        return rc
    from . import main
    cfg = common.load(args)
    lines = [line for line in _read_inputs(args.files).splitlines() if line.strip()]
    kinds = ("user", "machine")
    stats = {s: dict.fromkeys(kinds, 0)
             for s in ("processed", "existing", "created", "updated", "logged")}
    special = errors = 0
    touched: list[str] = []
    with common.connect(cfg, write=True) as session:
        d = Directory(session, cfg.values)
        for line in lines:
            try:
                acct = parse_pwdump_line(line)
            except ValueError as exc:
                log.warning("%s", exc)
                errors += 1
                continue
            kind = "machine" if acct.is_computer else "user"
            stats["processed"][kind] += 1
            if (acct.is_computer and args.users_only) or \
                    (not acct.is_computer and args.computers_only):
                print(f"ignoring {acct.login}", file=sys.stderr)
                continue
            if not acct.is_computer and acct.rid < FIRST_NORMAL_RID:
                special += 1
                print(f"{acct.login} seems to be a special Win account (rid={acct.rid}), "
                      "skipping", file=sys.stderr)
                continue
            try:
                entry = d.user(acct.login)
                if entry is not None and not entry.has_object_class("sambaSamAccount"):
                    raise ModelError(f"{entry.dn} exists without sambaSamAccount "
                                     "(add it with `smbldap user mod -a`)")
                if entry is None:
                    if args.no_create:
                        print(line)
                        stats["logged"][kind] += 1
                        continue
                    opts = args.computer_opts if acct.is_computer else args.user_opts
                    argv = _config_args(args) + [
                        "user", "add", "-w" if acct.is_computer else "-a",
                        *shlex.split(opts), acct.login]
                    print("smbldap " + shlex.join(argv), file=sys.stderr)
                    if main(argv) != common.EXIT_OK:
                        raise ModelError("could not be created, skipping")
                    stats["created"][kind] += 1
                    touched.append(acct.login)
                    if acct.is_computer:
                        continue   # as in Perl: a new computer keeps its own password
                    entry = d.user(acct.login)
                    if entry is None:
                        raise ModelError("not found after `user add`")
                else:
                    stats["existing"][kind] += 1
                    if args.no_update:
                        print(line)
                        stats["logged"][kind] += 1
                        continue
                    stats["updated"][kind] += 1
                session.modify(entry.dn, pwdump_changes(cfg.values, entry, acct))
                touched.append(acct.login)
            except (ValueError, LdapError, ModelError) as exc:
                log.warning("%s: %s", acct.login, exc)
                errors += 1
    for name, counts in stats.items():
        print(f"{name}: all={counts['user'] + counts['machine']} user={counts['user']} "
              f"machine={counts['machine']}", file=sys.stderr)
    print(f"special users skipped: {special}", file=sys.stderr)
    if touched:
        common.invalidate_caches(cfg, Invalidation().add_users(*touched))
    return common.EXIT_LDAP if errors else common.EXIT_OK


# ----------------------------------------------------- pwdump-groups

def add_pwdump_groups_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("files", nargs="*", metavar="FILE",
                   help="output of `net group NAME` on Windows (default: stdin)")
    p.add_argument("-C", dest="no_create", action="store_true",
                   help="do not create missing groups, print them on stdout")
    p.add_argument("-U", dest="no_update", action="store_true",
                   help="do not update existing groups, print them on stdout")
    p.add_argument("-r", dest="recursive", action="store_true",
                   help="add the members of nested groups (*name) from LDAP")


def _display(title: str, name: str, members: list[str]) -> None:
    print(title)
    print(f"Group name {name}")
    print("Members")
    for i in range(0, len(members), 5):
        print(" ".join(members[i:i + 5]))


def cmd_pwdump_groups(args: argparse.Namespace) -> int:
    if (rc := _not_for_ad(args)) is not None:
        return rc
    from . import main
    cfg = common.load(args)
    dumps = parse_group_dumps(_read_inputs(args.files))
    errors, touched, users = 0, [], []
    with common.connect(cfg, write=True) as session:
        d = Directory(session, cfg.values)
        for g in dumps:
            if not g.members:
                continue
            try:
                entry = d.group(g.name)
                if entry is None and args.no_create:
                    _display("not created:", g.name, g.members)
                    continue
                if entry is not None and args.no_update:
                    _display("not updated:", g.name, g.members)
                    continue
                members = flatten_members(d, g.members, args.recursive)
                # RFC 2307: any name goes into memberUid (as in Perl);
                # 2307bis: member DNs, so only LDAP accounts
                pairs = d.resolve_members(members) if d.rfc2307bis else \
                    [(m, None) for m in members]
                if entry is None:
                    argv = _config_args(args) + ["group", "add", g.name]
                    if d.rfc2307bis:   # a 2307bis group is created with its members
                        argv[2:2] = ["-m", ",".join(uid for uid, _ in pairs)]
                    if main(argv) != common.EXIT_OK:
                        raise ModelError("could not be created, skipping")
                    entry = d.group(g.name)
                    if entry is None:
                        raise ModelError("not found after `group add`")
                d.update_group_members(entry.dn, add=pairs)
                count = len(d.member_names(d.group(g.name)))
                print(f"Group {g.name} now has {count} member(s)", file=sys.stderr)
                touched.append(g.name)
                users.extend(uid for uid, _ in pairs)
            except (LdapError, ModelError) as exc:
                log.warning("%s: %s", g.name, exc)
                errors += 1
    if touched:
        common.invalidate_caches(cfg, Invalidation().add_groups(*touched).add_users(*users))
    return common.EXIT_LDAP if errors else common.EXIT_OK


COMMANDS = {
    ("migrate", "unix-accounts"): (add_unix_accounts_args, cmd_unix_accounts),
    ("migrate", "unix-groups"): (add_unix_groups_args, cmd_unix_groups),
    ("migrate", "pwdump-accounts"): (add_pwdump_accounts_args, cmd_pwdump_accounts),
    ("migrate", "pwdump-groups"): (add_pwdump_groups_args, cmd_pwdump_groups),
}
