# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Commands that change the directory: group add/del/mod, user add/del/mod.

Options follow smbldap-groupadd/-groupdel/-groupmod. Writes go to the
master server. Exit codes follow the project convention (0 ok, 1 error,
2 usage) rather than the Perl scripts' 6/7/8.
"""
from __future__ import annotations

import argparse
import getpass
import logging
import os
import secrets
import shutil
import string
import subprocess
import sys
import time

from .. import accounts, usermod
from ..caches import Invalidation
from ..ldap_client import split_dn
from ..models import GROUP_TYPE_IDS, SID_RE, Directory, ModelError, split_members
from . import common

NL = chr(10)

log = logging.getLogger(__name__)


def rdn_value(dn: str) -> str:
    """'cn=Domain Admins,ou=Groups,...' -> 'Domain Admins'."""
    from ..models import unescape_rdn_value
    return unescape_rdn_value(split_dn(dn)[0][1])


# ------------------------------------------------------------ validators

def _id_number(value: str) -> int:
    if not value.isdigit():
        raise argparse.ArgumentTypeError(f"not a non-negative number: {value!r}")
    return int(value)


def _sid(value: str) -> str:
    if not SID_RE.match(value):
        raise argparse.ArgumentTypeError(f"illegal SID: {value!r}")
    return value


def _add_mapping_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-a", dest="auto_map", action="store_true",
                   help="map to a Samba SID, RID chosen automatically")
    p.add_argument("-r", dest="rid", type=_id_number, metavar="RID",
                   help="map to the domain SID + this RID")
    p.add_argument("-s", dest="sid", type=_sid, metavar="SID",
                   help="map to this SID (takes precedence over -r and -a)")
    p.add_argument("-t", dest="group_type", choices=sorted(GROUP_TYPE_IDS),
                   help="Samba group type (default: domain)")


def _usage_error(message: str) -> int:
    print(f"{common.PROG}: {message}", file=sys.stderr)
    return common.EXIT_CONFIG


# ------------------------------------------------------------- group add

def add_group_add_args(p: argparse.ArgumentParser) -> None:
    _add_mapping_args(p)
    p.add_argument("-b", dest="aix", action="store_true", help="also make it an AIX group")
    p.add_argument("-g", dest="gid", type=_id_number, metavar="GID",
                   help="gid number (default: next free from sambaUnixIdPool)")
    p.add_argument("-o", dest="allow_duplicate_gid", action="store_true",
                   help="allow a gid that is already in use")
    p.add_argument("-p", dest="print_gid", action="store_true",
                   help="print the new group's gid on stdout")
    p.add_argument("-m", dest="members", metavar="USERS",
                   help="initial members (comma-separated; required with "
                        'ldapSchema="rfc2307bis")')
    p.add_argument("group", help="group name")


def cmd_group_add(args: argparse.Namespace) -> int:
    if args.group_type and not (args.sid or args.rid is not None or args.auto_map):
        return _usage_error("-t only applies to a Samba-mapped group; add -a, -r or -s")
    cfg = common.load(args)
    with common.connect(cfg, write=True) as session:
        members = split_members(args.members)
        _, gid = Directory(session, cfg.values).add_group(
            args.group, gid=args.gid, allow_duplicate_gid=args.allow_duplicate_gid,
            sid=args.sid, rid=args.rid, auto_map=args.auto_map,
            group_type=args.group_type, aix=args.aix, members=members)
    common.invalidate_caches(cfg, Invalidation().add_groups(args.group).add_users(*members))
    if args.print_gid:
        print(gid)
    return common.EXIT_OK


# ------------------------------------------------------------- group del

def add_group_del_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("group", help="group name (or gid number)")


def cmd_group_del(args: argparse.Namespace) -> int:
    cfg = common.load(args)
    with common.connect(cfg, write=True) as session:
        entry, primary_users = Directory(session, cfg.values).delete_group(args.group)
    common.invalidate_caches(cfg, Invalidation()
                             .add_groups(entry.get("cn"))
                             .add_users(*entry.values("memberUid"), *primary_users))
    return common.EXIT_OK


# ------------------------------------------------------------- group mod

def add_group_mod_args(p: argparse.ArgumentParser) -> None:
    _add_mapping_args(p)
    p.add_argument("-g", dest="gid", type=_id_number, metavar="GID", help="new gid number")
    p.add_argument("-o", dest="allow_duplicate_gid", action="store_true",
                   help="allow a gid that is already in use")
    p.add_argument("-n", dest="new_name", metavar="NAME", help="new group name")
    p.add_argument("-m", dest="add_members", metavar="USERS",
                   help="add members (comma-separated)")
    p.add_argument("-x", dest="remove_members", metavar="USERS",
                   help="remove members (comma-separated)")
    p.add_argument("group", help="group name")


def cmd_group_mod(args: argparse.Namespace) -> int:
    cfg = common.load(args)
    with common.connect(cfg, write=True) as session:
        Directory(session, cfg.values).modify_group(
            args.group, gid=args.gid, allow_duplicate_gid=args.allow_duplicate_gid,
            new_name=args.new_name,
            add_members=split_members(args.add_members),
            remove_members=split_members(args.remove_members),
            sid=args.sid, rid=args.rid, auto_map=args.auto_map,
            group_type=args.group_type)
    inv = (Invalidation().add_groups(args.group, args.new_name)
           .add_users(*split_members(args.add_members), *split_members(args.remove_members)))
    # a new gid makes every account with it as primary group stale
    inv.everything = args.gid is not None
    common.invalidate_caches(cfg, inv)
    return common.EXIT_OK


# -------------------------------------------------------------- user del

def home_removal_problem(home: str | None, user: str) -> str | None:
    """Why `home` must not be deleted for `user`, or None if it looks safe.

    Same intent as the Perl check (an absolute path at least two levels
    deep whose last part contains the user name), but on the normalised
    path, so "/home/alice/.." or "/home//" cannot slip through.
    """
    if not home:
        return "the user has no homeDirectory"
    if not os.path.isabs(home):
        return f"homeDirectory is not an absolute path: {home}"
    norm = os.path.normpath(home)
    parts = [p for p in norm.split(os.sep) if p]
    if len(parts) < 2 or user not in parts[-1]:
        return f"refusing to delete this home directory: {home}"
    return None


def remove_home(path: str, interactive: bool) -> None:
    """-R: rm -ri (asks per file, as before). -r: delete without asking;
    a symlinked home is not followed."""
    if interactive:
        subprocess.run(["rm", "-r", "-i", "--", path], check=False)
        return
    if os.path.islink(path):
        raise ModelError(f"home directory is a symbolic link, not deleting: {path}")
    shutil.rmtree(path)


def add_user_del_args(p: argparse.ArgumentParser) -> None:
    home = p.add_mutually_exclusive_group()
    home.add_argument("-r", dest="remove_home", action="store_true",
                      help="also delete the home directory")
    home.add_argument("-R", dest="remove_home_interactive", action="store_true",
                      help="also delete the home directory, asking for each file (rm -ri)")
    p.add_argument("user", help="login name")


def cmd_user_del(args: argparse.Namespace) -> int:
    want_home = args.remove_home or args.remove_home_interactive
    if want_home and os.geteuid() != 0:
        print(f"{common.PROG}: you must be root to delete home directories", file=sys.stderr)
        return common.EXIT_LDAP
    cfg = common.load(args)
    home = None
    with common.connect(cfg, write=True) as session:
        d = Directory(session, cfg.values)
        entry = d.user(args.user)
        if entry is None:
            raise ModelError(f"user {args.user} doesn't exist")
        uid = d.login_name(entry) or args.user
        if want_home:
            home = entry.get(d.profile.home_attr)
            problem = home_removal_problem(home, uid)
            if problem is None:
                others = [d.login_name(e) for e in d.users_with_home(home)
                          if e.dn != entry.dn]
                if others:
                    problem = (f"home directory {home} is shared with: "
                               + ", ".join(sorted(o or "?" for o in others)))
            if problem:
                raise ModelError(problem + "; nothing was deleted")
        removed_from = d.delete_user(entry)
    common.invalidate_caches(cfg, Invalidation().add_users(uid).add_groups(*removed_from))
    if home:
        if os.path.lexists(home):
            try:
                remove_home(home, interactive=args.remove_home_interactive)
            except (OSError, ModelError) as exc:
                raise ModelError(f"user {args.user} was deleted, but removing {home} "
                                 f"failed: {exc}") from exc
        else:
            log.warning("home directory %s does not exist", home)
    return common.EXIT_OK


# -------------------------------------------------------------- user add

def add_user_add_args(p: argparse.ArgumentParser) -> None:
    kind = p.add_mutually_exclusive_group()
    kind.add_argument("-w", dest="workstation", action="store_true",
                      help="computer account (POSIX only); a trailing $ is added")
    kind.add_argument("-W", dest="workstation_samba", action="store_true",
                      help="computer account with Samba attributes")
    kind.add_argument("-i", dest="trust", action="store_true",
                      help="interdomain trust account (asks for its password)")
    p.add_argument("-a", "--addsambaSAMAccount", dest="samba", action="store_true",
                   help="also a Samba (Windows) account")
    p.add_argument("-b", "--aix", dest="aix", action="store_true", help="AIX account")
    p.add_argument("-u", "--uid", dest="uid", type=_id_number, help="uid number")
    p.add_argument("--non-unique", dest="non_unique", action="store_true",
                   help="allow a uid that is already in use")
    p.add_argument("-g", "--gid", dest="group", metavar="GROUP",
                   help="primary group, name or gid (default: defaultUserGid / "
                        "defaultComputerGid from the config)")
    p.add_argument("-G", "--group", dest="groups", metavar="GROUPS",
                   help="supplementary groups (comma-separated)")
    p.add_argument("-o", "--ou", dest="ou", metavar="OU",
                   help="organizational unit below usersdn, e.g. 'ou=admin,ou=all'")
    p.add_argument("-c", "--gecos", dest="gecos", help="gecos (full name)")
    p.add_argument("-d", "--homedir", dest="home", help="home directory")
    p.add_argument("-s", "--shell", dest="shell", help="login shell")
    p.add_argument("-m", dest="create_home", action="store_true",
                   help="create the home directory (copying the skeleton)")
    p.add_argument("-k", dest="skeleton", metavar="DIR", help="skeleton directory (with -m)")
    p.add_argument("-n", dest="no_group", action="store_true",
                   help="ignored (accepted for compatibility)")
    p.add_argument("-t", dest="wait", type=_id_number, metavar="SECONDS",
                   help="wait this long after creating a computer account")
    p.add_argument("-N", "--givenName", dest="given_name", help="given name")
    p.add_argument("-S", "--surname", dest="surname", help="surname")
    p.add_argument("-X", "--inputEncoding", dest="input_encoding", metavar="CHARSET",
                   help="character set of -N and -S (default: the system's)")
    p.add_argument("-M", "--mailAddresses", dest="mail", help="mail addresses (comma-separated)")
    p.add_argument("-O", "--mailLocalAddress", dest="mail_local",
                   help="mailLocalAddress values (comma-separated)")
    p.add_argument("-T", "--mailToAddress", dest="mail_to",
                   help="mailRoutingAddress (forward) values (comma-separated)")
    p.add_argument("-Z", "--attr", dest="attrs", action="append", metavar="NAME=VALUE",
                   help="extra LDAP attributes, comma-separated pairs (repeatable)")
    p.add_argument("-A", "--sambaPwdCanChange", dest="can_change", type=int, metavar="0|1",
                   help="user may change the password")
    p.add_argument("-B", "--sambaPwdMustChange", dest="must_change", type=int, metavar="0|1",
                   help="user must change the password at next logon")
    p.add_argument("-C", "--sambaHomePath", dest="home_path", help="Samba home share (UNC path)")
    p.add_argument("-D", "--sambaHomeDrive", dest="home_drive", help="Samba home drive letter")
    p.add_argument("-E", "--sambaLogonScript", dest="logon_script", help="Samba logon script")
    p.add_argument("-F", "--sambaProfilePath", dest="profile_path", help="Samba profile path")
    p.add_argument("-H", "--sambaAcctFlags", dest="acct_flags", help="Samba account flags")
    p.add_argument("-P", dest="run_passwd", action="store_true",
                   help="then set the password (runs smbldap passwd)")
    p.add_argument("-p", dest="passwd_stdin", action="store_true",
                   help="with -P: read the password from stdin")
    p.add_argument("user", help="login name")


def _recode(value: str | None, charset: str | None) -> str | None:
    """-X: reinterpret an argument's bytes in another character set."""
    if value is None or not charset:
        return value
    return os.fsencode(value).decode(charset)


def _confirm_ous(dns: list[str]) -> bool:
    for dn in dns:
        try:
            answer = input(f"{dn} does not exist. Create it (y/N)? ")
        except EOFError:
            return False
        if answer.strip().lower() not in ("y", "yes"):
            return False
    return True


def _read_new_password() -> str:
    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Retype new password: "):
        raise ModelError("passwords don't match; nothing was created")
    return first


def _smbpasswd_runner(cfg):
    """with_smbpasswd=1: let Samba create the Samba account (`smbpasswd -s -a`)
    with a random password, as the Perl script did."""
    def run(name: str) -> None:
        alphabet = string.ascii_letters + string.digits + string.punctuation
        pw = "".join(secrets.choice(alphabet) for _ in range(32))
        try:
            proc = subprocess.run([cfg.values.smbpasswd, "-s", "-a", name],
                                  input=pw + NL + pw + NL, text=True,
                                  capture_output=True, check=False)
        except OSError as exc:
            raise ModelError(f"user {name} was created, but running "
                             f"{cfg.values.smbpasswd} failed: {exc}") from exc
        if proc.returncode != 0:
            raise ModelError(f"user {name} was created, but smbpasswd -a failed: "
                             f"{(proc.stderr or proc.stdout).strip()}")
    return run


def cmd_user_add(args: argparse.Namespace) -> int:
    kind = ("trust" if args.trust else "workstation-samba" if args.workstation_samba
            else "workstation" if args.workstation else "user")
    try:
        name = accounts.normalize_name(args.user, kind)
        attrs = accounts.parse_attr_pairs(args.attrs)
        given = _recode(args.given_name, args.input_encoding)
        surname = _recode(args.surname, args.input_encoding)
    except (ValueError, LookupError) as exc:
        return _usage_error(str(exc))
    if args.create_home and kind == "user" and os.geteuid() != 0:
        print(f"{common.PROG}: you must be root to create home directories (-m)",
              file=sys.stderr)
        return common.EXIT_LDAP

    cfg = common.load(args)
    options = accounts.UserAddOptions(
        name=name, kind=kind, samba=args.samba, uid=args.uid, non_unique=args.non_unique,
        group=args.group, groups=accounts.split_list(args.groups), ou=args.ou,
        home=args.home, shell=args.shell, gecos=args.gecos, given_name=given,
        surname=surname, aix=args.aix, mail=accounts.split_list(args.mail),
        mail_local=accounts.split_list(args.mail_local),
        mail_to=accounts.split_list(args.mail_to), attrs=attrs,
        can_change=args.can_change, must_change=args.must_change,
        acct_flags=args.acct_flags, home_drive=args.home_drive, home_path=args.home_path,
        profile_path=args.profile_path, logon_script=args.logon_script,
        trust_password=_read_new_password() if kind == "trust" else None)

    with common.connect(cfg, write=True) as session:
        result = accounts.add_user(Directory(session, cfg.values), options,
                                   confirm_ous=_confirm_ous,
                                   smbpasswd=_smbpasswd_runner(cfg))
    common.invalidate_caches(cfg, Invalidation().add_users(name).add_groups(*result.groups))

    if options.machine:
        if args.wait:
            time.sleep(args.wait)
        return common.EXIT_OK
    rc = common.EXIT_OK
    if args.create_home:
        try:
            mode = int(cfg.values.userHomeDirectoryMode, 8)
        except ValueError:
            log.warning("userHomeDirectoryMode %r is not octal; using 700",
                        cfg.values.userHomeDirectoryMode)
            mode = 0o700
        try:
            accounts.create_home(result.home, args.skeleton or cfg.values.skeletonDir,
                                 result.uid, result.gid, mode)
        except OSError as exc:
            raise ModelError(f"user {name} was created, but creating the home "
                             f"directory {result.home} failed: {exc}") from exc
    ad = cfg.values.ldapSchema == "ad"
    if args.run_passwd:
        # Perl exec'd smbldap-passwd [-B] [-p] user; same options here.
        from . import main
        argv = (["-c", args.config] if args.config else []) + ["passwd"]
        if args.must_change:
            argv.append("-B")
        if args.passwd_stdin:
            argv.append("-p")
        rc = main(argv + [name])
        if ad and rc == common.EXIT_OK:   # AD: enable once the password is set
            rc = main((["-c", args.config] if args.config else []) + ["user", "mod", "-J", name])
    elif ad:
        print(f"{name} was created disabled (Active Directory needs a password first): "
              f"smbldap passwd {name}, then smbldap user mod -J {name}", file=sys.stderr)
    return rc


# -------------------------------------------------------------- user mod

def add_user_mod_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-a", "--addsambaSAMAccount", dest="add_samba", action="store_true",
                   help="add Samba attributes to a POSIX-only account")
    p.add_argument("-u", "--uid", dest="uid", type=_id_number, help="new uid number")
    p.add_argument("-o", "--canBeNotUnique", dest="non_unique", action="store_true",
                   help="allow a uid that is already in use")
    p.add_argument("-g", "--gid", dest="group", metavar="GROUP",
                   help="new primary group (name or gid)")
    p.add_argument("-G", "--group", dest="groups", metavar="[+-]GROUPS",
                   help="supplementary groups: 'a,b' sets the list, '+a,b' adds, '-a,b' removes")
    p.add_argument("-s", "--shell", dest="shell", help="login shell")
    p.add_argument("-c", "--gecos", dest="gecos", help="gecos (also sets description)")
    p.add_argument("-d", "--homedir", dest="home", help="home directory (not moved)")
    p.add_argument("-N", "--givenName", dest="given_name", help="given name")
    p.add_argument("-S", "--surname", dest="surname", help="surname")
    p.add_argument("-X", "--inputEncoding", dest="input_encoding", metavar="CHARSET",
                   help="character set of -N and -S")
    p.add_argument("-r", "--rename", dest="new_name", metavar="NAME", help="new login name")
    p.add_argument("--ou", dest="ou", metavar="OU",
                   help="move below usersdn (computersdn for names ending in $), "
                        "e.g. 'admin,all'; '' moves directly under it")
    p.add_argument("-e", "--expire", dest="expire", metavar="DATE",
                   help="shadow and Samba expiry: YYYY-MM-DD[ HH:MM:SS] or e.g. 1y2m10d from now")
    p.add_argument("--shadowExpire", dest="shadow_expire", metavar="DATE")
    p.add_argument("--sambaExpire", dest="samba_expire", metavar="DATE")
    for opt, dest in (("--shadowWarning", "shadow_warning"), ("--shadowMax", "shadow_max"),
                      ("--shadowMin", "shadow_min"), ("--shadowInactive", "shadow_inactive")):
        p.add_argument(opt, dest=dest, type=int, metavar="DAYS")
    lock = p.add_mutually_exclusive_group()
    lock.add_argument("-L", "--shadowLock", dest="lock", action="store_true",
                      help="lock the Unix password ('!' after the {SCHEME})")
    lock.add_argument("-U", "--shadowUnlock", dest="unlock", action="store_true",
                      help="unlock the Unix password")
    p.add_argument("-M", "--mail", "--mailAddresses", dest="mail", metavar="[+-]ADDRS",
                   help="mail addresses: set, +add or -remove (comma-separated)")
    p.add_argument("-O", "--mailLocalAddress", dest="mail_local", metavar="[+-]ADDRS")
    p.add_argument("-T", "--mailToAddress", dest="mail_to", metavar="[+-]ADDRS")
    p.add_argument("-Z", "--attr", dest="attrs", action="append", metavar="[+-]NAME[=VALUE]",
                   help="name=value sets, +name=value adds, -name=value removes a value, "
                        "-name deletes the attribute (comma-separated, repeatable)")
    p.add_argument("-A", "--sambaPwdCanChange", dest="can_change", type=int, metavar="0|1")
    p.add_argument("-B", "--sambaPwdMustChange", dest="must_change", type=int, metavar="0|1")
    p.add_argument("-C", "--sambaHomePath", dest="home_path", help="'' removes it")
    p.add_argument("-D", "--sambaHomeDrive", dest="home_drive", help="'' removes it")
    p.add_argument("-E", "--sambaLogonScript", dest="logon_script", help="'' removes it")
    p.add_argument("-F", "--sambaProfilePath", dest="profile_path", help="'' removes it")
    flags = p.add_mutually_exclusive_group()
    flags.add_argument("-H", "--sambaAcctFlags", dest="acct_flags", help="set sambaAcctFlags")
    flags.add_argument("-I", "--sambaDisable", dest="disable", action="store_true",
                       help="disable the Samba account (D flag)")
    flags.add_argument("-J", "--sambaEnable", dest="enable", action="store_true",
                       help="enable the Samba account")
    p.add_argument("-P", dest="run_passwd", action="store_true",
                   help="then set the password (runs smbldap passwd)")
    p.add_argument("user", help="login name")


def cmd_user_mod(args: argparse.Namespace) -> int:
    try:
        options = usermod.UserModOptions(
            add_samba=args.add_samba, uid=args.uid, non_unique=args.non_unique,
            group=args.group, groups=args.groups, shell=args.shell, gecos=args.gecos,
            home=args.home, given_name=_recode(args.given_name, args.input_encoding),
            surname=_recode(args.surname, args.input_encoding), expire=args.expire,
            shadow_expire=args.shadow_expire, samba_expire=args.samba_expire,
            shadow_warning=args.shadow_warning, shadow_max=args.shadow_max,
            shadow_min=args.shadow_min, shadow_inactive=args.shadow_inactive,
            lock=args.lock, unlock=args.unlock, mail=args.mail, mail_local=args.mail_local,
            mail_to=args.mail_to, attrs=args.attrs or [], can_change=args.can_change,
            must_change=args.must_change, home_path=args.home_path,
            home_drive=args.home_drive, logon_script=args.logon_script,
            profile_path=args.profile_path, acct_flags=args.acct_flags,
            disable=args.disable, enable=args.enable, ou=args.ou, new_name=args.new_name)
        for date in (args.expire, args.shadow_expire, args.samba_expire):
            if date is not None:
                usermod.parse_date(date)
    except (ValueError, LookupError) as exc:
        return _usage_error(str(exc))

    cfg = common.load(args)
    with common.connect(cfg, write=True) as session:
        d = Directory(session, cfg.values)
        try:
            plan = usermod.plan_user_mod(d, args.user, options)
        except ValueError as exc:
            return _usage_error(str(exc))
        usermod.apply_user_mod(d, plan, confirm_ous=_confirm_ous)
    common.invalidate_caches(cfg, Invalidation()
                             .add_users(plan.entry.get("uid"), plan.new_name)
                             .add_groups(*(rdn_value(dn) for dn in plan.group_ops)))
    if args.run_passwd:
        from . import main
        argv = (["-c", args.config] if args.config else [])
        return main(argv + ["passwd", plan.new_name or plan.entry.get("uid") or args.user])
    return common.EXIT_OK


#: (group, action) -> (argument adder, handler)
COMMANDS = {
    ("group", "add"): (add_group_add_args, cmd_group_add),
    ("group", "del"): (add_group_del_args, cmd_group_del),
    ("group", "mod"): (add_group_mod_args, cmd_group_mod),
    ("user", "del"): (add_user_del_args, cmd_user_del),
    ("user", "add"): (add_user_add_args, cmd_user_add),
    ("user", "mod"): (add_user_mod_args, cmd_user_mod),
}
