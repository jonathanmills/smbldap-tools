# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Read-only commands: user show/list, group show/list.

Output formats follow the Perl smbldap-usershow/-userlist/-groupshow/
-grouplist scripts so existing scripts that parse them keep working.
Differences: password attributes are redacted in `show` unless
--show-secrets is given, list output is sorted by number, and the userlist
-e columns are printed in the order the header names them (the Perl script
printed shadowMin under the shadowMax heading and vice versa).
"""
from __future__ import annotations

import argparse
import codecs
import sys
import time

from ..models import PROFILES, Directory, group_type_name
from . import common

NL = chr(10)

SECRET_ATTRS = {"userpassword", "sambantpassword", "sambalmpassword", "sambapasswordhistory"}
SAMBA_TIME_ATTRS = {"sambapwdlastset", "sambapwdcanchange", "sambapwdmustchange",
                    "sambalogofftime", "sambakickofftime"}
SHADOW_DAY_ATTRS = {"shadowlastchange", "shadowexpire"}

_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


# ------------------------------------------------------------ formatting

def _printable(value: str) -> str:
    return value if value.isprintable() else "**UNPRINTABLE**"


def _ymd_utc(seconds: str) -> str | None:
    """Perl show -h date format: gmtime as Y/M/D without zero padding."""
    try:
        t = time.gmtime(int(seconds))
    except (ValueError, OverflowError, OSError):
        return None
    return f"{t.tm_year}/{t.tm_mon}/{t.tm_mday}"


def format_entry(entry, human: bool = False, show_secrets: bool = False) -> list[str]:
    """`dn: ...` then one `attr: v1,v2` line per attribute (Perl read_user)."""
    lines = [f"dn: {entry.dn}"]
    for attr, vals in entry.attrs.items():
        key = attr.lower()
        text = None
        if key in SECRET_ATTRS and not show_secrets:
            text = ",".join("<redacted>" for _ in vals)
        elif human and vals and key in SAMBA_TIME_ATTRS:
            text = _ymd_utc(vals[0])
        elif human and vals and key in SHADOW_DAY_ATTRS and vals[0].lstrip("-").isdigit():
            text = _ymd_utc(str(int(vals[0]) * 86400))
        if text is None:
            text = ",".join(_printable(v) for v in vals)
        lines.append(f"{attr}: {text}")
    return lines


def _local(seconds: str | None, with_time: bool) -> str | None:
    """Perl userlist format: 'Thu Sep 9 2021 01:46' (local time, English names)."""
    if seconds is None:
        return None
    try:
        t = time.localtime(int(seconds))
    except (ValueError, OverflowError, OSError):
        return _printable(seconds)
    text = f"{_WEEKDAYS[t.tm_wday]} {_MONTHS[t.tm_mon - 1]} {t.tm_mday} {t.tm_year}"
    return f"{text} {t.tm_hour:02d}:{t.tm_min:02d}" if with_time else text


def _days(value: str | None) -> str | None:
    if value is None or not value.lstrip("-").isdigit():
        return value
    return _local(str(int(value) * 86400), with_time=False)


def _cell(value: str | None, width: int) -> str:
    return f"|{value if value is not None else '- ':<{width}}"


def _numeric_key(attr: str):
    def key(entry):
        v = entry.get(attr) or ""
        return (0, int(v), "") if v.isdigit() else (1, 0, v)
    return key


def _set_charset(charset: str | None) -> str | None:
    """Apply -X; returns an error message for an unknown charset."""
    if not charset:
        return None
    try:
        codecs.lookup(charset)
    except LookupError:
        return f"unknown character set: {charset}"
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding=charset, errors="replace")
    return None


def _usage_error(message: str) -> int:
    print(f"{common.PROG}: {message}", file=sys.stderr)
    return common.EXIT_CONFIG


# -------------------------------------------------------------- user show

def add_user_show_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-h", "--human-readable", dest="human", action="store_true",
                   help="print Samba and shadow dates as YYYY/M/D")
    p.add_argument("-X", dest="charset", metavar="CHARSET",
                   help="output character set (default: the terminal's)")
    p.add_argument("--show-secrets", action="store_true",
                   help="print password hashes instead of <redacted>")
    p.add_argument("user", help="login name")


def cmd_user_show(args: argparse.Namespace) -> int:
    err = _set_charset(args.charset)
    if err:
        return _usage_error(err)
    cfg = common.load(args)
    with common.connect(cfg) as session:
        entries = Directory(session, cfg.values).find_users(args.user)
    if not entries:
        print(f"user {args.user} doesn't exist", file=sys.stderr)
        return common.EXIT_LDAP
    for entry in entries:
        print(NL.join(format_entry(entry, args.human, args.show_secrets)))
    return common.EXIT_OK


# ------------------------------------------------------------- group show

def add_group_show_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("group", help="group name")


def cmd_group_show(args: argparse.Namespace) -> int:
    cfg = common.load(args)
    with common.connect(cfg) as session:
        entries = Directory(session, cfg.values).find_groups(args.group)
    if not entries:
        print(f"group {args.group} doesn't exist", file=sys.stderr)
        return common.EXIT_LDAP
    for entry in entries:
        print(NL.join(format_entry(entry)))
    return common.EXIT_OK


# -------------------------------------------------------------- user list

def add_user_list_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-a", action="store_true",
                   help="all columns: -d -e -l -g")
    p.add_argument("-d", action="store_true", help="show password last-change dates")
    p.add_argument("-e", action="store_true", help="show expiration dates and shadow min/max")
    p.add_argument("-g", action="store_true", help="show gecos")
    p.add_argument("-l", action="store_true", help="show account status (locked/unlocked)")
    kind = p.add_mutually_exclusive_group()
    kind.add_argument("-m", action="store_true", help="only list machines (computersdn)")
    kind.add_argument("-u", action="store_true", help="only list users (usersdn)")
    p.add_argument("template", nargs="?", help="login name, '*' wildcards allowed")


def cmd_user_list(args: argparse.Namespace) -> int:
    d, e = args.d or args.a, args.e or args.a
    lock, gecos = args.l or args.a, args.g or args.a

    cfg = common.load(args)
    login = PROFILES[cfg.values.ldapSchema].login_attr
    ad = cfg.values.ldapSchema == "ad"
    attrs = ["uidNumber", login]
    banner = "uid  |username             "
    if d:
        banner += "|sambaPwdLastSet        |shadowLastChange  "
        attrs += ["sambaPwdLastSet", "shadowLastChange"]
    if e:
        banner += ("|sambaPwdMustChange    |sambaKickoffTime      "
                   "|shadowExpire    |shadowMax |shadowMin ")
        attrs += ["sambaPwdMustChange", "sambaKickoffTime", "shadowExpire",
                  "shadowMax", "shadowMin"]
    if lock:
        banner += "|status UNX|status SMB"
        attrs += ["userAccountControl"] if ad else ["userPassword", "sambaAcctFlags"]
    if gecos:
        banner += "|gecos      |"
        attrs += ["gecos"]

    kind = "machines" if args.m else "users" if args.u else "all"
    with common.connect(cfg) as session:
        entries = Directory(session, cfg.values).users(args.template, kind, attrs)

    out = [banner, ""]
    for entry in sorted(entries, key=_numeric_key("uidNumber")):
        row = f"{entry.get('uidNumber') or '':>4} |{_printable(entry.get(login) or ''):<20} "
        if d:
            row += _cell(_local(entry.get("sambaPwdLastSet"), True), 23)
            row += _cell(_days(entry.get("shadowLastChange")), 18)
        if e:
            row += _cell(_local(entry.get("sambaPwdMustChange"), True), 22)
            row += _cell(_local(entry.get("sambaKickoffTime"), True), 22)
            row += _cell(_days(entry.get("shadowExpire")), 16)
            row += _cell(entry.get("shadowMax"), 10)
            row += _cell(entry.get("shadowMin"), 10)
        if lock and ad:
            control = entry.get("userAccountControl")
            row += _cell(None if control is None or not control.isdigit() else
                         "disabled" if int(control) & 2 else "enabled", 10)
            row += _cell(None, 10)
        elif lock:
            pw = entry.get("userPassword")
            row += _cell(None if pw is None else "locked" if "!" in pw else "unlocked", 10)
            flags = entry.get("sambaAcctFlags")
            row += _cell(None if flags is None else "".join(flags.split()), 10)
        if gecos:
            g = entry.get("gecos")
            row += f"|{_printable(g):<10}" if g is not None else "|-"
        out.append(row + "|")
    print(NL.join(out))
    return common.EXIT_OK


# ------------------------------------------------------------- group list

def add_group_list_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-d", action="store_true", help="show displayName")
    p.add_argument("-t", action="store_true", help="show Samba group type")
    p.add_argument("-S", action="store_true", help="show Samba SID")
    p.add_argument("template", nargs="?",
                   help="group name or displayName, '*' wildcards allowed")


def cmd_group_list(args: argparse.Namespace) -> int:
    cfg = common.load(args)
    name_attr = PROFILES[cfg.values.ldapSchema].group_name_attr
    attrs = ["gidNumber", name_attr]
    banner = "gid  |cn                   "
    if args.d:
        banner += "|displayName         "
        attrs.append("displayName")
    if args.t:
        banner += "|sambaGroupType"
        attrs.append("sambaGroupType")
    if args.S:
        banner += "|sambaSID                                       "
        attrs.append("sambaSID")
    banner += "|"

    with common.connect(cfg) as session:
        entries = Directory(session, cfg.values).groups(args.template, attrs)

    out = [banner, ""]
    for entry in sorted(entries, key=_numeric_key("gidNumber")):
        row = f"{entry.get('gidNumber') or '':>4} |{_printable(entry.get(name_attr) or ''):<20} "
        if args.d:
            v = entry.get("displayName")
            row += f"|{_printable(v):<20}" if v is not None else "|-"
        if args.t:
            v = group_type_name(entry.get("sambaGroupType"))
            row += f"|{v:<14}" if v is not None else "|-"
        if args.S:
            v = entry.get("sambaSID")
            row += f"|{v:<47}" if v is not None else "|-"
        out.append(row + "|")
    print(NL.join(out))
    return common.EXIT_OK


#: (group, action) -> (argument adder, handler)
COMMANDS = {
    ("user", "show"): (add_user_show_args, cmd_user_show),
    ("user", "list"): (add_user_list_args, cmd_user_list),
    ("group", "show"): (add_group_show_args, cmd_group_show),
    ("group", "list"): (add_group_list_args, cmd_group_list),
}
