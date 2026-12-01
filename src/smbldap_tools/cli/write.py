# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Commands that change the directory: group add/del/mod.

Options follow smbldap-groupadd/-groupdel/-groupmod. Writes go to the
master server. Exit codes follow the project convention (0 ok, 1 error,
2 usage) rather than the Perl scripts' 6/7/8.
"""
from __future__ import annotations

import argparse
import sys

from ..models import GROUP_TYPE_IDS, SID_RE, Directory, split_members
from . import common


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
    p.add_argument("group", help="group name")


def cmd_group_add(args: argparse.Namespace) -> int:
    if args.group_type and not (args.sid or args.rid is not None or args.auto_map):
        return _usage_error("-t only applies to a Samba-mapped group; add -a, -r or -s")
    cfg = common.load(args)
    with common.connect(cfg, write=True) as session:
        _, gid = Directory(session, cfg.values).add_group(
            args.group, gid=args.gid, allow_duplicate_gid=args.allow_duplicate_gid,
            sid=args.sid, rid=args.rid, auto_map=args.auto_map,
            group_type=args.group_type, aix=args.aix)
    common.nscd_invalidate(cfg, "group")
    if args.print_gid:
        print(gid)
    return common.EXIT_OK


# ------------------------------------------------------------- group del

def add_group_del_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("group", help="group name (or gid number)")


def cmd_group_del(args: argparse.Namespace) -> int:
    cfg = common.load(args)
    with common.connect(cfg, write=True) as session:
        Directory(session, cfg.values).delete_group(args.group)
    common.nscd_invalidate(cfg, "group")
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
    common.nscd_invalidate(cfg, "group")
    return common.EXIT_OK


#: (group, action) -> (argument adder, handler)
COMMANDS = {
    ("group", "add"): (add_group_add_args, cmd_group_add),
    ("group", "del"): (add_group_del_args, cmd_group_del),
    ("group", "mod"): (add_group_mod_args, cmd_group_mod),
}
