# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""smbldap populate: create the base entries of a Samba domain (smbldap-populate)."""
from __future__ import annotations

import argparse
import sys

from .. import ldif
from ..populate import PopulateOptions, apply_entries, build_entries, initial_members
from ..caches import Invalidation
from ..models import Directory
from . import common


def _number(value: str) -> int:
    if not value.isdigit():
        raise argparse.ArgumentTypeError(f"not a non-negative number: {value!r}")
    return int(value)


def add_populate_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-a", dest="admin_name", default="root", metavar="USER",
                   help="administrator login name (default: root)")
    p.add_argument("-b", dest="guest_name", default="nobody", metavar="USER",
                   help="guest login name (default: nobody)")
    p.add_argument("-e", dest="export", metavar="FILE",
                   help="write the entries to an LDIF file instead of the directory")
    p.add_argument("-i", dest="import_file", metavar="FILE",
                   help="add the entries of this LDIF file instead of the built-in ones")
    p.add_argument("-k", dest="admin_uid", type=_number, metavar="UID",
                   help="administrator's uidNumber (default: 0)")
    p.add_argument("-l", dest="guest_uid", type=_number, metavar="UID",
                   help="guest's uidNumber (default: 999)")
    p.add_argument("-m", dest="admin_gid", type=_number, default=0, metavar="GID",
                   help="administrator's gidNumber (default: 0)")
    p.add_argument("-u", dest="first_uid", type=_number, default=1000, metavar="UID",
                   help="first uidNumber to allocate (default: 1000)")
    p.add_argument("-g", dest="first_gid", type=_number, default=1000, metavar="GID",
                   help="first gidNumber to allocate (default: 1000)")
    p.add_argument("-r", dest="first_rid", type=_number, default=1000, metavar="RID",
                   help="initial sambaNextRid (default: 1000)")
    p.add_argument("-R", dest="rid_base", type=_number, metavar="BASE",
                   help="use algorithmic RIDs with this sambaAlgorithmicRidBase")
    p.add_argument("--no-admin-password", dest="skip_password", action="store_true",
                   help="do not ask for the administrator's password at the end")


def _populate_ad(args: argparse.Namespace, cfg) -> int:
    """Active Directory: the domain already exists; only the uid/gid
    counters (msSFU30MaxUidNumber/MaxGidNumber on the NIS domain object at
    sambaUnixIdPooldn) are set if missing: to the first free number at or
    above -u/-g. Existing counters are left alone."""
    if args.import_file or args.export:
        return _usage("-i/-e (LDIF) are not supported with ldapSchema=\"ad\"")
    with common.connect(cfg, write=True) as session:
        d = Directory(session, cfg.values)
        for key, first in (("uidNumber", args.first_uid), ("gidNumber", args.first_gid)):
            attr = d.profile.pool_attrs[key]
            pool = d._id_pool(attr)
            current = pool.get(attr)
            if current is not None:
                print(f"{attr} is already set: {current}")
                continue
            used = [int(e.get(key)) for e in session.search(
                cfg.values.suffix, f"({key}=*)", attrs=[key])
                if (e.get(key) or "").isdigit()]
            start = max([first] + [n + 1 for n in used if n >= first])
            session.modify(pool.dn, [("add", attr, [str(start)])])
            print(f"set {attr} = {start} on {pool.dn}")
    return common.EXIT_OK


def _usage(message: str) -> int:
    print(f"{common.PROG}: {message}", file=sys.stderr)
    return common.EXIT_CONFIG


def cmd_populate(args: argparse.Namespace) -> int:
    cfg = common.load(args, require_bind=not args.export)
    v = cfg.values
    if v.ldapSchema == "ad":
        return _populate_ad(args, cfg)
    print(f"Populating LDAP directory for domain {v.sambaDomain} ({v.SID})")
    if args.import_file:
        try:
            with open(args.import_file, encoding="utf-8") as f:
                records = ldif.parse(f.read())
        except OSError as exc:
            print(f"{common.PROG}: cannot read {args.import_file}: {exc}", file=sys.stderr)
            return common.EXIT_LDAP
        except ldif.LdifError as exc:
            print(f"{common.PROG}: {args.import_file}: {exc}", file=sys.stderr)
            return common.EXIT_CONFIG
    else:
        print("(using builtin directory structure)")
        records = build_entries(v, PopulateOptions(
            admin_name=args.admin_name, guest_name=args.guest_name,
            admin_uid=args.admin_uid, guest_uid=args.guest_uid, admin_gid=args.admin_gid,
            first_uid=args.first_uid, first_gid=args.first_gid, first_rid=args.first_rid,
            rid_base=args.rid_base))
        if v.ldapSchema == "rfc2307bis":
            print("RFC 2307bis groups cannot be empty; initial members:")
            for group, member in initial_members(v, PopulateOptions(
                    admin_name=args.admin_name, guest_name=args.guest_name)):
                print(f"  {group}: {member}")
    print()

    if args.export:
        try:
            with open(args.export, "w", encoding="utf-8") as f:
                f.write(ldif.dump(records))
        except OSError as exc:
            print(f"{common.PROG}: cannot write {args.export}: {exc}", file=sys.stderr)
            return common.EXIT_LDAP
        print(f"exported ldif file: {args.export}")
        return common.EXIT_OK

    with common.connect(cfg, write=True) as session:
        apply_entries(session, records, pool_dn=v.sambaUnixIdPooldn)
    common.invalidate_caches(cfg, Invalidation(everything=True))

    if args.skip_password:
        return common.EXIT_OK
    print()
    print(f"Please provide a password for the domain {args.admin_name}:")
    sys.stdout.flush()
    from . import main
    return main((["-c", args.config] if args.config else []) + ["passwd", args.admin_name])


COMMANDS = {
    (None, "populate"): (add_populate_args, cmd_populate),
}
