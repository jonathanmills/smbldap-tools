# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Initial directory content for a Samba domain (smbldap-populate).

build_entries() produces the same tree as the Perl script: the suffix
entry, every container named in the config (usersdn, groupsdn,
computersdn, idmapdn, the sambaDomain entry, the ID pool), the domain
administrator and guest accounts, and the well-known domain and builtin
groups. apply_entries() adds whatever does not exist yet.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import samba
from .accounts import cfg_flag, subst_user
from .ldap_client import Session, split_dn
from .ldif import Record
from .models import ModelError, escape_rdn_value, unescape_rdn_value

WIN_MAGIC = "2147483647"

#: Object class for a container entry, by the attribute of its RDN.
OBJECT_CLASS_BY_ATTR = {
    "dc": "dcObject",
    "o": "organization",
    "ou": "organizationalUnit",
    "cn": "organizationalRole",
    "sambadomainname": "sambaDomain",
}

#: (name, gid, RID or full SID, group type, description); Perl's list.
WELL_KNOWN_GROUPS = (
    ("Domain Admins", 512, 512, 2, "Netbios Domain Administrators"),
    ("Domain Users", 513, 513, 2, "Netbios Domain Users"),
    ("Domain Guests", 514, 514, 2, "Netbios Domain Guests Users"),
    ("Domain Computers", 515, 515, 2, "Netbios Domain Computers accounts"),
    ("Administrators", 544, "S-1-5-32-544", 4,
     "Netbios Domain Members can fully administer the computer/sambaDomainName"),
    ("Account Operators", 548, "S-1-5-32-548", 4,
     "Netbios Domain Users to manipulate users accounts"),
    ("Print Operators", 550, "S-1-5-32-550", 4, "Netbios Domain Print Operators"),
    ("Backup Operators", 551, "S-1-5-32-551", 4,
     "Netbios Domain Members can bypass file security to back up files"),
    ("Replicators", 552, "S-1-5-32-552", 4,
     "Netbios Domain Supports file replication in a sambaDomainName"),
)

#: RFC 2307bis groups (groupOfNames) cannot be empty: initial members of the
#: well-known groups, by gid ("guest" = the guest account, else the admin).
BIS_GUEST_GROUPS = (514,)


def initial_members(cfg, o: "PopulateOptions") -> list[tuple[str, str]]:
    """(group, member) for the well-known groups: in RFC 2307 only Domain
    Admins gets the admin account (as in Perl); in 2307bis every group needs
    a member: the guest account for Domain Guests, the admin for the rest."""
    if cfg.groupSchema != "rfc2307bis":
        return [("Domain Admins", o.admin_name)]
    return [(name, o.guest_name if gid in BIS_GUEST_GROUPS else o.admin_name)
            for name, gid, _, _, _ in WELL_KNOWN_GROUPS]


#: Samba's marker for "this account has no password" (used for the guest).
NO_PASSWORD = "NO PASSWORD" + "X" * 21


@dataclass
class PopulateOptions:
    admin_name: str = "root"          # -a
    guest_name: str = "nobody"        # -b
    admin_uid: int | None = None      # -k (default 0)
    guest_uid: int | None = None      # -l (default 999)
    admin_gid: int = 0                # -m
    first_uid: int = 1000             # -u
    first_gid: int = 1000             # -g
    first_rid: int = 1000             # -r
    rid_base: int | None = None       # -R (algorithmic RIDs)


def _container(dn: str) -> tuple[str, dict[str, list[str]]]:
    attr, value = split_dn(dn)[0]
    oc = OBJECT_CLASS_BY_ATTR.get(attr.lower())
    if oc is None:
        raise ModelError(f"cannot tell which object class to use for {dn}")
    return dn, {"objectClass": [oc], attr: [unescape_rdn_value(value)]}


def _samba_paths(cfg, name: str) -> dict[str, list[str]]:
    paths = {"sambaHomePath": subst_user(cfg.userSmbHome, name),
             "sambaHomeDrive": cfg.userHomeDrive,
             "sambaProfilePath": subst_user(cfg.userProfile, name)}
    return {k: [v] for k, v in paths.items() if v}


def build_entries(cfg, o: PopulateOptions) -> list[Record]:
    if not cfg.sambaDomain:
        raise ModelError("sambaDomain is not set in smbldap.conf")
    if not cfg.SID:
        raise ModelError("SID is not set in smbldap.conf (see `net getlocalsid`)")
    sid = cfg.SID
    entries: dict[str, dict[str, list[str]]] = {}   # lower-case dn -> attrs
    dns: dict[str, str] = {}                        # lower-case dn -> dn

    def put(dn: str, attrs: dict[str, list[str]]) -> dict[str, list[str]]:
        dns[dn.lower()] = dn
        entries[dn.lower()] = attrs
        return attrs

    # suffix; dc= suffixes also get organization/o, as in Perl
    suffix_dn, suffix_attrs = _container(cfg.suffix)
    rdns = split_dn(cfg.suffix)
    if rdns[0][0].lower() == "dc":
        suffix_attrs["objectClass"].append("organization")
        suffix_attrs["o"] = [unescape_rdn_value(rdns[0][1])]
    put(suffix_dn, suffix_attrs)

    # containers below the suffix, parents first
    suffix_len = len(rdns)
    for field in ("usersdn", "groupsdn", "computersdn", "idmapdn",
                  "sambaDomaindn", "sambaUnixIdPooldn"):
        target = getattr(cfg, field)
        if not target:
            continue
        parts = split_dn(target)
        if len(parts) <= suffix_len or not target.lower().endswith(cfg.suffix.lower()):
            raise ModelError(f"{field} {target!r} is not below the suffix {cfg.suffix!r}")
        for depth in range(len(parts) - suffix_len - 1, -1, -1):
            dn = ",".join(f"{a}={v}" for a, v in parts[depth:-suffix_len]) + "," + cfg.suffix
            if dn.lower() not in entries:
                dn, attrs = _container(dn)
                if "sambaDomain" in attrs["objectClass"]:
                    attrs["sambaSID"] = [sid]
                put(dn, attrs)

    domain = entries[cfg.sambaDomaindn.lower()]
    if o.rid_base is not None:
        domain["sambaAlgorithmicRidBase"] = [str(o.rid_base)]
    else:
        domain["sambaNextRid"] = [str(o.first_rid)]
    pool = entries[cfg.sambaUnixIdPooldn.lower()]
    pool["objectClass"].append("sambaUnixIdPool")
    pool["uidNumber"] = [str(o.first_uid)]
    pool["gidNumber"] = [str(o.first_gid)]

    # administrator and guest
    def rid_for(uid: int | None, default: int) -> int:
        # Perl: an explicit uid with -R gives an algorithmic RID (0.9.6 compat)
        if uid is not None and o.rid_base is not None:
            return samba.user_rid(uid, o.rid_base)
        return default

    shadow = ["shadowAccount"] if cfg_flag(cfg.shadowAccount) else []
    person = ["top", "person", "organizationalPerson", "inetOrgPerson",
              "sambaSamAccount", "posixAccount"] + shadow
    admin = o.admin_name
    put(f"uid={escape_rdn_value(admin)},{cfg.usersdn}", {
        "objectClass": list(person), "uid": [admin], "cn": [admin], "sn": [admin],
        "uidNumber": [str(o.admin_uid if o.admin_uid is not None else 0)],
        "gidNumber": [str(o.admin_gid)],
        "homeDirectory": [subst_user(cfg.userHome, admin) or "/nonexistent"],
        "sambaPwdLastSet": ["0"], "sambaLogonTime": ["0"],
        "sambaLogoffTime": [WIN_MAGIC], "sambaKickoffTime": [WIN_MAGIC],
        "sambaPwdCanChange": ["0"], "sambaPwdMustChange": [WIN_MAGIC],
        **_samba_paths(cfg, admin),
        "sambaPrimaryGroupSID": [f"{sid}-512"],
        "sambaLMPassword": [samba.NO_LM_HASH], "sambaNTPassword": [samba.NO_LM_HASH],
        "sambaAcctFlags": ["[U          ]"],
        "sambaSID": [f"{sid}-{rid_for(o.admin_uid, 500)}"],
        "loginShell": ["/bin/false"], "gecos": ["Netbios Domain Administrator"],
    })
    guest = o.guest_name
    put(f"uid={escape_rdn_value(guest)},{cfg.usersdn}", {
        "objectClass": list(person), "uid": [guest], "cn": [guest], "sn": [guest],
        "uidNumber": [str(o.guest_uid if o.guest_uid is not None else 999)],
        "gidNumber": ["514"], "homeDirectory": ["/nonexistent"],
        "sambaPwdLastSet": ["0"], "sambaLogonTime": ["0"],
        "sambaLogoffTime": [WIN_MAGIC], "sambaKickoffTime": [WIN_MAGIC],
        "sambaPwdCanChange": ["0"], "sambaPwdMustChange": [WIN_MAGIC],
        **_samba_paths(cfg, guest),
        "sambaPrimaryGroupSID": [f"{sid}-514"],
        "sambaLMPassword": [NO_PASSWORD], "sambaNTPassword": [NO_PASSWORD],
        "sambaAcctFlags": ["[NUD        ]"],  # disabled by default
        "sambaSID": [f"{sid}-{rid_for(o.guest_uid, 501)}"],
        "loginShell": ["/bin/false"],
    })

    bis = cfg.groupSchema == "rfc2307bis"
    member_uids = not bis or cfg.groupMemberUid == "1"
    first_member = dict(initial_members(cfg, o))
    for name, gid, rid_or_sid, gtype, description in WELL_KNOWN_GROUPS:
        classes = ["top", "groupOfNames", "posixGroup"] if bis else ["top", "posixGroup"]
        attrs = {
            "objectClass": classes + ["sambaGroupMapping"], "cn": [name],
            "gidNumber": [str(gid)], "description": [description],
            "sambaSID": [rid_or_sid if isinstance(rid_or_sid, str) else f"{sid}-{rid_or_sid}"],
            "sambaGroupType": [str(gtype)], "displayName": [name],
        }
        member = first_member.get(name)
        if member and bis:
            attrs["member"] = [f"uid={escape_rdn_value(member)},{cfg.usersdn}"]
        if member and member_uids:
            attrs["memberUid"] = [member]
        put(f"cn={escape_rdn_value(name)},{cfg.groupsdn}", attrs)

    return [(dns[key], attrs) for key, attrs in entries.items()]


def apply_entries(session: Session, records: list[Record], pool_dn: str = "",
                  report: Callable[[str], None] = print) -> tuple[int, int]:
    """Add every entry that does not exist yet; returns (added, existing).

    Existing entries are left alone. The one exception is the ID pool
    entry: if it lacks the sambaUnixIdPool class (e.g. a sambaDomain entry
    created by Samba itself) the class and missing counters are added. The
    Perl script overwrote the pool's attributes on every run, resetting the
    uid/gid counters (and, when the pool is the sambaDomain entry, the RID
    counter) to their first values.
    """
    added = existing = 0
    for dn, attrs in records:
        if session.exists(dn):
            existing += 1
            if pool_dn and dn.lower() == pool_dn.lower():
                current = session.search(dn, "(objectClass=*)", scope="base",
                                         attrs=["objectClass", "uidNumber", "gidNumber"])[0]
                changes = []
                if not current.has_object_class("sambaUnixIdPool"):
                    changes.append(("add", "objectClass", ["sambaUnixIdPool"]))
                for counter in ("uidNumber", "gidNumber"):
                    if current.get(counter) is None and counter in attrs:
                        changes.append(("add", counter, attrs[counter]))
                if changes:
                    session.modify(dn, changes)
                    report(f"entry {dn} already exists; added the ID pool attributes")
                    continue
            report(f"entry {dn} already exists, skipped")
            continue
        session.add(dn, attrs)
        added += 1
        report(f"adding new entry: {dn}")
    return added, existing
