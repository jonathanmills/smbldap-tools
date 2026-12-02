# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Directory model: finding users/groups and allocating uid/gid/RID numbers.

Mirrors the lookup and allocation logic of the Perl smbldap_tools.pm, with
two deliberate fixes:

- values put into LDAP filters are escaped (the Perl code interpolated them
  raw, so a name containing "*" or ")" changed the query);
- counters (uidNumber/gidNumber in sambaUnixIdPool, sambaNextRid in
  sambaDomain) are advanced with an atomic delete-old/add-new modify and
  retried on conflict, instead of a plain replace that could hand the same
  number to two concurrent callers.
"""
from __future__ import annotations

import grp
import logging
import pwd
import re
from dataclasses import dataclass

from . import samba
from .config.schema import SmbldapConfig
from .ldap_client import (RC_ATTRIBUTE_OR_VALUE_EXISTS, RC_NO_SUCH_ATTRIBUTE, Change, Entry,
                          LdapError, Session, split_dn)

log = logging.getLogger(__name__)

BS = chr(92)
D = BS + "d"

#: Any SID, e.g. S-1-5-21-1-2-3-512 or the builtin S-1-5-32-544 (same check as Perl -s).
SID_RE = re.compile("^S-" + D + "+(-" + D + "+)+$")

# RFC 4514: characters escaped anywhere in an RDN value.
_RDN_SPECIAL = set(',+"<>;=') | {BS}

_FILTER_ESCAPES = {BS: BS + "5c", "*": BS + "2a", "(": BS + "28", ")": BS + "29",
                   chr(0): BS + "00"}

#: sambaGroupType values used by smbldap-tools (Samba's SID_NAME_USE).
GROUP_TYPES = {2: "domain", 4: "local", 5: "builtin"}
GROUP_TYPE_IDS = {name: num for num, name in GROUP_TYPES.items()}

#: How many allocation attempts before giving up (conflicts + used numbers).
MAX_ALLOCATION_TRIES = 1000

#: result codes of a membership modify that raced with the server (refint;
#: Active Directory reports an existing member as entryAlreadyExists, 68)
RETRY_RESULTS = (RC_NO_SUCH_ATTRIBUTE, RC_ATTRIBUTE_OR_VALUE_EXISTS, 68)


@dataclass(frozen=True)
class Profile:
    """How a directory schema mode (ldapSchema) stores accounts and groups."""
    login_attr: str            # the login name
    rdn_attr: str              # RDN attribute of new user entries
    home_attr: str             # the Unix home directory
    user_filter: str           # any account (people and computers)
    person_filter: str         # people only
    machine_filter: str        # computers only
    listed: str                # extra filter for listings (POSIX accounts/groups only)
    group_filter: str
    group_name_attr: str
    group_classes: tuple[str, ...]
    pool_class: str            # the uid/gid counter entry (sambaUnixIdPooldn)
    pool_attrs: dict           # uidNumber/gidNumber -> counter attribute
    member_dns: bool           # members are DNs (member), not only names
    groups_need_members: bool  # groupOfNames: a group cannot be empty


_POSIX = dict(login_attr="uid", rdn_attr="uid", home_attr="homeDirectory",
              user_filter="(objectClass=posixAccount)",
              person_filter="(objectClass=posixAccount)",
              machine_filter="(objectClass=posixAccount)", listed="",
              group_filter="(objectClass=posixGroup)", group_name_attr="cn",
              pool_class="sambaUnixIdPool",
              pool_attrs={"uidNumber": "uidNumber", "gidNumber": "gidNumber"})

PROFILES = {
    "rfc2307": Profile(**_POSIX, group_classes=("top", "posixGroup"),
                       member_dns=False, groups_need_members=False),
    "rfc2307bis": Profile(**_POSIX, group_classes=("top", "groupOfNames", "posixGroup"),
                          member_dns=True, groups_need_members=True),
    # Active Directory, as SSSD's ldap_schema = ad: user/group objects, the
    # login is sAMAccountName, the Unix home unixHomeDirectory; uid/gid
    # counters are the IDMU ones on the NIS domain object.
    "ad": Profile(login_attr="sAMAccountName", rdn_attr="CN", home_attr="unixHomeDirectory",
                  user_filter="(objectClass=user)",
                  person_filter="(&(objectClass=user)(!(objectClass=computer)))",
                  machine_filter="(objectClass=computer)", listed="(uidNumber=*)",
                  group_filter="(objectClass=group)", group_name_attr="sAMAccountName",
                  group_classes=("top", "group"), pool_class="msSFU30DomainInfo",
                  pool_attrs={"uidNumber": "msSFU30MaxUidNumber",
                              "gidNumber": "msSFU30MaxGidNumber"},
                  member_dns=True, groups_need_members=False),
}

#: AD groupType of a new group: global security group
AD_GLOBAL_SECURITY_GROUP = "-2147483646"


def _dn_key(dn: str) -> str:
    """Rough DN comparison key: case and blanks around separators ignored."""
    return ",".join("=".join(p.strip() for p in rdn.split("=", 1)) for rdn in dn.lower().split(","))


def _same_dn(a: str, b: str) -> bool:
    return _dn_key(a) == _dn_key(b)


def _find_dn(values, dn: str) -> str | None:
    for value in values:
        if _same_dn(value, dn):
            return value
    return None


class ModelError(Exception):
    """Directory content does not allow the operation (missing pool entry,
    ambiguous name, ...). An operational error: CLI exit code 1."""


class UnsupportedError(ModelError):
    """An option or command that the directory's schema mode does not
    support (e.g. Samba options with ldapSchema="ad"): CLI exit code 2."""


def escape_filter(value: str, wildcards: bool = False) -> str:
    """Escape a value for use in an LDAP filter (RFC 4515).

    With wildcards=True, "*" is kept as a wildcard (for user templates such
    as "*ourn*"); everything else special is still escaped.
    """
    out = []
    for ch in value:
        if ch == "*" and wildcards:
            out.append(ch)
        else:
            out.append(_FILTER_ESCAPES.get(ch, ch))
    return "".join(out)


def escape_rdn_value(value: str) -> str:
    """Escape a value for use in a DN component (RFC 4514)."""
    out = []
    for i, ch in enumerate(value):
        if ch in _RDN_SPECIAL:
            out.append(BS + ch)
        elif ch == chr(0):
            out.append(BS + "00")
        elif (i == 0 and ch in " #") or (i == len(value) - 1 and ch == " "):
            out.append(BS + ch)
        else:
            out.append(ch)
    return "".join(out)


def unescape_rdn_value(value: str) -> str:
    """Inverse of escape_rdn_value: BS+char and BS+two hex digits."""
    out = bytearray()
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == BS and i + 1 < len(value):
            pair = value[i + 1:i + 3]
            if len(pair) == 2 and all(c in "0123456789abcdefABCDEF" for c in pair):
                out.append(int(pair, 16))
                i += 3
                continue
            out += value[i + 1].encode("utf-8")
            i += 2
            continue
        out += ch.encode("utf-8")
        i += 1
    return out.decode("utf-8", errors="replace")


def local_gid_exists(gid: int) -> bool:
    """True if the system (NSS: /etc/group, nss_ldap, sssd...) knows this gid.
    The Perl tools checked getgrgid() the same way."""
    try:
        grp.getgrgid(gid)
        return True
    except KeyError:
        return False


def local_user_exists(name: str) -> bool:
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def split_members(value: str | None) -> list[str]:
    """'a, b,,c' -> ['a', 'b', 'c'] (legacy comma-separated member lists)."""
    return [m.strip() for m in (value or "").split(",") if m.strip()]


def group_type_name(value: str | None) -> str | None:
    try:
        return GROUP_TYPES.get(int(value)) if value is not None else None
    except ValueError:
        return None


def ad_domain(cfg) -> str:
    """DNS name of an AD domain, from the suffix (DC=corp,DC=example)."""
    return ".".join(v for a, v in split_dn(cfg.suffix) if a.lower() == "dc")


class Directory:
    """Read and allocation operations on one bound Session."""

    def __init__(self, session: Session, config: SmbldapConfig):
        self.session = session
        self.cfg = config
        self.schema = getattr(config, "ldapSchema", "rfc2307")
        self.profile = PROFILES[self.schema]

    @property
    def ad(self) -> bool:
        return self.schema == "ad"

    def not_in_ad(self, what: str) -> None:
        """Refuse an option or command that has no meaning in Active Directory."""
        if self.ad:
            raise UnsupportedError(f"{what} is not supported with ldapSchema=\"ad\"")

    def login_name(self, entry: Entry) -> str:
        return entry.get(self.profile.login_attr) or entry.get("uid") or ""

    def group_name(self, entry: Entry) -> str:
        return entry.get(self.profile.group_name_attr) or entry.get("cn") or ""

    def user_rdn(self, name: str) -> str:
        return f"{self.profile.rdn_attr}={escape_rdn_value(name)}"

    @property
    def ad_domain(self) -> str:
        return ad_domain(self.cfg)

    # ------------------------------------------------------------ helpers

    def _require(self, name: str) -> str:
        value = getattr(self.cfg, name)
        if not value:
            raise ModelError(f"config key {name!r} is not set")
        return value

    @staticmethod
    def _one(entries: list[Entry], what: str) -> Entry | None:
        if len(entries) > 1:
            dns = "; ".join(e.dn for e in entries)
            raise ModelError(f"{len(entries)} entries match {what}: {dns}")
        return entries[0] if entries else None

    # ------------------------------------------------------------- users

    def find_users(self, name: str) -> list[Entry]:
        """All accounts with this exact login name (normally 0 or 1)."""
        p = self.profile
        return self.session.search(
            self.cfg.suffix, f"(&{p.user_filter}({p.login_attr}={escape_filter(name)}))")

    def user(self, name: str) -> Entry | None:
        return self._one(self.find_users(name), f"uid={name}")

    def users(self, template: str | None = None, kind: str = "all",
              attrs: list[str] | None = None) -> list[Entry]:
        """List accounts. kind: "all" (under suffix), "users" (usersdn) or
        "machines" (computersdn). template may contain "*" wildcards."""
        base = {"all": self.cfg.suffix,
                "users": self.cfg.usersdn or self._require("usersdn"),
                "machines": self.cfg.computersdn or self._require("computersdn")}[kind]
        p = self.profile
        filt = {"all": p.user_filter, "users": p.person_filter,
                "machines": p.machine_filter}[kind] + p.listed
        if template:
            filt += f"({p.login_attr}={escape_filter(template, wildcards=True)})"
        return self.session.search(base, f"(&{filt})", attrs=attrs)

    def user_by_uid(self, uid: int) -> Entry | None:
        entries = self.session.search(
            self.cfg.suffix, f"(&{self.profile.user_filter}(uidNumber={int(uid)}))", scope="sub")
        return entries[0] if entries else None

    # ------------------------------------------------------------ groups

    def find_groups(self, name: str, or_gid: bool = False) -> list[Entry]:
        """posixGroup entries named `name`; with or_gid, a numeric name also
        matches gidNumber (legacy get_group_dn behaviour)."""
        esc = escape_filter(name)
        attr = self.profile.group_name_attr
        match = f"({attr}={esc})"
        if or_gid and name.isdigit():
            match = f"(|({attr}={esc})(gidNumber={name}))"
        return self.session.search(self._require("groupsdn"),
                                   f"(&{self.profile.group_filter}{match})")

    def group(self, name: str, or_gid: bool = False) -> Entry | None:
        return self._one(self.find_groups(name, or_gid), f"group {name}")

    def groups(self, template: str | None = None,
               attrs: list[str] | None = None) -> list[Entry]:
        """List groups; template (with "*" wildcards) matches cn or displayName."""
        p = self.profile
        filt = p.group_filter + p.listed.replace("uidNumber", "gidNumber")
        if template:
            t = escape_filter(template, wildcards=True)
            names = "".join(f"({a}={t})" for a in dict.fromkeys(
                (p.group_name_attr, "cn", "displayName")))
            filt += f"(|{names})"
        return self.session.search(self._require("groupsdn"), f"(&{filt})", attrs=attrs)

    def groups_of(self, user: str) -> list[str]:
        """Names of the groups that list `user` (memberUid, or in 2307bis its DN)."""
        entry = self.user(user) if self.member_dns else None
        entries = self.groups_with_member(user, entry.dn if entry is not None else None)
        return [self.group_name(e) for e in entries]

    def group_by_gid(self, gid: int) -> Entry | None:
        entries = self.session.search(
            self.cfg.suffix, f"(&{self.profile.group_filter}(gidNumber={int(gid)}))",
            scope="sub")
        return entries[0] if entries else None

    # ------------------------------------------------------- SIDs / RIDs

    def account_by_sid(self, sid: str) -> Entry | None:
        entries = self.session.search(self.cfg.suffix, f"(sambaSID={escape_filter(sid)})",
                                      scope="sub")
        return entries[0] if entries else None

    def uid_is_free(self, uid: int) -> bool:
        return self.user_by_uid(uid) is None

    def gid_is_free(self, gid: int) -> bool:
        return self.group_by_gid(gid) is None

    def rid_is_free(self, rid: int) -> bool:
        return self.account_by_sid(samba.make_sid(self._require("SID"), rid)) is None

    def domain_entry(self) -> Entry:
        domain = self._require("sambaDomain")
        entries = self.session.search(
            self.cfg.suffix,
            f"(&(objectClass=sambaDomain)(sambaDomainName={escape_filter(domain)}))",
            scope="sub")
        if len(entries) != 1:
            raise ModelError(f"expected exactly one sambaDomain entry for {domain!r}, "
                             f"found {len(entries)}")
        return entries[0]

    def rid_base(self) -> int | None:
        """sambaAlgorithmicRidBase if RIDs are algorithmic, else None (use
        sambaNextRid). Like the Perl code, a domain entry with neither
        attribute means the legacy default base 1000."""
        entry = self.domain_entry()
        base = entry.get("sambaAlgorithmicRidBase")
        if base is not None:
            if not base.isdigit():
                raise ModelError(f"{entry.dn} has a non-numeric "
                                 f"sambaAlgorithmicRidBase: {base!r}")
            return int(base)
        if entry.get("sambaNextRid") is None:
            return samba.DEFAULT_RID_BASE
        return None

    def user_rid(self, uid: int) -> int:
        base = self.rid_base()
        return samba.user_rid(uid, base) if base is not None else self.next_rid()

    def group_rid(self, gid: int) -> int:
        base = self.rid_base()
        return samba.group_rid(gid, base) if base is not None else self.next_rid()

    # -------------------------------------------------------- allocation

    def _next_id(self, attr: str, find_entry, is_free, bias: int = 0) -> int:
        """Advance counter `attr` and return the first number not in use.

        The counter is moved with an atomic swap; if another client moved
        it first, re-read and try again. Numbers that turn out to be in use
        already (e.g. accounts created by hand) are skipped.
        """
        for _ in range(MAX_ALLOCATION_TRIES):
            entry = find_entry()
            current = entry.get(attr)
            if current is None or not current.isdigit():
                raise ModelError(f"{entry.dn} has no usable {attr} value ({current!r})")
            nxt = str(int(current) + 1)
            if not self.session.swap_value(entry.dn, attr, current, nxt):
                continue  # lost a race; re-read
            candidate = int(current) + bias
            if is_free(candidate):
                return candidate
        raise ModelError(f"could not allocate a free {attr} after "
                         f"{MAX_ALLOCATION_TRIES} attempts")

    def _id_pool(self, attr: str) -> Entry:
        base = self._require("sambaUnixIdPooldn")
        cls = self.profile.pool_class
        entries = self.session.search(base, f"(objectClass={cls})", scope="base",
                                      attrs=[attr], missing_ok=True)
        if len(entries) != 1:
            raise ModelError(f"{cls} entry {base} not found (sambaUnixIdPooldn)")
        return entries[0]

    def next_uid(self) -> int:
        attr = self.profile.pool_attrs["uidNumber"]
        return self._next_id(attr, lambda: self._id_pool(attr), self.uid_is_free)

    def next_gid(self) -> int:
        attr = self.profile.pool_attrs["gidNumber"]
        return self._next_id(attr, lambda: self._id_pool(attr), self.gid_is_free)

    def next_rid(self) -> int:
        # sambaNextRid holds the latest RID handed out, not the next one.
        return self._next_id("sambaNextRid", self.domain_entry, self.rid_is_free, bias=1)

    # -------------------------------------------------------- membership
    #
    # ldapSchema rfc2307: members are memberUid names on posixGroup entries.
    # rfc2307bis: groups are groupOfNames + posixGroup, members are member
    # DNs (plus memberUid if groupMemberUid is on). Removing a member clears
    # both forms; memberOf is never written (the server computes it). Every
    # group change re-reads the group first, so it is safe when the server's
    # refint overlay already rewrote member DNs (user renames and deletes).

    @property
    def rfc2307bis(self) -> bool:
        return self.schema == "rfc2307bis"

    @property
    def member_dns(self) -> bool:
        """Members are DNs in `member` (RFC 2307bis, Active Directory)."""
        return self.profile.member_dns

    @property
    def writes_member_uid(self) -> bool:
        return not self.member_dns or self.cfg.groupMemberUid == "1"

    def group_object_classes(self) -> list[str]:
        return list(self.profile.group_classes)

    def member_filter(self, uid: str, dn: str | None = None) -> str:
        """Filter for the groups listing a user (by name and, in 2307bis, DN)."""
        by_uid = f"(memberUid={escape_filter(uid)})"
        if self.member_dns and dn:
            return f"(|(member={escape_filter(dn)}){by_uid})"
        return by_uid

    def groups_with_member(self, uid: str, dn: str | None = None) -> list[Entry]:
        return self.session.search(
            self._require("groupsdn"),
            f"(&{self.profile.group_filter}{self.member_filter(uid, dn)})",
            attrs=self._group_attrs("gidNumber"))

    def _group_attrs(self, *extra: str) -> list[str]:
        """Attributes to read for membership work. Only names the server's
        schema has: ldap3 rejects unknown ones before sending the request."""
        return list(dict.fromkeys(["objectClass", "cn", self.profile.group_name_attr,
                                   *extra, "member", "memberUid"]))

    def member_names(self, group: Entry) -> list[str]:
        """Member names of a group: memberUid values, then the login name of
        every member DN (from a uid= RDN; in AD looked up, as the RDN is the
        CN). DNs that are not accounts (e.g. nested groups) are given as DNs."""
        names = list(group.values("memberUid"))
        dns = list(group.values("member"))
        logins = self._logins_of(dns) if self.ad else {}
        for dn in dns:
            rdn = split_dn(dn)[0] if dn else ("", "")
            if self.ad:
                name = logins.get(_dn_key(dn), dn)
            else:
                name = unescape_rdn_value(rdn[1]) if rdn[0].lower() == "uid" else dn
            if name not in names:
                names.append(name)
        return names

    def _logins_of(self, dns: list[str]) -> dict[str, str]:
        """AD: DN key -> sAMAccountName of the user objects among `dns`."""
        out: dict[str, str] = {}
        for i in range(0, len(dns), 50):
            chunk = "".join(f"(distinguishedName={escape_filter(dn)})" for dn in dns[i:i + 50])
            for e in self.session.search(self.cfg.suffix,
                                         f"(&{self.profile.user_filter}(|{chunk}))",
                                         attrs=[self.profile.login_attr]):
                out[_dn_key(e.dn)] = self.login_name(e)
        return out

    def is_member(self, group: Entry, uid: str, dn: str | None = None) -> bool:
        if self.member_dns and dn and _find_dn(group.values("member"), dn) is not None:
            return True
        return uid in group.values("memberUid")

    def member_changes(self, group: Entry, add: list[tuple[str, str | None]] = (),
                       remove: list[tuple[str, str | None]] = ()) -> list[Change]:
        """The modify changes that add/remove (uid, dn) members, for the
        values that actually need changing. Refuses to leave a groupOfNames
        group without members (RFC 2307bis groups cannot be empty)."""
        members = list(group.values("member"))
        uids = list(group.values("memberUid"))
        new_members = [m for m in members
                       if not any(dn and _same_dn(m, dn) for _, dn in remove)]
        new_uids = [u for u in uids if u not in {uid for uid, _ in remove}]
        for uid, dn in add:
            if self.member_dns and dn and _find_dn(new_members, dn) is None:
                new_members.append(dn)
            if self.writes_member_uid and uid not in new_uids:
                new_uids.append(uid)
        if (self.profile.groups_need_members and group.has_object_class("groupOfNames")
                and not new_members):
            name = group.get("cn") or group.dn
            raise ModelError(f"group {name} would have no members left; RFC 2307bis groups "
                             "cannot be empty (add another member first, or delete the group)")
        changes: list[Change] = []
        for attr, old, new, same in (("member", members, new_members, _same_dn),
                                     ("memberUid", uids, new_uids, str.__eq__)):
            gone = [v for v in old if not any(same(v, n) for n in new)]
            added = [v for v in new if not any(same(v, o) for o in old)]
            if gone:
                changes.append(("delete", attr, gone))
            if added:
                changes.append(("add", attr, added))
        return changes

    def update_group_members(self, group_dn: str, add: list[tuple[str, str | None]] = (),
                             remove: list[tuple[str, str | None]] = ()) -> bool:
        """Re-read the group, then write member_changes(); if the server
        changed it in between (refint), read again and retry. Returns
        False if nothing had to change."""
        for attempt in range(3):
            found = self.session.search(group_dn, "(objectClass=*)", scope="base",
                                        attrs=self._group_attrs())
            if not found:
                raise ModelError(f"group {group_dn} disappeared")
            changes = self.member_changes(found[0], add, remove)
            if not changes:
                return False
            try:
                self.session.modify(group_dn, changes, permissive=True)
                return True
            except LdapError as exc:
                if getattr(exc, "result", None) not in RETRY_RESULTS or attempt == 2:
                    raise
        return False  # pragma: no cover

    def resolve_members(self, names: list[str]) -> list[tuple[str, str | None]]:
        """(uid, dn) for each name, in order (duplicates kept); unknown names
        (and, in 2307bis, users that are not in LDAP) are skipped with a warning."""
        out: list[tuple[str, str | None]] = []
        for member in names:
            uid, user = self._resolve_member(member)
            if uid is None:
                log.warning("user does not exist: %s", member)
            elif self.member_dns and user is None:
                log.warning("%s is not an LDAP account; groups list member DNs "
                            "(ldapSchema=%s), so it is not added", member, self.schema)
            else:
                out.append((uid, user.dn if user is not None else None))
        return out

    # --------------------------------------------------- group mutations

    def group_dn(self, name: str) -> str:
        cn = "CN" if self.ad else "cn"
        return f"{cn}={escape_rdn_value(name)},{self._require('groupsdn')}"

    def _check_gid_available(self, gid: int, own_dn: str | None = None) -> None:
        owner = self.group_by_gid(gid)
        if owner is not None and owner.dn != own_dn:
            raise ModelError(f"gid {gid} is already used by {owner.dn} (use -o to allow)")
        if owner is None and local_gid_exists(gid):
            raise ModelError(f"gid {gid} is already used by a system group (use -o to allow)")

    def _check_sid_available(self, sid: str, own_dn: str | None = None) -> None:
        owner = self.account_by_sid(sid)
        if owner is not None and owner.dn != own_dn:
            raise ModelError(f"SID {sid} is already used by {owner.dn}")

    def group_sid(self, gid: int, sid: str | None = None, rid: int | None = None,
                  auto: bool = False) -> str | None:
        """The SID a group mapping should get: an explicit SID wins, then an
        explicit RID, then (auto) the next RID for this gid. None = no mapping."""
        if sid:
            if not SID_RE.match(sid):
                raise ModelError(f"invalid SID: {sid}")
            return sid
        if rid is not None:
            return samba.make_sid(self._require("SID"), rid)
        if auto:
            return samba.make_sid(self._require("SID"), self.group_rid(gid))
        return None

    def add_group(self, name: str, gid: int | None = None, allow_duplicate_gid: bool = False,
                  sid: str | None = None, rid: int | None = None, auto_map: bool = False,
                  group_type: str | None = None, aix: bool = False,
                  members: list[str] = ()) -> tuple[str, int]:
        """Create a posixGroup (optionally Samba-mapped) in one add operation.
        Returns (dn, gid). Everything is checked before anything is written.
        In RFC 2307bis mode the group needs at least one (LDAP) member."""
        if self.find_groups(name):
            raise ModelError(f"group {name} already exists")
        if sid or rid is not None or auto_map or group_type:
            self.not_in_ad("Samba group mapping (-a, -r, -s, -t)")
        if aix:
            self.not_in_ad("an AIX group (-b)")
        resolved = list(dict(self.resolve_members(list(members))).items())
        if self.profile.groups_need_members and not any(dn for _, dn in resolved):
            raise ModelError(f"group {name} needs at least one member: RFC 2307bis groups "
                             "cannot be empty (give members with -m)")
        if gid is None:
            gid = self.next_gid()
        elif not allow_duplicate_gid:
            self._check_gid_available(gid)

        dn = self.group_dn(name)
        object_classes = self.group_object_classes()
        attrs: dict[str, list[str] | str] = {"cn": name, "gidNumber": str(gid)}
        if self.ad:
            attrs["sAMAccountName"] = name
            attrs["groupType"] = AD_GLOBAL_SECURITY_GROUP
        if self.member_dns and any(dn for _, dn in resolved):
            attrs["member"] = [dn for _, dn in resolved if dn]
        if self.writes_member_uid and resolved:
            attrs["memberUid"] = [uid for uid, _ in resolved]

        group_sid = self.group_sid(gid, sid, rid, auto_map)
        if group_sid:
            self._check_sid_available(group_sid)
            object_classes.append("sambaGroupMapping")
            attrs["sambaSID"] = group_sid
            attrs["sambaGroupType"] = str(GROUP_TYPE_IDS[group_type or "domain"])
            attrs["displayName"] = name
        if aix:
            object_classes.append("AIXAuxGroup")
            attrs["AIXGroupAdminList"] = "root"
            attrs["isAdministrator"] = "false"

        attrs["objectClass"] = object_classes
        self.session.add(dn, attrs)
        return dn, gid

    def delete_group(self, name: str) -> tuple[Entry, list[str]]:
        """Delete a group (by name, or by gidNumber if `name` is numeric, as
        smbldap-groupdel did). Warns if it is still somebody's primary group.
        Returns the deleted entry and the logins that had it as primary group."""
        entry = self.group(name, or_gid=True)
        if entry is None:
            raise ModelError(f"group {name} doesn't exist")
        gid = entry.get("gidNumber")
        primary: list[str] = []
        if gid and gid.isdigit():
            users = self.session.search(
                self.cfg.suffix, f"(&{self.profile.user_filter}(gidNumber={gid}))",
                attrs=[self.profile.login_attr])
            primary = sorted(self.login_name(u) or u.dn for u in users)
            if primary:
                log.warning("group %s is the primary group of: %s", name, ", ".join(primary))
        self.session.delete(entry.dn)
        return entry, primary

    def _resolve_member(self, member: str) -> tuple[str | None, Entry | None]:
        """LDAP user (canonical uid) or local system user; (None, None) if unknown."""
        user = self.user(member)
        if user is not None:
            return self.login_name(user) or member, user
        if local_user_exists(member):
            return member, None
        return None, None

    def modify_group(self, name: str, gid: int | None = None,
                     allow_duplicate_gid: bool = False, new_name: str | None = None,
                     add_members: list[str] = (), remove_members: list[str] = (),
                     sid: str | None = None, rid: int | None = None, auto_map: bool = False,
                     group_type: str | None = None) -> str:
        """Change a group; all attribute changes go in one modify, a rename
        follows. Returns the (possibly new) DN. Problems with individual
        members are warnings (as in smbldap-groupmod); everything else is
        checked before anything is written."""
        entry = self.group(name)
        if entry is None:
            raise ModelError(f"group {name} doesn't exist")
        if new_name is not None and new_name != name and self.find_groups(new_name):
            raise ModelError(f"group {new_name} already exists")
        if sid or rid is not None or auto_map or group_type:
            self.not_in_ad("Samba group mapping (-a, -r, -s, -t)")

        changes: list[Change] = []
        gid_now = entry.get("gidNumber") or ""
        if gid_now and not gid_now.isdigit():
            raise ModelError(f"group {name} has a non-numeric gidNumber: {gid_now!r}")
        current_gid = int(gid_now) if gid_now else -1
        effective_gid = current_gid
        if gid is not None and gid != current_gid:
            if not allow_duplicate_gid:
                self._check_gid_available(gid, own_dn=entry.dn)
            changes.append(("replace", "gidNumber", [str(gid)]))
            effective_gid = gid

        to_add: list[tuple[str, str | None]] = []
        for uid, dn in self.resolve_members(list(add_members)):
            if self.is_member(entry, uid, dn) or any(uid == u for u, _ in to_add):
                log.warning("user already in the group: %s", uid)
            else:
                to_add.append((uid, dn))

        group_sid_now = entry.get("sambaSID")
        to_remove: list[tuple[str, str | None]] = []
        for member in remove_members:
            uid, user = self._resolve_member(member)
            uid = uid or member
            dn = user.dn if user is not None else None
            if (user is not None and group_sid_now
                    and user.get("sambaPrimaryGroupSID") == group_sid_now):
                # The Perl script meant to do this but read the attribute
                # from the group entry, so the check never fired.
                log.warning("cannot remove user from their primary group: %s", uid)
            elif not self.is_member(entry, uid, dn):
                log.warning("user is not in the group: %s", uid)
            elif all(uid != u for u, _ in to_remove):
                to_remove.append((uid, dn))
        if to_add or to_remove:
            changes.extend(self.member_changes(entry, to_add, to_remove))

        new_sid = self.group_sid(effective_gid, sid, rid, auto_map)
        mapped = entry.has_object_class("sambaGroupMapping")
        if new_sid:
            self._check_sid_available(new_sid, own_dn=entry.dn)
            if not mapped:
                changes.append(("add", "objectClass", ["sambaGroupMapping"]))
            changes.append(("replace", "sambaSID", [new_sid]))
            if group_type:
                changes.append(("replace", "sambaGroupType", [str(GROUP_TYPE_IDS[group_type])]))
            elif entry.get("sambaGroupType") is None:
                changes.append(("replace", "sambaGroupType", [str(GROUP_TYPE_IDS["domain"])]))
        elif group_type:
            if not mapped:
                raise ModelError(f"group {name} has no Samba mapping; "
                                 "give -a, -r or -s together with -t")
            changes.append(("replace", "sambaGroupType", [str(GROUP_TYPE_IDS[group_type])]))

        self.session.modify(entry.dn, changes)

        dn = entry.dn
        if new_name is not None and new_name != name:
            dn = self.session.rename(dn, f"{'CN' if self.ad else 'cn'}={escape_rdn_value(new_name)}")
            follow = [("replace", "displayName", [new_name])] \
                if entry.get("displayName") == name else []
            if self.ad:
                follow.append(("replace", "sAMAccountName", [new_name]))
            self.session.modify(dn, follow)
        return dn

    # ---------------------------------------------------- user mutations

    def users_with_home(self, home: str) -> list[Entry]:
        p = self.profile
        return self.session.search(
            self.cfg.suffix, f"(&{p.user_filter}({p.home_attr}={escape_filter(home)}))",
            attrs=[p.login_attr])

    def delete_user(self, entry: Entry) -> list[str]:
        """Remove the user from every group (memberUid, and member DN in
        2307bis), then delete the entry (smbldap-userdel order). In 2307bis
        nothing is changed if the user is the last member of a group.
        Returns the groups it was removed from."""
        uid = self.login_name(entry)
        me = [(uid, entry.dn)]
        groups = self.groups_with_member(uid, entry.dn)
        for group in groups:
            self.member_changes(group, remove=me)   # raises for a last member
        removed = []
        for group in groups:
            self.update_group_members(group.dn, remove=me)
            removed.append(group.get("cn") or group.dn)
        self.session.delete(entry.dn)
        return removed
