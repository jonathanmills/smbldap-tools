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

from . import samba
from .config.schema import SmbldapConfig
from .ldap_client import Change, Entry, Session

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


class ModelError(Exception):
    """Directory content does not allow the operation (missing pool entry,
    ambiguous name, ...). An operational error: CLI exit code 1."""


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


class Directory:
    """Read and allocation operations on one bound Session."""

    def __init__(self, session: Session, config: SmbldapConfig):
        self.session = session
        self.cfg = config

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
        """All posixAccount entries with this exact uid (normally 0 or 1)."""
        return self.session.search(
            self.cfg.suffix, f"(&(objectClass=posixAccount)(uid={escape_filter(name)}))")

    def user(self, name: str) -> Entry | None:
        return self._one(self.find_users(name), f"uid={name}")

    def users(self, template: str | None = None, kind: str = "all",
              attrs: list[str] | None = None) -> list[Entry]:
        """List accounts. kind: "all" (under suffix), "users" (usersdn) or
        "machines" (computersdn). template may contain "*" wildcards."""
        base = {"all": self.cfg.suffix,
                "users": self.cfg.usersdn or self._require("usersdn"),
                "machines": self.cfg.computersdn or self._require("computersdn")}[kind]
        filt = "(objectClass=posixAccount)"
        if template:
            filt = f"(&{filt}(uid={escape_filter(template, wildcards=True)}))"
        return self.session.search(base, filt, attrs=attrs)

    def user_by_uid(self, uid: int) -> Entry | None:
        entries = self.session.search(
            self.cfg.suffix, f"(&(objectClass=posixAccount)(uidNumber={int(uid)}))", scope="sub")
        return entries[0] if entries else None

    # ------------------------------------------------------------ groups

    def find_groups(self, name: str, or_gid: bool = False) -> list[Entry]:
        """posixGroup entries named `name`; with or_gid, a numeric name also
        matches gidNumber (legacy get_group_dn behaviour)."""
        esc = escape_filter(name)
        match = f"(cn={esc})"
        if or_gid and name.isdigit():
            match = f"(|(cn={esc})(gidNumber={name}))"
        return self.session.search(self._require("groupsdn"),
                                   f"(&(objectClass=posixGroup){match})")

    def group(self, name: str, or_gid: bool = False) -> Entry | None:
        return self._one(self.find_groups(name, or_gid), f"group {name}")

    def groups(self, template: str | None = None,
               attrs: list[str] | None = None) -> list[Entry]:
        """List groups; template (with "*" wildcards) matches cn or displayName."""
        filt = "(objectClass=posixGroup)"
        if template:
            t = escape_filter(template, wildcards=True)
            filt = f"(&{filt}(|(cn={t})(displayName={t})))"
        return self.session.search(self._require("groupsdn"), filt, attrs=attrs)

    def groups_of(self, user: str) -> list[str]:
        """Names of the groups that list `user` in memberUid."""
        entries = self.session.search(
            self._require("groupsdn"),
            f"(&(objectClass=posixGroup)(memberUid={escape_filter(user)}))", attrs=["cn"])
        return [e.get("cn") or "" for e in entries]

    def group_by_gid(self, gid: int) -> Entry | None:
        entries = self.session.search(
            self.cfg.suffix, f"(&(objectClass=posixGroup)(gidNumber={int(gid)}))", scope="sub")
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
        entries = self.session.search(base, "(objectClass=sambaUnixIdPool)", scope="base",
                                      attrs=[attr], missing_ok=True)
        if len(entries) != 1:
            raise ModelError(f"sambaUnixIdPool entry {base} not found")
        return entries[0]

    def next_uid(self) -> int:
        return self._next_id("uidNumber", lambda: self._id_pool("uidNumber"), self.uid_is_free)

    def next_gid(self) -> int:
        return self._next_id("gidNumber", lambda: self._id_pool("gidNumber"), self.gid_is_free)

    def next_rid(self) -> int:
        # sambaNextRid holds the latest RID handed out, not the next one.
        return self._next_id("sambaNextRid", self.domain_entry, self.rid_is_free, bias=1)

    # --------------------------------------------------- group mutations

    def group_dn(self, name: str) -> str:
        return f"cn={escape_rdn_value(name)},{self._require('groupsdn')}"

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
                  group_type: str | None = None, aix: bool = False) -> tuple[str, int]:
        """Create a posixGroup (optionally Samba-mapped) in one add operation.
        Returns (dn, gid). Everything is checked before anything is written."""
        if self.find_groups(name):
            raise ModelError(f"group {name} already exists")
        if gid is None:
            gid = self.next_gid()
        elif not allow_duplicate_gid:
            self._check_gid_available(gid)

        dn = self.group_dn(name)
        object_classes = ["top", "posixGroup"]
        attrs: dict[str, list[str] | str] = {"cn": name, "gidNumber": str(gid)}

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
                self.cfg.suffix, f"(&(objectClass=posixAccount)(gidNumber={gid}))",
                attrs=["uid"])
            primary = sorted(u.get("uid") or u.dn for u in users)
            if primary:
                log.warning("group %s is the primary group of: %s", name, ", ".join(primary))
        self.session.delete(entry.dn)
        return entry, primary

    def _resolve_member(self, member: str) -> tuple[str | None, Entry | None]:
        """LDAP user (canonical uid) or local system user; (None, None) if unknown."""
        user = self.user(member)
        if user is not None:
            return user.get("uid") or member, user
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

        changes: list[Change] = []
        current_gid = int(entry.get("gidNumber") or -1)
        effective_gid = current_gid
        if gid is not None and gid != current_gid:
            if not allow_duplicate_gid:
                self._check_gid_available(gid, own_dn=entry.dn)
            changes.append(("replace", "gidNumber", [str(gid)]))
            effective_gid = gid

        members = set(entry.values("memberUid"))
        to_add = []
        for member in add_members:
            uid, _ = self._resolve_member(member)
            if uid is None:
                log.warning("user does not exist: %s", member)
            elif uid in members or uid in to_add:
                log.warning("user already in the group: %s", uid)
            else:
                to_add.append(uid)
        if to_add:
            changes.append(("add", "memberUid", to_add))

        group_sid_now = entry.get("sambaSID")
        to_remove = []
        for member in remove_members:
            uid, user = self._resolve_member(member)
            uid = uid or member
            if (user is not None and group_sid_now
                    and user.get("sambaPrimaryGroupSID") == group_sid_now):
                # The Perl script meant to do this but read the attribute
                # from the group entry, so the check never fired.
                log.warning("cannot remove user from their primary group: %s", uid)
            elif uid not in members:
                log.warning("user is not in the group: %s", uid)
            elif uid not in to_remove:
                to_remove.append(uid)
        if to_remove:
            changes.append(("delete", "memberUid", to_remove))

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
            dn = self.session.rename(dn, f"cn={escape_rdn_value(new_name)}")
            if entry.get("displayName") == name:
                self.session.modify(dn, [("replace", "displayName", [new_name])])
        return dn

    # ---------------------------------------------------- user mutations

    def users_with_home(self, home: str) -> list[Entry]:
        return self.session.search(
            self.cfg.suffix,
            f"(&(objectClass=posixAccount)(homeDirectory={escape_filter(home)}))",
            attrs=["uid"])

    def delete_user(self, entry: Entry) -> list[str]:
        """Remove the user from every group's memberUid, then delete the
        entry (smbldap-userdel order). Returns the groups it was removed from."""
        uid = entry.get("uid") or ""
        removed = []
        for group in self.session.search(
                self._require("groupsdn"),
                f"(&(objectClass=posixGroup)(memberUid={escape_filter(uid)}))",
                attrs=["cn"]):
            self.session.modify(group.dn, [("delete", "memberUid", [uid])])
            removed.append(group.get("cn") or group.dn)
        self.session.delete(entry.dn)
        return removed
