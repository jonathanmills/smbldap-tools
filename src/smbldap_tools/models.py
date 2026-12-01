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

from . import samba
from .config.schema import SmbldapConfig
from .ldap_client import Entry, Session

BS = chr(92)

_FILTER_ESCAPES = {BS: BS + "5c", "*": BS + "2a", "(": BS + "28", ")": BS + "29",
                   chr(0): BS + "00"}

#: sambaGroupType values used by smbldap-tools (Samba's SID_NAME_USE).
GROUP_TYPES = {2: "domain", 4: "local", 5: "builtin"}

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
