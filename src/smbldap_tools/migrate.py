# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Migration helpers: import passwd/shadow/group files and Windows pwdump /
`net group` dumps (the Perl doc/migration_scripts).

Unix files: every line becomes a new entry or an update of the existing
one (attributes are added or replaced, never removed), as in Perl's
smbldap-migrate-unix-accounts/-groups. pwdump: accounts are created with
`user add` and get the NT hash from the dump. Fixes over Perl are listed
in README.md.
"""
from __future__ import annotations

import logging
import re
import unicodedata
from dataclasses import dataclass, field

from . import samba
from .accounts import cfg_flag, subst_user
from .ldap_client import Change, Entry, Session
from .models import Directory, ModelError, escape_filter, escape_rdn_value

log = logging.getLogger(__name__)

#: password fields that are not a crypt hash ("x": the hash is in shadow)
NOT_A_HASH = ("", "x")

HEX32 = re.compile("^[0-9A-Fa-f]{32}$")

#: `net group` pads member names into columns: two or more blanks separate
#: them, so names with a single space ("*Domain Admins") stay whole
MEMBER_SEPARATOR = re.compile(chr(92) + "s{2,}")

#: Windows accounts with a RID below this are built-in (Administrator=500, ...)
FIRST_NORMAL_RID = 1000

DOMAIN_GROUP_TYPE = "2"


# ----------------------------------------------------------------- drafts

@dataclass
class Draft:
    """An entry being built: the existing one (all attributes) or a new one."""
    dn: str
    attrs: dict[str, list[str]] = field(default_factory=dict)
    exists: bool = False
    changed: list[str] = field(default_factory=list)   # attribute names, in order

    @classmethod
    def from_entry(cls, entry: Entry) -> "Draft":
        return cls(entry.dn, {k: list(v) for k, v in entry.attrs.items()}, exists=True)

    def _key(self, name: str) -> str:
        for key in self.attrs:
            if key.lower() == name.lower():
                return key
        return name

    def get(self, name: str) -> list[str]:
        return list(self.attrs.get(self._key(name), []))

    def first(self, name: str) -> str:
        values = self.get(name)
        return values[0] if values else ""

    def set(self, name: str, *values: str) -> None:
        key = self._key(name)
        if self.attrs.get(key) == list(values):
            return
        self.attrs[key] = list(values)
        if key.lower() not in (c.lower() for c in self.changed):
            self.changed.append(key)

    def has_class(self, name: str) -> bool:
        return name.lower() in (v.lower() for v in self.get("objectClass"))

    def add_class(self, name: str) -> None:
        if not self.has_class(name):
            self.set("objectClass", *self.get("objectClass"), name)

    def remove_class(self, name: str) -> None:
        if self.has_class(name):
            self.set("objectClass", *(v for v in self.get("objectClass")
                                      if v.lower() != name.lower()))

    def changes(self) -> list[Change]:
        return [("replace", key, self.attrs[key]) for key in self.changed]

    def record(self) -> tuple[str, dict[str, list[str]]]:
        return self.dn, {k: v for k, v in self.attrs.items() if v}


def _draft(session: Session, base: str, rdn_attr: str, name: str) -> Draft:
    """The entry `rdn_attr=name` directly below `base` (as Perl searched,
    whatever its object classes), or a new one."""
    entries = session.search(base, f"({rdn_attr}={escape_filter(name)})", scope="one")
    if len(entries) > 1:
        raise ModelError(f"{len(entries)} entries named {name!r} below {base}")
    if entries:
        return Draft.from_entry(entries[0])
    return Draft(f"{rdn_attr}={escape_rdn_value(name)},{base}")


def user_draft(d: Directory, name: str) -> Draft:
    return _draft(d.session, d._require("usersdn"), "uid", name)


def group_draft(d: Directory, name: str) -> Draft:
    return _draft(d.session, d._require("groupsdn"), "cn", name)


def write_draft(session: Session, draft: Draft, recreate: bool = False) -> None:
    """Add a new entry, or apply the changes to the existing one. With
    recreate (option -d), delete the existing entry and add it again, so
    its structural object class can change."""
    if draft.exists and recreate:
        session.delete(draft.dn)
        session.add(*draft.record())
    elif draft.exists:
        session.modify(draft.dn, draft.changes())
    else:
        session.add(*draft.record())


# ------------------------------------------------------------ unix files

def data_lines(text: str) -> list[str]:
    """Lines of a passwd-style file without blanks, comments and NIS "+" lines."""
    out = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#") or line.startswith("+"):
            continue
        out.append(line)
    return out


def split_fields(line: str, count: int, what: str) -> list[str]:
    fields = line.split(":")
    if len(fields) < count:
        raise ValueError(f"not a {what} line ({count} fields expected): {line!r}")
    return fields[:count]


def _set_password(draft: Draft, pwd: str) -> None:
    if pwd not in NOT_A_HASH:
        draft.set("userPassword", "{crypt}" + pwd)


def apply_passwd(draft: Draft, user: str, pwd: str, uid: str, gid: str, gecos: str,
                 home: str, shell: str) -> None:
    """posixAccount + inetOrgPerson attributes from a passwd line (Perl migrate_user)."""
    if not user:
        raise ValueError("passwd line with an empty user name")
    draft.add_class("posixAccount")
    draft.add_class("inetOrgPerson")
    draft.set("uid", user)
    cn = gecos.split(",")[0].strip() or user
    draft.set("cn", cn)
    draft.set("sn", cn.split()[-1])   # sn: required by inetOrgPerson
    _set_password(draft, pwd)
    for attr, value in (("uidNumber", uid), ("gidNumber", gid), ("gecos", gecos),
                        ("homeDirectory", home), ("loginShell", shell)):
        if value:
            draft.set(attr, value)


SHADOW_ATTRS = ("shadowLastChange", "shadowMin", "shadowMax", "shadowWarning",
                "shadowInactive", "shadowExpire", "shadowFlag")


def apply_shadow(draft: Draft, user: str, pwd: str, *values: str) -> None:
    """shadowAccount attributes from a shadow line (Perl migrate_shadow_user)."""
    if not user:
        raise ValueError("shadow line with an empty user name")
    if not draft.get("objectClass"):
        draft.add_class("account")   # a new entry needs a structural class
    draft.add_class("shadowAccount")
    draft.set("uid", user)
    _set_password(draft, pwd)
    for attr, value in zip(SHADOW_ATTRS, values):
        if value != "":
            draft.set(attr, value)


def apply_group(draft: Draft, group: str, pwd: str, gid: str, users: str,
                d: Directory | None = None) -> list[str]:
    """posixGroup attributes from a group line (Perl migrate_group); the
    members replace the group's members if the line lists any. With
    ldapSchema rfc2307bis (`d`), groupOfNames + member DNs, and an empty
    group is an error. Returns the member names."""
    bis = d is not None and d.rfc2307bis
    for oc in (d.group_object_classes() if d is not None else ["posixGroup"]):
        if oc != "top":
            draft.add_class(oc)
    draft.set("cn", group)
    _set_password(draft, pwd)
    if gid:
        draft.set("gidNumber", gid)
    names = list(dict.fromkeys(u for u in users.split(",") if u))
    if names and bis:
        resolved = d.resolve_members(names)
        draft.set("member", *dict.fromkeys(dn for _, dn in resolved if dn))
        names = [uid for uid, _ in resolved]
        if d.writes_member_uid:
            draft.set("memberUid", *names)
        elif draft.get("memberUid"):
            draft.set("memberUid")   # 2307bis without memberUid: drop stale values
    elif names:
        draft.set("memberUid", *names)
    if bis and not draft.get("member"):
        raise ValueError(f"group {group} has no LDAP members; RFC 2307bis groups "
                         "cannot be empty")
    return names


def _free_sid(d: Directory, draft: Draft, sid: str) -> bool:
    owner = d.account_by_sid(sid)
    if owner is not None and owner.dn.lower() != draft.dn.lower():
        log.warning("%s: SID %s is already used by %s; no Samba mapping added",
                    draft.dn, sid, owner.dn)
        return False
    return True


def _rid(d: Directory, number: int, kind: str, dry_run: bool) -> int | None:
    """RID for a uid/gid; None in a dry run if it would have to be allocated."""
    base = d.rid_base()
    if base is not None:
        return samba.user_rid(number, base) if kind == "user" else samba.group_rid(number, base)
    if dry_run:
        return None
    return d.next_rid()


def add_samba_account(d: Directory, draft: Draft, dry_run: bool = False) -> bool:
    """Option -a: sambaSamAccount with a sambaSID from the uid (Perl used
    2*uid+1000; this follows the domain's RID settings like `user add`)."""
    if draft.has_class("sambaSamAccount"):
        return False
    uid = draft.first("uidNumber")
    if not uid.isdigit():
        log.warning("%s: no uidNumber, no sambaSamAccount added", draft.dn)
        return False
    rid = _rid(d, int(uid), "user", dry_run)
    draft.add_class("sambaSamAccount")
    if rid is None:
        log.warning("%s: sambaSID is allocated when the entry is written", draft.dn)
        return True
    sid = samba.make_sid(d._require("SID"), rid)
    if not _free_sid(d, draft, sid):
        draft.remove_class("sambaSamAccount")
        return False
    draft.set("sambaSID", sid)
    return True


def add_group_mapping(d: Directory, draft: Draft, dry_run: bool = False) -> bool:
    """Option -a: sambaGroupMapping (domain group) with a sambaSID from the gid."""
    if draft.has_class("sambaGroupMapping"):
        return False
    gid = draft.first("gidNumber")
    if not gid.isdigit():
        log.warning("%s: no gidNumber, no sambaGroupMapping added", draft.dn)
        return False
    rid = _rid(d, int(gid), "group", dry_run)
    draft.add_class("sambaGroupMapping")
    draft.set("sambaGroupType", DOMAIN_GROUP_TYPE)
    if rid is None:
        log.warning("%s: sambaSID is allocated when the entry is written", draft.dn)
        return True
    sid = samba.make_sid(d._require("SID"), rid)
    if not _free_sid(d, draft, sid):
        draft.remove_class("sambaGroupMapping")
        draft.set("sambaGroupType")
        return False
    draft.set("sambaSID", sid)
    return True


# ----------------------------------------------------------------- pwdump

@dataclass
class PwdumpAccount:
    login: str
    rid: int
    lm: str
    nt: str
    gecos: str

    @property
    def is_computer(self) -> bool:
        return self.login.endswith("$")


def parse_pwdump_line(line: str) -> PwdumpAccount:
    """'login:rid:LMHASH:NTHASH:comment:homedir:' (pwdump/fgdump format)."""
    fields = line.rstrip(chr(13) + chr(10)).split(":")
    if len(fields) < 4 or not fields[1].isdigit():
        raise ValueError(f"not a pwdump line: {line!r}")
    gecos = fields[4] if len(fields) > 4 else ""
    return PwdumpAccount(fields[0], int(fields[1]), fields[2], fields[3], gecos)


def ascii_gecos(text: str) -> str:
    """Accented letters without their accents (gecos is IA5/ASCII), as Perl's tr///."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(c for c in decomposed if ord(c) < 128 and not unicodedata.combining(c))


def pwdump_changes(cfg, entry: Entry, acct: PwdumpAccount) -> list[Change]:
    """Password hashes (and, for users, gecos and sambaHomePath) from the dump
    (Perl modify_account). Hashes that are not 32 hex digits ("NO
    PASSWORD****...") are not imported; the LM hash only with lanmanPassword."""
    changes: list[Change] = []
    if HEX32.match(acct.nt):
        changes.append(("replace", "sambaNTPassword", [acct.nt.upper()]))
        lm = acct.lm.upper() if cfg_flag(cfg.lanmanPassword) and HEX32.match(acct.lm) \
            else samba.NO_LM_HASH
        changes.append(("replace", "sambaLMPassword", [lm]))
    else:
        log.warning("%s: no NT hash in the dump, password not imported", acct.login)
    if not acct.is_computer:
        gecos = ascii_gecos(acct.gecos) or cfg.userGecos
        if gecos and entry.has_object_class("posixAccount"):
            changes.append(("replace", "gecos", [gecos]))
        home = subst_user(cfg.userSmbHome, acct.login)
        if home:
            changes.append(("replace", "sambaHomePath", [home]))
    return changes


# ------------------------------------------------------ net group dumps

@dataclass
class GroupDump:
    name: str
    comment: str = ""
    members: list[str] = field(default_factory=list)   # "*name" = nested group


def parse_group_dumps(text: str) -> list[GroupDump]:
    """Output of `net group NAME` on Windows (one or more groups):

        Group name     Domain Admins
        Comment        ...
        Members
        -------------------------------------------------
        Administrator            bob
        The command completed successfully.
    """
    dumps: list[GroupDump] = []
    current: GroupDump | None = None
    in_members = False
    for raw in text.splitlines():
        line = raw.rstrip(chr(13)).rstrip()
        if not line.strip():
            continue
        if line.startswith("Group name"):
            current = GroupDump(line[len("Group name"):].strip())
            dumps.append(current)
            in_members = False
        elif current is None:
            continue
        elif line.startswith("Comment") and not in_members:
            current.comment = line[len("Comment"):].strip()
        elif line.startswith("Members") and not in_members:
            in_members = True
        elif set(line) == {"-"}:
            continue
        elif line.startswith("The command completed"):
            current, in_members = None, False
        elif in_members:
            current.members.extend(m for m in MEMBER_SEPARATOR.split(line.strip()) if m)
    return dumps


def flatten_members(d: Directory, members: list[str], recursive: bool,
                    seen: set[str] | None = None) -> list[str]:
    """User names of a group dump. "*group" members are expanded from the
    LDAP group of that name with recursive (option -r), else dropped with a
    warning, as in Perl."""
    seen = set() if seen is None else seen
    out: list[str] = []
    for m in members:
        if not m.startswith("*"):
            out.append(m)
            continue
        name = m[1:]
        group = d.group(name) if recursive and name.lower() not in seen else None
        if group is None:
            log.warning("nested group not added: %s", name)
            continue
        seen.add(name.lower())
        out.extend(flatten_members(d, d.member_names(group), recursive, seen))
    return list(dict.fromkeys(out))
