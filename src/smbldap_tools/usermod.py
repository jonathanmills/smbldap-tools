# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Changing an existing account (smbldap-usermod).

plan_user_mod() works out every change and runs every check without
writing anything; apply_user_mod() then writes, in this order: missing
OUs (after confirmation), one modify with all attribute changes, the move
(--ou) and rename (-r), and finally the group memberUid updates. The Perl
script interleaved checks and writes, so a bad option late in the list
(an unknown -G group, an unmapped -g group...) left a partly modified
account.
"""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Callable

from . import samba
from .accounts import AD_MAX_LOGIN_LENGTH, NAME_RE, WIN_MAGIC, local_uid_exists, split_list
from .ldap_client import Change, Entry, split_dn
from .models import Directory, ModelError, escape_filter, escape_rdn_value, unescape_rdn_value
from .passwords import acct_flags

log = logging.getLogger(__name__)

BS = chr(92)
D = BS + "d"
S = BS + "s"

_ABS_DATE = re.compile("^(" + D + "{4})-(" + D + "{1,2})-(" + D + "{1,2})"
                       "(?:" + S + "+(" + D + "{1,2}):(" + D + "{2}):(" + D + "{2}))?$")
_REL_DATE = re.compile("^(?:(" + D + "+)y)?(?:(" + D + "+)m)?(?:(" + D + "+)d?)?$")


def parse_date(value: str, now: float | None = None) -> int:
    """Perl parse_date_to_unix: 'YYYY-MM-DD[ HH:MM:SS]' in local time
    (02:00:00 if no time is given), or a relative 'NyNmNd' / 'N' (days)
    from now (a year counts 365.3 days, a month 30.4, as before).
    Returns Unix seconds; ValueError if the value cannot be parsed."""
    value = value.strip()
    m = _ABS_DATE.match(value)
    if m:
        y, mo, d, hh, mm, ss = m.groups()
        parts = (int(y), int(mo), int(d), int(hh or 2), int(mm or 0), int(ss or 0))
        try:
            return int(time.mktime(parts + (0, 0, -1)))
        except (OverflowError, ValueError) as exc:
            raise ValueError(f"invalid date: {value!r}") from exc
    m = _REL_DATE.match(value)
    if value and m:
        years, months, days = (int(g or 0) for g in m.groups())
        add = 365.3 * years + 30.4 * months + days
        if add > 0:
            return int((time.time() if now is None else now) + add * 86400)
    raise ValueError(f"invalid date {value!r} (use YYYY-MM-DD[ HH:MM:SS] or e.g. 1y2m10d)")


def apply_list_action(value: str, old: list[str]) -> list[str]:
    """'+a,b' adds to `old`, '-a,b' removes from it, 'a,b' replaces it
    (Perl list_union / list_minus with split_arg_comma). A lone '-' clears
    the list (in Perl it meant "remove nothing", so there was no way to)."""
    if value.strip() == "-":
        return []
    action = value.lstrip()[:1] if value.lstrip()[:1] in "+-" else ""
    items = split_list(value.lstrip().lstrip("+-") if action else value)
    if action == "+":
        return old + [i for i in items if i not in old]
    if action == "-":
        return [o for o in old if o not in items]
    return items


@dataclass
class UserModOptions:
    """smbldap-usermod options (already parsed). None = leave unchanged."""
    add_samba: bool = False                 # -a
    uid: int | None = None                  # -u
    non_unique: bool = False                # -o
    group: str | None = None                # -g
    groups: str | None = None               # -G [+-]list
    shell: str | None = None                # -s
    gecos: str | None = None                # -c
    home: str | None = None                 # -d
    given_name: str | None = None           # -N
    surname: str | None = None              # -S
    expire: str | None = None               # -e: shadow and (Samba accounts) Samba expiry
    shadow_expire: str | None = None        # --shadowExpire (wins over -e)
    samba_expire: str | None = None         # --sambaExpire (wins over -e)
    shadow_warning: int | None = None
    shadow_max: int | None = None
    shadow_min: int | None = None
    shadow_inactive: int | None = None
    lock: bool = False                      # -L
    unlock: bool = False                    # -U
    mail: str | None = None                 # -M [+-]list
    mail_local: str | None = None           # -O [+-]list
    mail_to: str | None = None              # -T [+-]list
    can_change: int | None = None           # -A
    must_change: int | None = None          # -B
    home_path: str | None = None            # -C ("" deletes)
    home_drive: str | None = None           # -D ("" deletes)
    logon_script: str | None = None         # -E ("" deletes)
    profile_path: str | None = None         # -F ("" deletes)
    acct_flags: str | None = None           # -H
    disable: bool = False                   # -I
    enable: bool = False                    # -J
    attrs: list[str] = field(default_factory=list)  # -Z [+-]name[=value],...
    ou: str | None = None                   # --ou
    new_name: str | None = None             # -r


@dataclass
class UserModPlan:
    entry: Entry
    changes: list[Change] = field(default_factory=list)
    missing_ous: list[tuple[str, str]] = field(default_factory=list)  # (dn, ou)
    new_parent: str | None = None
    new_name: str | None = None
    #: rename the entry's RDN with new_name (AD: only if the CN is the login)
    rename_dn: bool = True
    #: group dn -> "add" | "remove" | "move" (the account's name or DN changes);
    #: the member values are computed when writing, from a fresh read
    group_ops: dict[str, str] = field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return not (self.changes or self.new_parent or self.new_name or self.group_ops)


def _parse_z(values: list[str], entry: Entry, current: dict[str, list[str]]) -> None:
    """-Z name=value (replace), +name=value (add), -name=value (remove),
    -name (delete the attribute). Several items may target one attribute."""
    plain: dict[str, list[str]] = {}
    for item in values:
        for pair in item.split(","):
            pair = pair.strip()
            if not pair:
                continue
            cut = min((i for i in (pair.find("="), pair.find(":")) if i > 0), default=-1)
            name, value = (pair[:cut], pair[cut + 1:]) if cut > 0 else (pair, None)
            action = name[:1] if name[:1] in "+-" else ""
            name = name.lstrip("+-").strip()
            if not name:
                raise ValueError(f"bad -Z item {pair!r}")
            key = name.lower()
            if value is None:
                if action != "-":
                    raise ValueError(f"-Z expects name=value, got {pair!r}")
                current[key] = []
            elif action:
                old = current.get(key, list(entry.values(name)))
                if action == "+":
                    current[key] = old + [value] if value not in old else old
                else:
                    current[key] = [v for v in old if v != value]
            else:
                plain.setdefault(key, []).append(value)
                current[key] = plain[key]


#: AD userAccountControl bits
AD_ACCOUNTDISABLE = 0x2
AD_NORMAL_ACCOUNT = 0x200
#: seconds between 1601-01-01 (Windows FILETIME epoch) and 1970-01-01
FILETIME_EPOCH_OFFSET = 11644473600


def unix_to_filetime(seconds: int) -> int:
    """Unix time -> Windows FILETIME (100 ns intervals since 1601), as AD's
    accountExpires."""
    return (int(seconds) + FILETIME_EPOCH_OFFSET) * 10_000_000


def _ad_checks(d: Directory, o: UserModOptions) -> None:
    """user mod options that have no meaning for an Active Directory account."""
    for value, opt in ((o.add_samba, "-a"), (o.shadow_expire, "--shadowExpire"),
                       (o.samba_expire, "--sambaExpire"), (o.shadow_warning, "--shadowWarning"),
                       (o.shadow_max, "--shadowMax"), (o.shadow_min, "--shadowMin"),
                       (o.shadow_inactive, "--shadowInactive"), (o.lock, "-L"),
                       (o.unlock, "-U"), (o.mail_local, "-O"), (o.mail_to, "-T"),
                       (o.can_change, "-A"), (o.home_path, "-C"), (o.home_drive, "-D"),
                       (o.logon_script, "-E"), (o.profile_path, "-F"),
                       (o.acct_flags, "-H")):
        if value not in (None, False):
            d.not_in_ad(f"{opt} (a Samba or shadow attribute; use -e, -I/-J, -B instead)")


def plan_user_mod(d: Directory, name: str, o: UserModOptions,
                  now: Callable[[], float] = time.time) -> UserModPlan:
    """Work out and check every change; writes nothing (RID allocation for
    -a with sambaNextRid excepted, which only advances the counter)."""
    cfg = d.cfg
    entry = d.user(name)
    if entry is None:
        raise ModelError(f"user {name} doesn't exist")
    name = d.login_name(entry) or name
    plan = UserModPlan(entry)
    if d.ad:
        _ad_checks(d, o)
    new: dict[str, list[str]] = {}       # attribute -> new values ([] = delete)
    names: dict[str, str] = {}           # lower-case -> attribute spelling for output
    machine = name.endswith("$")

    def put(attr: str, values: list[str]) -> None:
        names.setdefault(attr.lower(), attr)
        new[attr.lower()] = values

    is_samba = entry.has_object_class("sambaSamAccount")
    if o.add_samba and is_samba:
        raise ModelError(f"user {name} already is a Samba account; omit -a")
    samba_after = is_samba or o.add_samba
    samba_opts = [opt for opt, v in (
        ("--sambaExpire", o.samba_expire), ("-A", o.can_change), ("-B", o.must_change),
        ("-C", o.home_path), ("-D", o.home_drive), ("-E", o.logon_script),
        ("-F", o.profile_path), ("-H", o.acct_flags), ("-I", o.disable or None),
        ("-J", o.enable or None)) if v is not None]
    if samba_opts and not samba_after and not d.ad:
        raise ModelError(f"user {name} has no Samba account (add -a); "
                         f"cannot apply {' '.join(samba_opts)}")

    # ---- uid / gid
    uid = int(entry.get("uidNumber") or 0)
    if o.uid is not None and o.uid != uid:
        if not o.non_unique:
            owner = d.user_by_uid(o.uid)
            if owner is not None and owner.dn != entry.dn:
                raise ModelError(f"uid {o.uid} is already used by {owner.dn} (use -o to allow)")
            if owner is None and local_uid_exists(o.uid):
                raise ModelError(f"uid {o.uid} is already used by a system account "
                                 "(use -o to allow)")
        put("uidNumber", [str(o.uid)])
        uid = o.uid
        if is_samba:
            base = d.rid_base()
            if base is not None:  # algorithmic RIDs follow the uid (Perl 0.9.6 compat)
                sid = samba.make_sid(d._require("SID"), samba.user_rid(uid, base))
                d._check_sid_available(sid, own_dn=entry.dn)
                put("sambaSID", [sid])

    group_entry = None
    if o.group is not None:
        group_entry = (d.group_by_gid(int(o.group)) if o.group.isdigit() else d.group(o.group))
        if group_entry is None or not (group_entry.get("gidNumber") or "").isdigit():
            raise ModelError(f"group {o.group} doesn't exist")
        put("gidNumber", [group_entry.get("gidNumber")])
        if is_samba:
            gsid = group_entry.get("sambaSID")
            if not gsid:
                raise ModelError(f"group {o.group} is not mapped to a Samba SID, so "
                                 "sambaPrimaryGroupSID cannot be set")
            put("sambaPrimaryGroupSID", [gsid])

    # ---- simple attributes
    if o.shell is not None:
        put("loginShell", [o.shell])
    if o.gecos is not None:
        put("gecos", [o.gecos])
        put("description", [o.gecos])
    if o.home is not None:
        put(d.profile.home_attr, [o.home])
    if o.given_name is not None:
        put("givenName", [o.given_name])
    if o.surname is not None:
        put("sn", [o.surname])
    if o.given_name is not None or o.surname is not None:
        given = o.given_name or entry.get("givenName") or ""
        sn = o.surname or entry.get("sn") or ""
        # a default account has givenName = sn = login: then cn is just the login
        cn = given if (sn == given and given == name) else f"{given} {sn}".strip()
        if cn and d.ad:
            put("displayName", [cn])   # AD: cn is the RDN, it only changes with -r
        elif cn:
            put("cn", [cn])
            if samba_after:
                put("displayName", [cn])
    elif o.add_samba and entry.get("cn"):
        # Perl recomputed cn from givenName/sn here, which could turn
        # "cn: Bob" into "cn: B"; keep cn and use it as the display name.
        put("displayName", [entry.get("cn")])

    # ---- Active Directory account control (-I/-J, -B, -e)
    if d.ad:
        control = int(entry.get("userAccountControl") or AD_NORMAL_ACCOUNT)
        if o.disable:
            control |= AD_ACCOUNTDISABLE
        if o.enable:
            control &= ~AD_ACCOUNTDISABLE
        if str(control) != (entry.get("userAccountControl") or ""):
            put("userAccountControl", [str(control)])
        if o.must_change is not None:
            put("pwdLastSet", ["0" if o.must_change != 0 else "-1"])   # -1: now
        if o.expire is not None:
            put("accountExpires", [str(unix_to_filetime(parse_date(o.expire, now())))])

    # ---- shadow
    shadow_expire = o.shadow_expire if o.shadow_expire is not None else o.expire
    if d.ad:
        shadow_expire = None
    if shadow_expire is not None:
        put("shadowExpire", [str(parse_date(shadow_expire, now()) // 86400)])
    for attr, value in (("shadowWarning", o.shadow_warning), ("shadowMax", o.shadow_max),
                        ("shadowMin", o.shadow_min), ("shadowInactive", o.shadow_inactive)):
        if value is not None:
            put(attr, [str(value)])
    if o.lock or o.unlock:
        pw = entry.get("userPassword")
        if pw is None or not pw.startswith("{") or "}" not in pw:
            raise ModelError(f"user {name} has no {{SCHEME}} userPassword to "
                             f"{'lock' if o.lock else 'unlock'}")
        cut = pw.index("}") + 1
        if o.lock and "!" not in pw:
            put("userPassword", [pw[:cut] + "!" + pw[cut:]])
        elif o.unlock and pw[cut:cut + 1] == "!":
            put("userPassword", [pw[:cut] + pw[cut + 1:]])

    # ---- mail
    mail_object = False
    if o.mail is not None:
        domain = cfg.mailDomain
        mails = apply_list_action(o.mail, list(entry.values("mail")))
        if domain:
            mails = [m if "@" in m else f"{m}@{domain}" for m in mails]
        put("mail", mails)
    if o.mail_local is not None:
        put("mailLocalAddress", apply_list_action(o.mail_local,
                                                  list(entry.values("mailLocalAddress"))))
        mail_object = True
    if o.mail_to is not None:
        old = [x for v in entry.values("mailRoutingAddress") for x in split_list(v)]
        values = apply_list_action(o.mail_to, old)
        single = d.session.is_single_valued("mailRoutingAddress") is not False
        put("mailRoutingAddress", [",".join(values)] if single and values else values)
        mail_object = True

    # ---- Samba
    classes_to_add = []
    if mail_object and not entry.has_object_class("inetLocalMailRecipient"):
        classes_to_add.append("inetLocalMailRecipient")
    flags = entry.get("sambaAcctFlags")
    if d.ad:
        flags = None
    if o.add_samba:
        classes_to_add.append("sambaSamAccount")
        flags = "[UX]"
        put("sambaPwdLastSet", ["0"])
        put("sambaLogonTime", ["0"])
        put("sambaLogoffTime", [WIN_MAGIC])
        put("sambaKickoffTime", [WIN_MAGIC])
        put("sambaPwdCanChange", ["0"])
        put("sambaPwdMustChange", [WIN_MAGIC])
        if group_entry is None:
            group_entry = d.group_by_gid(int(entry.get("gidNumber") or -1))
        gsid = group_entry.get("sambaSID") if group_entry is not None else None
        if gsid:
            put("sambaPrimaryGroupSID", [gsid])
        else:
            log.warning("sambaPrimaryGroupSID not set: the primary group of %s is not "
                        "mapped to a Samba SID", name)
    samba_expire = o.samba_expire
    if samba_expire is None and o.expire is not None and samba_after and not d.ad:
        samba_expire = o.expire
    if samba_expire is not None:
        put("sambaKickoffTime", [str(parse_date(samba_expire, now()))])
    if o.can_change is not None:
        put("sambaPwdCanChange", ["0" if o.can_change != 0 else WIN_MAGIC])
    if o.acct_flags is not None:
        flags = o.acct_flags
    if o.disable and not d.ad:
        flags = acct_flags(flags, add="D")
    if o.enable and not d.ad:
        flags = acct_flags(flags, remove="D")
    if o.must_change is not None and not d.ad:
        if o.must_change != 0:
            flags = acct_flags(flags, remove="X")
            put("sambaPwdLastSet", ["0"])
            put("sambaPwdMustChange", ["0"])
        else:
            put("sambaPwdLastSet", [str(int(now()))])
            put("sambaPwdMustChange", [WIN_MAGIC])
    if flags is not None and flags != entry.get("sambaAcctFlags"):
        put("sambaAcctFlags", [flags])
    for attr, value in (("sambaHomePath", o.home_path), ("sambaHomeDrive", o.home_drive),
                        ("sambaLogonScript", o.logon_script),
                        ("sambaProfilePath", o.profile_path)):
        if value is None:
            continue
        if value == "":
            if entry.get(attr) is not None:
                put(attr, [])
        else:
            if attr == "sambaHomeDrive" and ":" not in value:
                value += ":"
            put(attr, [value])

    # ---- -Z
    if o.attrs:
        z: dict[str, list[str]] = {}
        _parse_z(o.attrs, entry, z)
        for key, values in z.items():
            put(key, values)

    # ---- rename / move checks
    if o.new_name is not None and o.new_name != name:
        if not NAME_RE.match(o.new_name):
            raise ValueError(f"illegal user name: {o.new_name!r}")
        if d.find_users(o.new_name):
            raise ModelError(f"user {o.new_name} already exists, cannot rename")
        plan.new_name = o.new_name
        # Name attributes that still hold the old login follow the rename,
        # unless they were given explicitly (-N/-S). Missing attributes are
        # not added (Perl added sn/givenName, which breaks on accounts
        # without inetOrgPerson); the Perl givenName check compared against
        # the new name and so never fired.
        explicit = {"sn": o.surname is not None, "givenname": o.given_name is not None,
                    "cn": o.given_name is not None and o.surname is not None}
        explicit["displayname"] = explicit["cn"]
        for attr in ("sn", "givenName", "cn", "displayName"):
            if attr == "cn" and d.ad:
                continue   # AD: cn is the RDN; the rename changes it
            key = attr.lower()
            current = new[key][0] if new.get(key) else entry.get(attr)
            if not explicit[key] and current == name:
                put(attr, [o.new_name])
        if d.ad:
            # AD: the CN is often the full name; it follows only if it was the login
            rdn_attr, rdn_value = split_dn(entry.dn)[0]
            plan.rename_dn = (rdn_attr.lower() == "cn"
                              and unescape_rdn_value(rdn_value) == name)
            if len(o.new_name) > AD_MAX_LOGIN_LENGTH:
                raise ModelError(f"login name {o.new_name!r} is longer than "
                                 f"{AD_MAX_LOGIN_LENGTH} characters (sAMAccountName)")
            put("sAMAccountName", [o.new_name])
            if entry.get("uid") == name:
                put("uid", [o.new_name])
            upn = entry.get("userPrincipalName") or ""
            if upn.lower() == f"{name}@{d.ad_domain}".lower():
                put("userPrincipalName", [f"{o.new_name}@{d.ad_domain}"])

    if o.ou is not None:
        suffix = d._require("computersdn" if machine else "usersdn")
        rdns = [r.strip() for r in o.ou.split(",") if r.strip()]
        rdns = [r if "=" in r else f"ou={escape_rdn_value(r)}" for r in rdns]
        parent = ",".join(rdns + [suffix])
        current_parent = entry.dn.split(",", 1)[1] if "," in entry.dn else ""
        if parent.lower() != current_parent.lower():
            base = suffix
            for rdn in reversed(rdns):
                dn = f"{rdn},{base}"
                attr, _, value = rdn.partition("=")
                exists = plan.missing_ous == [] and d.session.search(
                    base, f"({attr}={escape_filter(value)})", scope="one", attrs=["ou"])
                if not exists:
                    if attr.lower() != "ou":
                        raise ModelError(f"{dn} does not exist (only ou= levels are created)")
                    plan.missing_ous.append((dn, value))
                base = dn
            plan.new_parent = parent

    # ---- groups
    final_name = plan.new_name or name
    dn_changes = bool((plan.new_name and plan.rename_dn) or plan.new_parent) and d.member_dns
    member_of = {g.dn: g for g in d.groups_with_member(name, entry.dn)}
    remove_from: set[str] = set()
    add_to: dict[str, Entry] = {}
    if o.groups is not None:
        action = o.groups.lstrip()[:1] if o.groups.lstrip()[:1] in "+-" else ""
        listed = split_list(o.groups.lstrip().lstrip("+-") if action else o.groups)
        resolved = {}
        for g in listed:
            ge = d.group(g, or_gid=True)
            if ge is None:
                if action == "-":
                    log.warning("group %s doesn't exist", g)
                    continue
                raise ModelError(f"group {g} doesn't exist")
            resolved[ge.dn] = ge
        if action == "-":
            remove_from = {dn for dn in resolved if dn in member_of}
            for dn, ge in resolved.items():
                if dn not in member_of:
                    log.warning("user %s is not a member of %s", name, ge.get("cn"))
        else:
            add_to = {dn: ge for dn, ge in resolved.items() if dn not in member_of}
            if action != "+":
                remove_from = {dn for dn in member_of if dn not in resolved}
    for dn, group in member_of.items():
        if dn in remove_from:
            d.member_changes(group, remove=[(name, entry.dn)])  # refuses a last member
            plan.group_ops[dn] = "remove"
        elif final_name != name or dn_changes:
            plan.group_ops[dn] = "move"
    for dn in add_to:
        plan.group_ops[dn] = "add"

    # ---- assemble the attribute modify
    if classes_to_add:
        plan.changes.append(("add", "objectClass", classes_to_add))
    for key, values in new.items():
        attr = names[key]
        if values == [] and not entry.values(attr):
            continue
        if list(entry.values(attr)) == values:
            continue
        plan.changes.append(("replace", attr, values))

    # ---- RID for -a, last (it may advance sambaNextRid)
    if o.add_samba:
        sid = samba.make_sid(d._require("SID"), d.user_rid(uid))
        d._check_sid_available(sid, own_dn=entry.dn)
        plan.changes.append(("replace", "sambaSID", [sid]))
    return plan


def apply_user_mod(d: Directory, plan: UserModPlan,
                   confirm_ous: Callable[[list[str]], bool] = lambda dns: False) -> str:
    """Write a checked plan; returns the account's final DN."""
    if plan.missing_ous:
        if not confirm_ous([dn for dn, _ in plan.missing_ous]):
            raise ModelError("organizational unit "
                             + ", ".join(dn for dn, _ in plan.missing_ous)
                             + " does not exist; nothing was changed")
        for dn, ou in plan.missing_ous:
            d.session.add(dn, {"objectClass": ["top", "organizationalUnit"], "ou": ou})
    dn = plan.entry.dn
    d.session.modify(dn, plan.changes)
    if plan.new_parent:
        dn = d.session.move(dn, plan.new_parent)
    if plan.new_name and plan.rename_dn:
        dn = d.session.rename(dn, d.user_rdn(plan.new_name))
    old_name = d.login_name(plan.entry)
    old = (old_name, plan.entry.dn)
    new = (plan.new_name or old_name, dn)
    for group_dn, op in plan.group_ops.items():
        if op == "add":
            d.update_group_members(group_dn, add=[new])
        elif op == "remove":
            # both forms: the server's refint may already have renamed it
            d.update_group_members(group_dn, remove=[old, new])
        else:
            d.update_group_members(group_dn, add=[new], remove=[old])
    return dn
