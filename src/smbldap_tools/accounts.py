# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Creating user and computer accounts (smbldap-useradd).

The flow differs from the Perl script in one important way: everything is
validated first, then the account is created with a single LDAP add
(posixAccount, shadowAccount, inetOrgPerson, mail, Samba and AIX parts
together), and only then are group memberships and the home directory
added. The Perl script created a bare account and then patched it with
several modifies, so a late error (an unknown -G group, a SID clash...)
left a half-made account behind.

Interactive and external steps (OU confirmation, smbpasswd) are passed in
as callbacks so this module has no terminal or process handling of its own.
"""
from __future__ import annotations

import logging
import os
import pwd
import re
import shutil
import time
from dataclasses import dataclass, field
from typing import Callable

from . import samba
from .models import Directory, ModelError, escape_filter, escape_rdn_value

log = logging.getLogger(__name__)

#: "never" in Samba time attributes.
WIN_MAGIC = "2147483647"

# Letters, digits, "_", "." and inner spaces/hyphens, optionally one
# trailing "$" (computer accounts). The Perl character class meant the same
# but wrote " -." as a range, which allowed every character from space to
# "." (quotes, commas, "+", ...).
NAME_RE = re.compile("^[A-Za-z0-9_.][A-Za-z0-9_. -]*[$]?$")

KINDS = ("user", "workstation", "workstation-samba", "trust")


def cfg_flag(value: str | None) -> bool:
    """Perl truthiness of a config value: "" and "0" are false."""
    return value not in (None, "", "0")


def subst_user(template: str | None, name: str) -> str:
    """Replace %U by the user name (Perl subst_user, but every occurrence)."""
    return (template or "").replace("%U", name)


def normalize_name(name: str, kind: str = "user") -> str:
    """Computer accounts get a trailing "$"; the result must be a sane name."""
    if kind != "user" and not name.endswith("$"):
        name += "$"
    if not NAME_RE.match(name):
        raise ValueError(f"illegal user name: {name!r}")
    return name


def split_list(value: str | None) -> list[str]:
    """Perl split_arg_comma: comma-separated, "-" means an empty list."""
    if value is None or value.strip() == "-":
        return []
    return [v.strip() for v in value.split(",") if v.strip()]


def parse_attr_pairs(values: list[str] | None) -> list[tuple[str, str]]:
    """-Z name=value[,name:value...] (repeatable) -> [(name, value), ...]."""
    pairs = []
    for item in values or []:
        for pair in item.split(","):
            if not pair.strip():
                continue
            cut = min((i for i in (pair.find("="), pair.find(":")) if i > 0), default=-1)
            if cut < 0:
                raise ValueError(f"-Z expects name=value, got {pair!r}")
            pairs.append((pair[:cut].strip(), pair[cut + 1:]))
    return pairs


def ou_path(ou: str | None) -> list[str]:
    """'ou=admin,ou=all' (or 'admin,all') -> ['all', 'admin'], outermost first."""
    names = []
    for part in (ou or "").split(","):
        part = part.strip()
        if part.lower().startswith("ou="):
            part = part[3:].strip()
        if part:
            names.append(part)
    return list(reversed(names))


def local_uid_exists(uid: int) -> bool:
    try:
        pwd.getpwuid(uid)
        return True
    except KeyError:
        return False


@dataclass
class UserAddOptions:
    """What smbldap-useradd's options ask for (already parsed)."""
    name: str
    kind: str = "user"                 # user | workstation (-w) | workstation-samba (-W) | trust (-i)
    samba: bool = False                # -a (users)
    uid: int | None = None             # -u
    non_unique: bool = False           # --non-unique
    group: str | None = None           # -g: name or gid
    groups: list[str] = field(default_factory=list)   # -G
    ou: str | None = None              # -o, relative to usersdn
    home: str | None = None            # -d
    shell: str | None = None           # -s
    gecos: str | None = None           # -c
    given_name: str | None = None      # -N
    surname: str | None = None         # -S
    aix: bool = False                  # -b
    mail: list[str] = field(default_factory=list)        # -M
    mail_local: list[str] = field(default_factory=list)  # -O
    mail_to: list[str] = field(default_factory=list)     # -T
    attrs: list[tuple[str, str]] = field(default_factory=list)  # -Z
    can_change: int | None = None      # -A
    must_change: int | None = None     # -B
    acct_flags: str | None = None      # -H
    home_drive: str | None = None      # -D
    home_path: str | None = None       # -C
    profile_path: str | None = None    # -F
    logon_script: str | None = None    # -E
    trust_password: str | None = None  # -i (read by the caller)

    @property
    def machine(self) -> bool:
        return self.kind != "user"

    @property
    def wants_samba(self) -> bool:
        return self.samba if self.kind == "user" else self.kind in ("workstation-samba", "trust")


@dataclass
class UserAddResult:
    dn: str
    uid: int
    gid: int
    home: str | None
    created_ous: list[str]
    groups: list[str] = field(default_factory=list)  # groups whose memberUid changed


def _merge(attrs: dict[str, list[str]], name: str, values: list[str]) -> None:
    """Add values to attrs, matching the attribute name case-insensitively."""
    for key in attrs:
        if key.lower() == name.lower():
            attrs[key] = attrs[key] + [v for v in values if v not in attrs[key]]
            return
    attrs[name] = list(values)


def samba_path_attrs(cfg, o: UserAddOptions, name: str) -> dict[str, list[str]]:
    """sambaHomeDrive/HomePath/ProfilePath/LogonScript from options or config."""
    drive = o.home_drive if o.home_drive is not None else cfg.userHomeDrive
    if drive and not drive.endswith(":"):
        drive += ":"
    values = {
        "sambaHomeDrive": drive,
        "sambaHomePath": subst_user(o.home_path if o.home_path is not None else cfg.userSmbHome, name),
        "sambaProfilePath": subst_user(
            o.profile_path if o.profile_path is not None else cfg.userProfile, name),
        "sambaLogonScript": subst_user(
            o.logon_script if o.logon_script is not None else cfg.userScript, name),
    }
    return {k: [v] for k, v in values.items() if v}


def user_names(o: UserAddOptions, name: str, gecos: str) -> tuple[str, str, str]:
    """(cn, sn, givenName) following the Perl rules; displayName = cn."""
    given = o.given_name or name
    sn = o.surname or name
    if o.given_name and o.surname:
        cn = f"{given} {sn}"
    elif o.gecos is not None:
        cn = gecos
    else:
        cn = name
    return cn, sn, given


def home_directory(cfg, o: UserAddOptions, name: str) -> str:
    home = o.home if o.home is not None else subst_user(cfg.userHome, name)
    while "//" in home:
        home = home.replace("//", "/")
    return home


def build_user_attrs(cfg, o: UserAddOptions, name: str, uid: int, gid: int,
                     sid: str | None, group_sid: str | None, use_smbpasswd: bool,
                     mail_routing_single: bool = True) -> dict[str, list[str]]:
    """The complete entry for a user account (one LDAP add)."""
    gecos = o.gecos if o.gecos is not None else cfg.userGecos
    cn, sn, given = user_names(o, name, gecos)
    classes = ["top", "person", "organizationalPerson", "posixAccount"]
    attrs: dict[str, list[str]] = {
        "cn": [cn], "sn": [sn], "uid": [name], "uidNumber": [str(uid)],
        "gidNumber": [str(gid)], "homeDirectory": [home_directory(cfg, o, name)],
        "loginShell": [o.shell if o.shell is not None else cfg.userLoginShell],
        "gecos": [gecos],
    }
    if cfg_flag(cfg.shadowAccount):
        classes.append("shadowAccount")
    if not o.aix:  # AIX accounts cannot be inetOrgPerson
        classes.append("inetOrgPerson")
        attrs["givenName"] = [given]

    if o.mail_local or o.mail_to:
        classes.append("inetLocalMailRecipient")
    if o.mail:
        domain = cfg.mailDomain
        attrs["mail"] = [m if "@" in m[1:] or not domain else f"{m}@{domain}" for m in o.mail]
    if o.mail_local:
        attrs["mailLocalAddress"] = list(o.mail_local)
    if o.mail_to:
        attrs["mailRoutingAddress"] = ([",".join(o.mail_to)] if mail_routing_single
                                       else list(o.mail_to))

    if o.samba and not use_smbpasswd:
        can_change, must_change, flags = "0", WIN_MAGIC, "[UX]"
        if o.can_change is not None:
            can_change = "0" if o.can_change != 0 else WIN_MAGIC
        if o.must_change is not None:
            if o.must_change != 0:
                # forcing a change at logon needs the X (no expiry) flag removed
                must_change, flags = "0", "[U]"
            else:
                must_change = WIN_MAGIC
        if o.acct_flags:
            flags = o.acct_flags
        classes.append("sambaSamAccount")
        attrs.update({
            "sambaSID": [sid], "sambaPrimaryGroupSID": [group_sid],
            "sambaPwdLastSet": ["0"], "sambaLogonTime": ["0"],
            "sambaLogoffTime": [WIN_MAGIC], "sambaKickoffTime": [WIN_MAGIC],
            "sambaPwdCanChange": [can_change], "sambaPwdMustChange": [must_change],
            "displayName": [cn], "sambaAcctFlags": [flags],
            # no usable password until one is set (smbldap passwd)
            "sambaLMPassword": [samba.NO_LM_HASH], "sambaNTPassword": [samba.NO_LM_HASH],
        })
        attrs.update(samba_path_attrs(cfg, o, name))

    if o.aix:
        classes.append("aixAuxAccount")
        attrs["passwordChar"] = ["!"]
        attrs["isAdministrator"] = ["false"]

    attrs["objectClass"] = classes
    for key, value in o.attrs:
        _merge(attrs, key, [value])
    return attrs


def build_machine_attrs(cfg, o: UserAddOptions, name: str, uid: int, gid: int,
                        sid: str | None, group_sid: str | None,
                        now: int) -> dict[str, list[str]]:
    """The complete entry for a computer account (-w, -W or -i)."""
    classes = ["top", "account", "posixAccount"]
    attrs: dict[str, list[str]] = {
        "cn": [name], "uid": [name], "uidNumber": [str(uid)], "gidNumber": [str(gid)],
        "homeDirectory": ["/nonexistent"], "loginShell": ["/bin/false"],
        "description": ["Computer"], "gecos": ["Computer"],
    }
    if o.wants_samba:
        classes.append("sambaSamAccount")
        attrs.update({
            "sambaSID": [sid], "sambaPrimaryGroupSID": [group_sid],
            "sambaLogonTime": ["0"], "sambaLogoffTime": [WIN_MAGIC],
            "sambaKickoffTime": [WIN_MAGIC], "sambaPwdCanChange": ["0"],
            "sambaPwdMustChange": [WIN_MAGIC], "sambaPwdLastSet": [str(now)],
        })
        if o.kind == "trust":
            lm, nt = samba.password_hash_samba(o.trust_password or "",
                                               cfg_flag(cfg.lanmanPassword))
            attrs.update({"sambaAcctFlags": ["[I          ]"],
                          "sambaLMPassword": [lm], "sambaNTPassword": [nt]})
        else:
            attrs.update({"sambaAcctFlags": ["[W          ]"], "displayName": [name],
                          "sambaDomainName": [cfg.sambaDomain]})
    attrs["objectClass"] = classes
    for key, value in o.attrs:
        _merge(attrs, key, [value])
    return attrs


#: AD userAccountControl of a new account: NORMAL_ACCOUNT | ACCOUNTDISABLE
#: (AD accepts no enabled account without a password)
AD_NEW_ACCOUNT_CONTROL = "514"
AD_MAX_LOGIN_LENGTH = 20   # sAMAccountName


def build_ad_user_attrs(cfg, o: UserAddOptions, name: str, uid: int, gid: int,
                        domain: str) -> dict[str, list[str]]:
    """An Active Directory user with the RFC 2307 attributes SSSD reads
    (ldap_schema = ad). The POSIX classes are not added: AD has the
    attributes on user objects already. Created disabled (514)."""
    gecos = o.gecos if o.gecos is not None else cfg.userGecos
    full, sn, given = user_names(o, name, gecos)
    attrs: dict[str, list[str]] = {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "cn": [name], "sAMAccountName": [name], "userPrincipalName": [f"{name}@{domain}"],
        "uid": [name], "displayName": [full],
        "uidNumber": [str(uid)], "gidNumber": [str(gid)],
        "unixHomeDirectory": [home_directory(cfg, o, name)],
        "loginShell": [o.shell if o.shell is not None else cfg.userLoginShell],
        "gecos": [gecos], "userAccountControl": [AD_NEW_ACCOUNT_CONTROL],
    }
    if o.given_name:
        attrs["givenName"] = [given]
    if o.surname:
        attrs["sn"] = [sn]
    if o.must_change:
        attrs["pwdLastSet"] = ["0"]
    if o.mail:
        domain_part = cfg.mailDomain
        attrs["mail"] = [m if "@" in m[1:] or not domain_part else f"{m}@{domain_part}"
                         for m in o.mail]
    for key, value in o.attrs:
        _merge(attrs, key, [value])
    return attrs


def _ad_checks(d: Directory, o: UserAddOptions) -> None:
    """Options that have no meaning for an Active Directory account."""
    if o.machine:
        d.not_in_ad("creating computer accounts (-w, -W, -i; AD computers join the domain)")
    for flag, opt in ((o.samba, "-a"), (o.aix, "-b"), (o.mail_local, "-O"),
                      (o.mail_to, "-T"), (o.can_change is not None, "-A"),
                      (o.acct_flags, "-H"), (o.home_drive, "-D"), (o.home_path, "-C"),
                      (o.profile_path, "-F"), (o.logon_script, "-E")):
        if flag:
            d.not_in_ad(f"{opt} (a Samba or LDAP-only attribute)")
    if len(o.name) > AD_MAX_LOGIN_LENGTH:
        raise ModelError(f"login name {o.name!r} is longer than {AD_MAX_LOGIN_LENGTH} "
                         "characters (sAMAccountName)")


def _resolve_primary_group(d: Directory, o: UserAddOptions):
    """(gid, group entry or None). -g accepts a name or a number; without
    -g the configured default (defaultUserGid / defaultComputerGid) is used."""
    if o.group is None:
        default = d.cfg.defaultComputerGid if o.machine else d.cfg.defaultUserGid
        if not default.isdigit():
            raise ModelError(f"default gid is not a number: {default!r}")
        return int(default), d.group_by_gid(int(default))
    if o.group.isdigit():
        entry = d.group_by_gid(int(o.group))
    else:
        entry = d.group(o.group)
    if entry is None or not (entry.get("gidNumber") or "").isdigit():
        raise ModelError(f"unknown group {o.group}")
    return int(entry.get("gidNumber")), entry


def add_user(d: Directory, o: UserAddOptions,
             confirm_ous: Callable[[list[str]], bool] = lambda dns: False,
             smbpasswd: Callable[[str], None] | None = None,
             now: Callable[[], float] = time.time) -> UserAddResult:
    """Create the account described by `o`. See the module docstring."""
    cfg = d.cfg
    name = o.name
    use_smbpasswd = o.kind == "user" and o.samba and cfg_flag(cfg.with_smbpasswd)

    # ------------------------------------------------ checks (no writes)
    if d.ad:
        _ad_checks(d, o)
    if d.find_users(name):
        raise ModelError(f"user {name} already exists")
    gid, group_entry = _resolve_primary_group(d, o)

    supplementary = []
    if o.machine and o.groups:
        log.warning("-G is ignored for computer accounts")
    elif o.groups:
        for g in o.groups:
            entry = d.group(g, or_gid=True)
            if entry is None:
                raise ModelError(f"group {g} doesn't exist")
            supplementary.append(entry)

    group_sid = None
    if o.wants_samba:
        group_sid = group_entry.get("sambaSID") if group_entry is not None else None
        if not group_sid:
            raise ModelError(f"group with gid {gid} is not mapped to a Samba SID "
                             "(see smbldap group mod -a)")

    if o.uid is not None and not o.non_unique:
        owner = d.user_by_uid(o.uid)
        if owner is not None:
            raise ModelError(f"uid {o.uid} is already used by {owner.dn} "
                             "(use --non-unique to allow)")
        if local_uid_exists(o.uid):
            raise ModelError(f"uid {o.uid} is already used by a system account "
                             "(use --non-unique to allow)")

    if o.machine:
        base = d._require("computersdn")
        missing_ous: list[tuple[str, str]] = []
    else:
        base = d._require("usersdn")
        missing_ous = []
        for ou in ou_path(o.ou):
            dn = f"ou={escape_rdn_value(ou)},{base}"
            # once one level is missing, everything below it is missing too
            if missing_ous or not d.session.search(
                    base, f"(&(objectClass=organizationalUnit)(ou={escape_filter(ou)}))",
                    scope="one", attrs=["ou"]):
                missing_ous.append((dn, ou))
            base = dn
    if missing_ous and not confirm_ous([dn for dn, _ in missing_ous]):
        raise ModelError("organizational unit "
                         + ", ".join(dn for dn, _ in missing_ous)
                         + " does not exist; nothing was created")

    # ------------------------------------------------------------ writes
    for dn, ou in missing_ous:
        d.session.add(dn, {"objectClass": ["top", "organizationalUnit"], "ou": ou})

    uid = o.uid if o.uid is not None else d.next_uid()
    sid = None
    if o.wants_samba and not use_smbpasswd:
        sid = samba.make_sid(d._require("SID"), d.user_rid(uid))
        d._check_sid_available(sid)

    dn = f"{d.user_rdn(name)},{base}"
    if d.ad:
        attrs = build_ad_user_attrs(cfg, o, name, uid, gid, d.ad_domain)
    elif o.machine:
        attrs = build_machine_attrs(cfg, o, name, uid, gid, sid, group_sid, int(now()))
    else:
        single = d.session.is_single_valued("mailRoutingAddress")
        attrs = build_user_attrs(cfg, o, name, uid, gid, sid, group_sid, use_smbpasswd,
                                 mail_routing_single=single is not False)
    d.session.add(dn, attrs)

    home = None if o.machine else attrs[d.profile.home_attr][0]
    result = UserAddResult(dn, uid, gid, home, [m for m, _ in missing_ous])
    if o.machine:
        return result

    if use_smbpasswd:
        if smbpasswd is None:
            raise ModelError("with_smbpasswd is set but no smbpasswd runner was given")
        smbpasswd(name)
        paths = samba_path_attrs(cfg, o, name)
        if paths:
            d.session.modify(dn, [("add", k, v) for k, v in paths.items()])

    # Group memberships (Perl: primary group unless it is defaultUserGid,
    # then each -G group).
    targets = []
    if group_entry is not None and str(gid) != cfg.defaultUserGid:
        targets.append(group_entry)
    targets += supplementary
    done = set()
    for entry in targets:
        if entry.dn in done:
            continue
        done.add(entry.dn)
        if not d.update_group_members(entry.dn, add=[(name, dn)]):
            log.warning("user %s is already a member of %s", name, entry.get("cn"))
            continue
        result.groups.append(entry.get("cn") or entry.dn)
    return result


def create_home(path: str, skeleton: str | None, uid: int, gid: int, mode: int) -> None:
    """mkdir or copy the skeleton, then chown everything to uid:gid and
    chmod the top directory. (The Perl script only chowned the skeleton
    copy, leaving a plain mkdir'ed home owned by root.)"""
    if os.path.lexists(path):
        log.warning("home directory %s already exists; check it manually", path)
        return
    if skeleton and os.path.isdir(skeleton):
        shutil.copytree(skeleton, path, symlinks=True)
    else:
        if skeleton:
            log.warning("skeleton directory %s does not exist; creating an empty home",
                        skeleton)
        os.mkdir(path)
    for root, dirs, files in os.walk(path):
        for entry in [root] + [os.path.join(root, n) for n in dirs + files]:
            os.lchown(entry, uid, gid)
    os.chmod(path, mode)
