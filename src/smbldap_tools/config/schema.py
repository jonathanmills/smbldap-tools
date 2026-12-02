# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Typed config schema: legacy key renames, ${var} interpolation, defaults, validation."""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

BS = chr(92)  # backslash, built without a literal backslash in source

D = BS + "d"          # regex sequence backslash-d
DOLLAR = BS + "$"     # regex sequence backslash-$

LEGACY_RENAMES = {
    "password_hash": "hash_encrypt",
    "password_crypt_salt_format": "crypt_salt_format",
    "groupSchema": "ldapSchema",   # 2.1.0 name (it was groups only then)
}


class ConfigError(Exception):
    """Fatal configuration problem (missing file, bad value, cycle...)."""


DEFAULTS = {
    "slaveLDAP": "ldap://127.0.0.1/",
    "masterLDAP": "ldap://127.0.0.1/",
    "ldapTLS": "0",
    "verify": "none",
    "scope": "sub",
    "hash_encrypt": "SSHA",
    "crypt_salt_format": "%s",
    "userLoginShell": "/bin/bash",
    "userHome": "/home/%U",
    "userHomeDirectoryMode": "700",
    "userGecos": "System User",
    "defaultUserGid": "513",
    "defaultComputerGid": "515",
    "skeletonDir": "/etc/skel",
    "shadowAccount": "1",
    "userSmbHome": "",
    "userProfile": "",
    "userHomeDrive": "",
    "userScript": "",
    "mailDomain": "",
    "lanmanPassword": "0",
    "with_smbpasswd": "0",
    "smbpasswd": "/usr/bin/smbpasswd",
    "with_slappasswd": "0",
    "slappasswd": "/usr/sbin/slappasswd",
    "nscd": "/usr/sbin/nscd",
    "sss_cache": "/usr/sbin/sss_cache",
    "ldapSchema": "rfc2307",
    "groupMemberUid": "0",
}

#: directory schema modes, named like SSSD's ldap_schema
LDAP_SCHEMAS = ("rfc2307", "rfc2307bis", "ad")

HASH_SCHEMES = ("CLEARTEXT", "CRYPT", "MD5", "SMD5", "SHA", "SSHA")

DN_FIELDS = ("usersdn", "computersdn", "groupsdn", "idmapdn", "sambaUnixIdPooldn")

_SID_RE = re.compile("^S-1-5-21(-" + D + "+){3}$")
# Only ${name}, as in Perl's subst_configvar (a bare $name is left alone).
_VAR_RE = re.compile(DOLLAR + BS + "{([A-Za-z_][A-Za-z0-9_]*)" + BS + "}")


def interpolate(values: dict[str, str]) -> dict[str, str]:
    """${name} substitution against config keys. Cycles are fatal."""
    resolved: dict[str, str] = {}

    def resolve(name: str, stack: list[str]) -> str | None:
        if name in resolved:
            return resolved[name]
        if name in stack:
            raise ConfigError("circular reference: " + " -> ".join(stack + [name]))
        if name not in values:
            log.warning("undefined config variable $%s left as-is", name)
            return None
        resolved[name] = _VAR_RE.sub(
            lambda m: (lambda r: r if r is not None else m.group(0))(
                resolve(m.group(1), stack + [name])
            ),
            values[name],
        )
        return resolved[name]

    for key in values:
        resolve(key, [])
    return resolved


@dataclass
class SmbldapConfig:
    suffix: str = ""  # default "" so from_dict({}) raises ConfigError, not TypeError
    SID: str = ""
    sambaDomain: str = ""
    slaveLDAP: str = DEFAULTS["slaveLDAP"]
    masterLDAP: str = DEFAULTS["masterLDAP"]
    # Legacy (pre-URI) form: bare host names in slaveLDAP/masterLDAP plus
    # these ports, and ldapSSL="1" for ldaps.
    slavePort: str = ""
    masterPort: str = ""
    ldapSSL: str = "0"
    ldapTLS: str = DEFAULTS["ldapTLS"]
    verify: str = DEFAULTS["verify"]
    cafile: str = ""
    clientcert: str = ""
    clientkey: str = ""
    usersdn: str = ""
    computersdn: str = ""
    groupsdn: str = ""
    idmapdn: str = ""
    sambaUnixIdPooldn: str = ""
    scope: str = DEFAULTS["scope"]
    hash_encrypt: str = DEFAULTS["hash_encrypt"]
    crypt_salt_format: str = DEFAULTS["crypt_salt_format"]
    extra: dict[str, str] = field(default_factory=dict)
    userLoginShell: str = DEFAULTS["userLoginShell"]
    userHome: str = DEFAULTS["userHome"]
    userHomeDirectoryMode: str = DEFAULTS["userHomeDirectoryMode"]
    userGecos: str = DEFAULTS["userGecos"]
    defaultUserGid: str = DEFAULTS["defaultUserGid"]
    defaultComputerGid: str = DEFAULTS["defaultComputerGid"]
    skeletonDir: str = DEFAULTS["skeletonDir"]
    shadowAccount: str = DEFAULTS["shadowAccount"]
    defaultMaxPasswordAge: str = ""
    userSmbHome: str = DEFAULTS["userSmbHome"]
    userProfile: str = DEFAULTS["userProfile"]
    userHomeDrive: str = DEFAULTS["userHomeDrive"]
    userScript: str = DEFAULTS["userScript"]
    mailDomain: str = DEFAULTS["mailDomain"]
    lanmanPassword: str = DEFAULTS["lanmanPassword"]
    with_smbpasswd: str = DEFAULTS["with_smbpasswd"]
    smbpasswd: str = DEFAULTS["smbpasswd"]
    with_slappasswd: str = DEFAULTS["with_slappasswd"]
    slappasswd: str = DEFAULTS["slappasswd"]
    nscd: str = DEFAULTS["nscd"]  # cache to invalidate after changes; "" disables
    sss_cache: str = DEFAULTS["sss_cache"]  # SSSD cache tool; "" disables
    no_banner: str = ""
    # rfc2307: posixGroup + memberUid; rfc2307bis: groupOfNames + posixGroup
    # with member DNs (and memberUid too if groupMemberUid is on); ad: Active
    # Directory user/group objects (as SSSD's ldap_schema)
    ldapSchema: str = DEFAULTS["ldapSchema"]
    groupMemberUid: str = DEFAULTS["groupMemberUid"]

    @classmethod
    def from_dict(cls, raw: dict[str, str]) -> "SmbldapConfig":
        values: dict[str, str] = {}
        for key, value in raw.items():
            new_key = LEGACY_RENAMES.get(key)
            if new_key:
                log.warning("deprecated config key %r, use %r", key, new_key)
                key = new_key
            values[key] = value
        # 0.8.4 and older: userHomePrefix="/home" meant userHome="/home/%U".
        prefix = values.pop("userHomePrefix", None)
        if prefix is not None and "userHome" not in values:
            values["userHome"] = prefix.rstrip("/") + "/%U"
        values = interpolate(values)

        known = set(cls.__dataclass_fields__) - {"extra"}
        kwargs = {k: v for k, v in values.items() if k in known}
        extra = {k: v for k, v in values.items() if k not in known}
        if extra:
            log.warning("unknown config keys kept in 'extra': %s", sorted(extra))
        cfg = cls(**kwargs, extra=extra)  # type: ignore[arg-type]

        if not cfg.suffix:
            raise ConfigError("required key 'suffix' is missing or empty")
        if cfg.SID and not _SID_RE.match(cfg.SID):
            raise ConfigError(f"invalid SID format: {cfg.SID!r}")
        if cfg.verify not in {"none", "optional", "require"}:
            raise ConfigError(f"verify must be none|optional|require, got {cfg.verify!r}")
        if cfg.ldapTLS not in {"0", "1"}:
            raise ConfigError(f"ldapTLS must be 0 or 1, got {cfg.ldapTLS!r}")
        if cfg.hash_encrypt.lower() == "exop":
            cfg.hash_encrypt = "exop"
        elif cfg.hash_encrypt.upper() in HASH_SCHEMES:
            cfg.hash_encrypt = cfg.hash_encrypt.upper()
        else:
            raise ConfigError(f"hash_encrypt must be one of {', '.join(HASH_SCHEMES)} "
                              f"or exop, got {cfg.hash_encrypt!r}")
        if cfg.ldapSSL not in {"0", "1", ""}:
            raise ConfigError(f"ldapSSL must be 0 or 1, got {cfg.ldapSSL!r}")
        for key in ("slavePort", "masterPort"):
            port = getattr(cfg, key)
            if port and not (port.isdigit() and 0 < int(port) < 65536):
                raise ConfigError(f"{key} must be a TCP port number, got {port!r}")
        cfg.ldapSchema = cfg.ldapSchema.lower()
        if cfg.ldapSchema not in LDAP_SCHEMAS:
            raise ConfigError(f"ldapSchema must be {', '.join(LDAP_SCHEMAS)}, "
                              f"got {cfg.ldapSchema!r}")
        if cfg.ldapSchema == "ad" and not any(
                p.strip().lower().startswith("dc=") for p in cfg.suffix.split(",")):
            raise ConfigError('ldapSchema="ad": suffix must be the domain DN '
                              '(DC=corp,DC=example)')
        if cfg.groupMemberUid not in {"0", "1", ""}:
            raise ConfigError(f"groupMemberUid must be 0 or 1, got {cfg.groupMemberUid!r}")
        if cfg.scope not in {"base", "one", "sub"}:
            raise ConfigError(f"scope must be base|one|sub, got {cfg.scope!r}")
        for f in DN_FIELDS:
            dn = getattr(cfg, f)
            if dn and not dn.lower().endswith(cfg.suffix.lower()):
                setattr(cfg, f, f"{dn},{cfg.suffix}")
        # Perl: the ID pool defaults to the sambaDomain entry
        if not cfg.sambaUnixIdPooldn and cfg.sambaDomain:
            cfg.sambaUnixIdPooldn = cfg.sambaDomaindn
        return cfg

    @property
    def sambaDomaindn(self) -> str:
        """DN of the sambaDomain entry (not a config key; Perl computed it too)."""
        return f"sambaDomainName={self.sambaDomain},{self.suffix}" if self.sambaDomain else ""