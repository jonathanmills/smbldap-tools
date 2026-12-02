# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Password hashing and the attribute changes of a password change.

userPassword schemes (config hash_encrypt): CLEARTEXT, CRYPT, MD5, SMD5,
SHA, SSHA, or "exop" (let the server hash it via the LDAP Password Modify
extended operation, RFC 3062). With with_slappasswd=1 the hash is made by
OpenLDAP's slappasswd instead.

CRYPT uses the system's libcrypt through ctypes (Python 3.13 removed the
crypt module), so every salt format the system supports works:
crypt_salt_format "%s" (DES), "$1$%.8s" (MD5), "$5$%.16s", "$6$%.16s"...
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import os
import secrets
import string
import subprocess
from dataclasses import dataclass

from . import samba
from .config.schema import HASH_SCHEMES
from .ldap_client import Change, Entry

NL = chr(10)

SCHEMES = HASH_SCHEMES
EXOP = "exop"
SALT_CHARS = "./" + string.digits + string.ascii_uppercase + string.ascii_lowercase
WIN_MAGIC = "2147483647"


class PasswordError(Exception):
    """A password could not be hashed or set (operational error)."""


# ------------------------------------------------------------------ crypt

_libcrypt = None


def _crypt_function():
    global _libcrypt
    if _libcrypt is None:
        name = ctypes.util.find_library("crypt") or "libcrypt.so.1"
        try:
            lib = ctypes.CDLL(name)
        except OSError as exc:
            raise PasswordError(f"CRYPT hashes need libcrypt, which was not found: {exc}")
        lib.crypt.restype = ctypes.c_char_p
        lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        _libcrypt = lib.crypt
    return _libcrypt


def crypt_available() -> bool:
    """True if the system has libcrypt (Linux does; macOS does not)."""
    try:
        _crypt_function()
    except PasswordError:
        return False
    return True


def crypt(password: str, salt: str) -> str:
    result = _crypt_function()(password.encode("utf-8"), salt.encode("utf-8"))
    if not result or result.startswith(b"*"):
        raise PasswordError(f"libcrypt rejected the salt {salt!r} "
                            "(check crypt_salt_format)")
    return result.decode("ascii")


def random_salt(length: int = 32) -> str:
    """Perl password_salt(): characters from [./0-9A-Za-z]."""
    return "".join(secrets.choice(SALT_CHARS) for _ in range(length))


# ----------------------------------------------------------- userPassword

def hash_password(password: str, scheme: str, crypt_salt_format: str = "%s") -> str:
    """RFC 2307 userPassword value, e.g. '{SSHA}...' (Perl password_hash_internal)."""
    scheme = scheme.upper()
    pw = password.encode("utf-8")
    b64 = lambda data: base64.b64encode(data).decode("ascii")  # noqa: E731
    if scheme == "CLEARTEXT":
        return password
    if scheme == "CRYPT":
        try:
            salt = crypt_salt_format % random_salt()
        except (TypeError, ValueError) as exc:
            raise PasswordError(f"bad crypt_salt_format {crypt_salt_format!r}: {exc}")
        return "{CRYPT}" + crypt(password, salt)
    if scheme == "MD5":
        return "{MD5}" + b64(hashlib.md5(pw).digest())
    if scheme == "SHA":
        return "{SHA}" + b64(hashlib.sha1(pw).digest())
    if scheme in ("SMD5", "SSHA"):
        salt = os.urandom(4)
        algo = hashlib.md5 if scheme == "SMD5" else hashlib.sha1
        return "{" + scheme + "}" + b64(algo(pw + salt).digest() + salt)
    raise PasswordError(f"unknown password hash scheme: {scheme}")


def hash_with_slappasswd(password: str, scheme: str, crypt_salt_format: str,
                         slappasswd: str) -> str:
    """Hash with OpenLDAP's slappasswd. The password is passed on stdin
    (-T /dev/stdin), not on the command line where `ps` would show it, as
    the Perl version did."""
    scheme = scheme.upper()
    if scheme == "CLEARTEXT":
        return password
    argv = [slappasswd, "-h", "{" + scheme + "}", "-T", "/dev/stdin"]
    if scheme == "CRYPT":
        argv += ["-c", crypt_salt_format]
    try:
        proc = subprocess.run(argv, input=password, text=True, capture_output=True,
                              check=False, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise PasswordError(f"cannot run {slappasswd}: {exc}")
    hashed = proc.stdout.strip()
    if proc.returncode != 0 or not hashed:
        raise PasswordError(f"slappasswd failed: {(proc.stderr or '').strip()}")
    return hashed


def user_password_value(cfg, password: str) -> str:
    if cfg.with_slappasswd not in ("", "0"):
        return hash_with_slappasswd(password, cfg.hash_encrypt, cfg.crypt_salt_format,
                                    cfg.slappasswd)
    return hash_password(password, cfg.hash_encrypt, cfg.crypt_salt_format)


# --------------------------------------------------------- Samba flags

def acct_flags(current: str | None, add: str = "", remove: str = "") -> str:
    """Edit sambaAcctFlags ('[UX         ]') keeping the other flags.
    The Perl tool replaced the whole value with '[U]', which also cleared
    flags such as D (disabled)."""
    inner = (current or "[U]").strip().strip("[]").replace(" ", "")
    flags = [f for f in inner if f not in remove]
    flags += [f for f in add if f not in flags]
    return "[" + "".join(flags).ljust(11) + "]"


# ------------------------------------------------------------- changes

@dataclass
class PasswordPlan:
    """What a password change writes: `changes` go in one modify; if
    `exop` is set the Unix password is set with the extended operation
    first (the server hashes it)."""
    changes: list[Change]
    exop: bool = False
    samba_via_smbpasswd: bool = False


def password_plan(cfg, entry: Entry, password: str, now: int, as_admin: bool,
                  unix: bool = True, samba_pw: bool = True,
                  must_change: bool = False) -> PasswordPlan:
    """The modifications for setting `password` on `entry` (smbldap-passwd).

    Samba part (only if the entry is a sambaSamAccount and samba_pw):
    LM/NT hashes, sambaPwdLastSet; with defaultMaxPasswordAge a new
    sambaPwdMustChange (and, as admin, the X "never expires" flag removed);
    must_change (-B) forces a change at next logon. Unix part (if unix):
    userPassword (unless exop) and, for shadowAccount entries,
    shadowLastChange (+ shadowMax as admin with defaultMaxPasswordAge).
    """
    changes: list[Change] = []
    plan = PasswordPlan(changes)
    max_age = cfg.defaultMaxPasswordAge
    max_age = int(max_age) if max_age and max_age.isdigit() else None

    if samba_pw and entry.has_object_class("sambaSamAccount"):
        if cfg.with_smbpasswd not in ("", "0"):
            plan.samba_via_smbpasswd = True
        else:
            lm, nt = samba.password_hash_samba(password, cfg.lanmanPassword not in ("", "0"))
            flags = entry.get("sambaAcctFlags")
            new_flags = None
            last_set, must = str(now), None
            if max_age is not None:
                must = str(now + max_age * 86400)
                if as_admin:
                    new_flags = acct_flags(flags, remove="X")
            if must_change:
                # Samba forces a change when sambaPwdLastSet is 0 and the
                # account does not have the X flag.
                last_set, must = "0", "0"
                new_flags = acct_flags(flags, remove="X")
            changes += [("replace", "sambaLMPassword", [lm]),
                        ("replace", "sambaNTPassword", [nt]),
                        ("replace", "sambaPwdLastSet", [last_set])]
            if must is not None:
                changes.append(("replace", "sambaPwdMustChange", [must]))
            if new_flags is not None and new_flags != flags:
                changes.append(("replace", "sambaAcctFlags", [new_flags]))

    if unix:
        if cfg.hash_encrypt.lower() == EXOP:
            plan.exop = True
        else:
            changes.append(("replace", "userPassword", [user_password_value(cfg, password)]))
        if cfg.shadowAccount not in ("", "0") and entry.has_object_class("shadowAccount"):
            changes.append(("replace", "shadowLastChange", [str(now // 86400)]))
            if as_admin and max_age is not None:
                changes.append(("replace", "shadowMax", [str(max_age)]))
    return plan


def run_smbpasswd(smbpasswd: str, user: str | None, new: str, old: str | None = None) -> None:
    """with_smbpasswd=1: let Samba set the password. As admin:
    `smbpasswd -s user` (new twice); as the user: `smbpasswd -s` (old, new, new)."""
    argv = [smbpasswd, "-s"] + ([user] if user else [])
    lines = ([old] if old is not None else []) + [new, new]
    try:
        proc = subprocess.run(argv, input=NL.join(lines) + NL, text=True,
                              capture_output=True, check=False, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise PasswordError(f"cannot run {smbpasswd}: {exc}")
    if proc.returncode != 0:
        raise PasswordError("smbpasswd failed: "
                            + (proc.stderr or proc.stdout or "").strip())
