# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""passwords.py: userPassword hashes, Samba flags, password-change plans."""
import base64
import dataclasses
import hashlib

import pytest

from conftest import CONFIG, NL
from smbldap_tools import passwords, samba
from smbldap_tools.ldap_client import Entry
from smbldap_tools.passwords import PasswordError, acct_flags, hash_password, password_plan

NOW = 1_700_000_000

# macOS has no libcrypt; the package builds run these tests on Linux.
NEEDS_LIBCRYPT = pytest.mark.skipif(not passwords.crypt_available(),
                                    reason="no libcrypt on this platform")


# --------------------------------------------------------------- hashes

def test_unsalted_hashes():
    assert hash_password("password", "MD5") == "{MD5}X03MO1qnZdYdgyfeuILPmQ=="
    assert hash_password("password", "SHA") == "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="
    assert hash_password("password", "CLEARTEXT") == "password"
    assert hash_password("password", "sha") == "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="


@pytest.mark.parametrize("scheme, algo, size", [("SSHA", hashlib.sha1, 20),
                                                ("SMD5", hashlib.md5, 16)])
def test_salted_hashes_verify(scheme, algo, size):
    value = hash_password("pässword", scheme)
    assert value.startswith("{" + scheme + "}")
    raw = base64.b64decode(value[len(scheme) + 2:])
    digest, salt = raw[:size], raw[size:]
    assert len(salt) == 4
    assert algo("pässword".encode() + salt).digest() == digest
    assert hash_password("pässword", scheme) != value  # random salt


@pytest.mark.parametrize("fmt, prefix, length", [("$6$%.16s", "$6$", None),
                                                 ("$1$%.8s", "$1$", None),
                                                 ("%s", "", 13)])
@NEEDS_LIBCRYPT
def test_crypt_hashes_verify(fmt, prefix, length):
    value = hash_password("password", "CRYPT", fmt)
    assert value.startswith("{CRYPT}" + prefix)
    hashed = value[len("{CRYPT}"):]
    assert passwords.crypt("password", hashed) == hashed
    assert passwords.crypt("wrong", hashed) != hashed
    if length:
        assert len(hashed) == length


def test_crypt_errors():
    with pytest.raises(PasswordError, match="bad crypt_salt_format"):
        hash_password("password", "CRYPT", "!!")      # no %s
    with pytest.raises(PasswordError, match="unknown password hash scheme"):
        hash_password("password", "ROT13")


@NEEDS_LIBCRYPT
def test_crypt_rejected_salt():
    with pytest.raises(PasswordError, match="rejected the salt"):
        hash_password("password", "CRYPT", "!!%.0s")  # formats, but not a valid salt


def test_crypt_without_libcrypt(monkeypatch):
    def no_library(name):
        raise OSError(f"{name}: not found")
    monkeypatch.setattr(passwords, "_libcrypt", None)
    monkeypatch.setattr(passwords.ctypes, "CDLL", no_library)
    assert not passwords.crypt_available()
    with pytest.raises(PasswordError, match="need libcrypt, which was not found"):
        hash_password("password", "CRYPT", "$6$%.16s")


def test_slappasswd_gets_password_on_stdin(tmp_path):
    log = tmp_path / "argv"
    tool = tmp_path / "slappasswd"
    tool.write_text("#!/bin/sh" + NL + f'echo "$@" > {log}' + NL
                    + 'printf "{SSHA}fake-%s" "$(cat)"' + NL)
    tool.chmod(0o755)
    assert passwords.hash_with_slappasswd("s3cret", "SSHA", "%s", str(tool)) == "{SSHA}fake-s3cret"
    argv = log.read_text()
    assert "-T /dev/stdin" in argv and "s3cret" not in argv
    passwords.hash_with_slappasswd("x", "CRYPT", "$1$%.8s", str(tool))
    assert "-c $1$%.8s" in log.read_text()
    with pytest.raises(PasswordError, match="cannot run"):
        passwords.hash_with_slappasswd("x", "SSHA", "%s", str(tmp_path / "missing"))


# -------------------------------------------------------- account flags

@pytest.mark.parametrize("current, add, remove, expected", [
    ("[UX         ]", "", "X", "[U          ]"),
    ("[UDX]", "", "X", "[UD         ]"),       # D (disabled) is kept
    (None, "", "X", "[U          ]"),
    ("[U          ]", "X", "", "[UX         ]"),
    ("[U]", "U", "", "[U          ]"),
])
def test_acct_flags(current, add, remove, expected):
    assert acct_flags(current, add, remove) == expected


# ---------------------------------------------------------------- plans

ALICE = Entry("uid=alice", {
    "objectClass": ("posixAccount", "shadowAccount", "sambaSamAccount"),
    "sambaAcctFlags": ("[UX         ]",)})
BOB = Entry("uid=bob", {"objectClass": ("posixAccount", "shadowAccount")})
PLAIN = Entry("uid=x", {"objectClass": ("posixAccount",)})


def _cfg(**kw):
    return dataclasses.replace(CONFIG, **kw)


def _changes(plan):
    return {attr: values for _, attr, values in plan.changes}


def test_plan_admin_default():
    c = _changes(password_plan(_cfg(), ALICE, "password", NOW, as_admin=True))
    assert c["sambaNTPassword"] == [samba.nt_hash("password")]
    assert c["sambaLMPassword"] == [samba.NO_LM_HASH]           # lanmanPassword off
    assert c["sambaPwdLastSet"] == [str(NOW)]
    assert c["userPassword"][0].startswith("{SSHA}")
    assert c["shadowLastChange"] == [str(NOW // 86400)]
    assert "sambaAcctFlags" not in c and "shadowMax" not in c and "sambaPwdMustChange" not in c


def test_plan_with_lanman():
    c = _changes(password_plan(_cfg(lanmanPassword="1"), ALICE, "password", NOW, True))
    assert c["sambaLMPassword"] == [samba.lm_hash("password")]


def test_plan_max_password_age():
    cfg = _cfg(defaultMaxPasswordAge="45")
    admin = _changes(password_plan(cfg, ALICE, "pw", NOW, as_admin=True))
    assert admin["sambaPwdMustChange"] == [str(NOW + 45 * 86400)]
    assert admin["sambaAcctFlags"] == ["[U          ]"]
    assert admin["shadowMax"] == ["45"]
    user = _changes(password_plan(cfg, ALICE, "pw", NOW, as_admin=False))
    assert user["sambaPwdMustChange"] == [str(NOW + 45 * 86400)]
    assert "sambaAcctFlags" not in user and "shadowMax" not in user


def test_plan_must_change():
    c = _changes(password_plan(_cfg(), ALICE, "pw", NOW, True, must_change=True))
    assert c["sambaPwdLastSet"] == ["0"] and c["sambaPwdMustChange"] == ["0"]
    assert c["sambaAcctFlags"] == ["[U          ]"]


def test_plan_unix_or_samba_only():
    unix = _changes(password_plan(_cfg(), ALICE, "pw", NOW, True, samba_pw=False))
    assert "sambaNTPassword" not in unix and "userPassword" in unix
    smb = _changes(password_plan(_cfg(), ALICE, "pw", NOW, True, unix=False))
    assert "userPassword" not in smb and "shadowLastChange" not in smb
    assert "sambaNTPassword" in smb


def test_plan_non_samba_and_non_shadow_entries():
    c = _changes(password_plan(_cfg(), BOB, "pw", NOW, True))
    assert set(c) == {"userPassword", "shadowLastChange"}
    c = _changes(password_plan(_cfg(), PLAIN, "pw", NOW, True))
    assert set(c) == {"userPassword"}
    c = _changes(password_plan(_cfg(shadowAccount="0"), BOB, "pw", NOW, True))
    assert set(c) == {"userPassword"}


def test_plan_exop_and_smbpasswd():
    plan = password_plan(_cfg(hash_encrypt="exop"), BOB, "pw", NOW, True)
    assert plan.exop and "userPassword" not in _changes(plan)
    plan = password_plan(_cfg(with_smbpasswd="1"), ALICE, "pw", NOW, True)
    assert plan.samba_via_smbpasswd and "sambaNTPassword" not in _changes(plan)


# ------------------------------------------------------------ smbpasswd

def test_run_smbpasswd(tmp_path):
    log = tmp_path / "log"
    tool = tmp_path / "smbpasswd"
    tool.write_text("#!/bin/sh" + NL + f'echo "$@" > {log}; cat >> {log}' + NL)
    tool.chmod(0o755)
    passwords.run_smbpasswd(str(tool), "alice", "new")
    assert log.read_text().splitlines() == ["-s alice", "new", "new"]
    passwords.run_smbpasswd(str(tool), None, "new", old="old")
    assert log.read_text().splitlines() == ["-s", "old", "new", "new"]
    tool.write_text("#!/bin/sh" + NL + "echo nope >&2; exit 1" + NL)
    with pytest.raises(PasswordError, match="smbpasswd failed: nope"):
        passwords.run_smbpasswd(str(tool), "alice", "new")
