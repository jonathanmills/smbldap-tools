# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""smbldap passwd (and user add -P) against the mock directory."""
import io

import pytest

from conftest import CONFIG, NL, invalidated
from smbldap_tools import samba
from smbldap_tools.cli import common, main, passwd, shims
from smbldap_tools.config import load_config
from smbldap_tools.ldap_client import LdapError
from smbldap_tools.models import Directory
from test_accounts import add_mapped_groups

NT_PASSWORD = samba.nt_hash("password")


def _run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def _user(sess, name):
    return Directory(sess, CONFIG).user(name)


def _answers(monkeypatch, *answers):
    it = iter(answers)
    prompts = []
    monkeypatch.setattr(passwd.getpass, "getpass", lambda prompt: prompts.append(prompt) or next(it))
    return prompts


@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(common, "is_root", lambda: True)
    monkeypatch.setattr(common, "current_login", lambda: "root")


@pytest.fixture
def as_alice(monkeypatch, mock_ldap):
    """Non-root alice; her bind works with the password 'oldpw'."""
    monkeypatch.setattr(common, "is_root", lambda: False)
    monkeypatch.setattr(common, "current_login", lambda: "alice")
    binds = []

    def connect_as(cfg, dn, password):
        binds.append(dn)
        if password != "oldpw":
            raise LdapError("invalidCredentials")
        return mock_ldap
    monkeypatch.setattr(common, "connect_as", connect_as)
    monkeypatch.setattr(common, "connect_anonymous", lambda cfg: mock_ldap)
    return binds


# ----------------------------------------------------------------- root

def test_root_changes_unix_and_samba(mock_ldap, as_root, monkeypatch, capsys):
    prompts = _answers(monkeypatch, "password", "password")
    rc, out, _ = _run(capsys, "passwd", "alice")
    assert rc == 0
    assert out == "Changing UNIX and samba passwords for alice" + NL
    assert prompts == ["New password: ", "Retype new password: "]
    e = _user(mock_ldap, "alice")
    assert e.get("sambaNTPassword") == NT_PASSWORD
    assert e.get("userPassword").startswith("{SSHA}")
    assert e.get("sambaPwdLastSet") != "1700000000"
    assert mock_ldap.calls == [True] and invalidated(mock_ldap) == [(["alice"], [], False)]


def test_root_password_from_stdin(mock_ldap, as_root, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("password" + NL))
    assert _run(capsys, "passwd", "-p", "alice")[0] == 0
    assert _user(mock_ldap, "alice").get("sambaNTPassword") == NT_PASSWORD


def test_mismatch_and_empty(mock_ldap, as_root, monkeypatch, capsys):
    _answers(monkeypatch, "one", "two")
    rc, _, err = _run(capsys, "passwd", "alice")
    assert rc == 1 and "don't match" in err
    _answers(monkeypatch, "", "")
    rc, _, err = _run(capsys, "passwd", "alice")
    assert rc == 1 and "must not be empty" in err
    assert _user(mock_ldap, "alice").get("sambaNTPassword") == "8846F7EAEE8FB117AD06BDD830B7586C"


def test_unix_only_and_samba_only(mock_ldap, as_root, monkeypatch, capsys):
    _answers(monkeypatch, "password", "password")
    rc, out, _ = _run(capsys, "passwd", "-u", "alice")
    assert rc == 0 and out.startswith("Changing UNIX password for alice")
    e = _user(mock_ldap, "alice")
    assert e.get("userPassword").startswith("{SSHA}")
    assert e.get("sambaPwdLastSet") == "1700000000"  # Samba side untouched

    _answers(monkeypatch, "password", "password")
    rc, out, _ = _run(capsys, "passwd", "-s", "alice")
    assert rc == 0 and out.startswith("Changing samba password for alice")


def test_samba_only_on_non_samba_user(mock_ldap, as_root, capsys):
    rc, _, err = _run(capsys, "passwd", "-s", "bob")
    assert rc == 1 and "user bob has no Samba account" in err


def test_must_change_flag(mock_ldap, as_root, monkeypatch, capsys):
    _answers(monkeypatch, "password", "password")
    assert _run(capsys, "passwd", "-B", "alice")[0] == 0
    e = _user(mock_ldap, "alice")
    assert (e.get("sambaPwdMustChange"), e.get("sambaPwdLastSet")) == ("0", "0")
    assert e.get("sambaAcctFlags") == "[U          ]"


def test_missing_user(mock_ldap, as_root, capsys):
    rc, _, err = _run(capsys, "passwd", "nobody")
    assert rc == 1 and "user nobody doesn't exist" in err


def test_exop(mock_ldap, as_root, conf, monkeypatch, capsys):
    with conf.open("a") as f:
        f.write('hash_encrypt="exop"' + NL)
    calls = []
    mock_ldap.password_exop = lambda dn, new, old=None: calls.append((dn, new, old))
    _answers(monkeypatch, "password", "password")
    assert _run(capsys, "passwd", "bob")[0] == 0
    assert calls == [("uid=bob,ou=Users,dc=example,dc=com", "password", None)]
    assert _user(mock_ldap, "bob").get("userPassword") == "{SSHA}!locked"  # server's job


# ------------------------------------------------------------- non-root

def test_user_changes_own_password(mock_ldap, as_alice, monkeypatch, capsys):
    prompts = _answers(monkeypatch, "oldpw", "password", "password")
    rc, out, _ = _run(capsys, "passwd")
    assert rc == 0
    assert out.startswith("Identity validation..." + NL)
    assert prompts[0] == "Enter your UNIX password: "
    assert as_alice == ["uid=alice,ou=Users,dc=example,dc=com"]
    assert _user(mock_ldap, "alice").get("sambaNTPassword") == NT_PASSWORD
    assert mock_ldap.calls == []  # admin credentials never used


def test_user_wrong_current_password(mock_ldap, as_alice, monkeypatch, capsys):
    _answers(monkeypatch, "bad", "password", "password")
    rc, _, err = _run(capsys, "passwd")
    assert rc == 1 and "authentication failure" in err


def test_user_cannot_change_others_or_use_stdin(mock_ldap, as_alice, capsys):
    rc, _, err = _run(capsys, "passwd", "bob")
    assert rc == 1 and "only root" in err
    rc, _, err = _run(capsys, "passwd", "-p")
    assert rc == 1 and "only for root" in err


def test_non_root_does_not_need_bind_file(conf, tmp_path):
    (tmp_path / "smbldap_bind.conf").unlink()
    cfg = load_config({"SMBLDAP_CONF": str(conf)}, require_bind=False)
    assert cfg.bind is None
    with pytest.raises(Exception):
        load_config({"SMBLDAP_CONF": str(conf)})


# ---------------------------------------------------------- user add -P

def test_user_add_then_passwd(mock_ldap, as_root, monkeypatch, capsys):
    add_mapped_groups(mock_ldap)
    _answers(monkeypatch, "password", "password")
    rc, out, _ = _run(capsys, "user", "add", "-a", "-P", "carol")
    assert rc == 0 and "Changing UNIX and samba passwords for carol" in out
    assert _user(mock_ldap, "carol").get("sambaNTPassword") == NT_PASSWORD


def test_user_add_P_with_B_and_p(mock_ldap, as_root, monkeypatch, capsys):
    add_mapped_groups(mock_ldap)
    monkeypatch.setattr("sys.stdin", io.StringIO("password" + NL))
    rc, _, _ = _run(capsys, "user", "add", "-a", "-B", "1", "-P", "-p", "carol")
    assert rc == 0
    e = _user(mock_ldap, "carol")
    assert e.get("sambaNTPassword") == NT_PASSWORD
    assert e.get("sambaPwdMustChange") == "0"


def test_legacy_passwd_shim(mock_ldap, as_root, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["smbldap-passwd", "-p", "bob"])
    monkeypatch.setattr("sys.stdin", io.StringIO("password" + NL))
    assert shims.passwd() == 0
    assert _user(mock_ldap, "bob").get("userPassword").startswith("{SSHA}")


def test_own_dn_found_anonymously_in_sub_ou(mock_ldap, monkeypatch, conf):
    from smbldap_tools.cli.common import load
    import argparse
    mock_ldap.add("ou=admin,ou=Users,dc=example,dc=com",
                  {"objectClass": ["organizationalUnit"], "ou": "admin"})
    mock_ldap.add("uid=dave,ou=admin,ou=Users,dc=example,dc=com",
                  {"objectClass": ["posixAccount", "account"], "uid": "dave", "cn": "dave",
                   "uidNumber": "1500", "gidNumber": "513", "homeDirectory": "/home/dave"})
    monkeypatch.setattr(common, "connect_anonymous", lambda cfg: mock_ldap)
    cfg = load(argparse.Namespace(config=None), require_bind=False)
    assert common.own_dn(cfg, "dave") == "uid=dave,ou=admin,ou=Users,dc=example,dc=com"

    def refused(cfg):
        raise LdapError("anonymous bind refused")
    monkeypatch.setattr(common, "connect_anonymous", refused)
    assert common.own_dn(cfg, "dave") == "uid=dave,ou=Users,dc=example,dc=com"
