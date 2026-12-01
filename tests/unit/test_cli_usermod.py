# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""user mod (smbldap-usermod) through the CLI, against the mock directory."""
import pytest

from conftest import CONFIG, invalidated
from smbldap_tools import samba
from smbldap_tools.cli import _attach_dash_values, common, main, passwd, shims
from smbldap_tools.models import Directory
from test_accounts import add_mapped_groups


@pytest.fixture
def ldap(mock_ldap):
    add_mapped_groups(mock_ldap)
    return mock_ldap


def _run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def _u(sess, name):
    return Directory(sess, CONFIG).user(name)


def _g(sess, name):
    return Directory(sess, CONFIG).group(name)


def test_attach_dash_values():
    assert _attach_dash_values(["user", "mod", "-G", "-staff", "alice"]) == [
        "user", "mod", "-G-staff", "alice"]
    assert _attach_dash_values(["--group", "-staff", "-Z", "-title", "-M", "-", "x"]) == [
        "--group=-staff", "-Z-title", "-M", "-", "x"]
    assert _attach_dash_values(["-G", "staff", "-s", "-x"]) == ["-G", "staff", "-s", "-x"]


def test_user_mod_basic(ldap, capsys):
    assert _run(capsys, "user", "mod", "-s", "/bin/zsh", "-c", "Alice A.", "alice") == (0, "", "")
    e = _u(ldap, "alice")
    assert (e.get("loginShell"), e.get("gecos")) == ("/bin/zsh", "Alice A.")
    assert ldap.calls == [True] and invalidated(ldap) == [(["alice"], [], False)]


def test_group_removal_with_dash_value(ldap, capsys):
    assert _run(capsys, "user", "mod", "-G", "-staff", "alice")[0] == 0
    assert _g(ldap, "staff").values("memberUid") == ("bob",)
    assert _run(capsys, "user", "mod", "--group", "-Domain Admins", "alice")[0] == 0
    assert _g(ldap, "Domain Admins").values("memberUid") == ()


def test_attribute_delete_with_dash_value(ldap, capsys):
    assert _run(capsys, "user", "mod", "-Z", "title=Dr", "alice")[0] == 0
    assert _run(capsys, "user", "mod", "-Z", "-title", "alice")[0] == 0
    assert _u(ldap, "alice").get("title") is None


def test_rename_and_samba_disable(ldap, capsys):
    rc, _, _ = _run(capsys, "user", "mod", "-r", "alicia", "-I", "alice")
    assert rc == 0
    e = _u(ldap, "alicia")
    assert e.get("sambaAcctFlags") == "[UD         ]"
    assert "alicia" in _g(ldap, "staff").values("memberUid")


@pytest.mark.parametrize("argv, message", [
    (["user", "mod", "-e", "tomorrow", "alice"], "invalid date"),
    (["user", "mod", "--sambaExpire", "2030/01/01", "alice"], "invalid date"),
    (["user", "mod", "-X", "nope", "-N", "x", "alice"], "unknown encoding"),
])
def test_usage_errors_before_connecting(ldap, capsys, argv, message):
    rc, _, err = _run(capsys, *argv)
    assert rc == 2 and message in err
    assert ldap.calls == []


def test_exclusive_options(capsys):
    assert main(["user", "mod", "-L", "-U", "alice"]) == 2
    assert main(["user", "mod", "-I", "-J", "alice"]) == 2


def test_errors(ldap, capsys):
    rc, _, err = _run(capsys, "user", "mod", "-s", "/bin/sh", "nobody")
    assert rc == 1 and "user nobody doesn't exist" in err
    rc, _, err = _run(capsys, "user", "mod", "-r", "bad,name", "alice")
    assert rc == 2 and "illegal user name" in err
    rc, _, err = _run(capsys, "user", "mod", "-D", "H", "bob")
    assert rc == 1 and "has no Samba account" in err


def test_ou_prompt(ldap, capsys, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert _run(capsys, "user", "mod", "--ou", "admin", "bob")[0] == 0
    assert _u(ldap, "bob").dn == "uid=bob,ou=admin,ou=Users,dc=example,dc=com"


def test_P_runs_passwd_for_new_name(ldap, capsys, monkeypatch):
    monkeypatch.setattr(common, "is_root", lambda: True)
    monkeypatch.setattr(common, "current_login", lambda: "root")
    answers = iter(["password", "password"])
    monkeypatch.setattr(passwd.getpass, "getpass", lambda prompt: next(answers))
    rc, out, _ = _run(capsys, "user", "mod", "-a", "-r", "robert", "-P", "bob")
    assert rc == 0 and "Changing UNIX and samba passwords for robert" in out
    assert _u(ldap, "robert").get("sambaNTPassword") == samba.nt_hash("password")


def test_legacy_usermod_shim(ldap, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["smbldap-usermod", "-G", "+512", "bob"])
    assert shims.usermod() == 0
    assert "bob" in _g(ldap, "Domain Admins").values("memberUid")
