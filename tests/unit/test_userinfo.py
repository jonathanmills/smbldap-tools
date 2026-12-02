# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""userinfo.py and smbldap user info (smbldap-userinfo)."""
import time

import pytest

from conftest import CONFIG, NL, invalidated
from smbldap_tools import userinfo
from smbldap_tools.cli import common, main, shims
from smbldap_tools.cli import userinfo as cli_userinfo
from smbldap_tools.ldap_client import Entry, LdapError
from smbldap_tools.models import Directory

ALICE = Entry("uid=alice", {
    "objectClass": ("posixAccount", "inetOrgPerson"), "uid": ("alice",), "cn": ("Alice",),
    "sn": ("A",), "gecos": ("Alice Admin",), "loginShell": ("/bin/bash",),
    "homePhone": ("111",)})
MACHINE = Entry("uid=ws01$", {"objectClass": ("account", "posixAccount"), "cn": ("ws01$",)})


def _changes(update):
    return {attr: (op, values) for op, attr, values in update.changes}


# ------------------------------------------------------------------ unit

def test_split_gecos():
    assert userinfo.split_gecos("A,1,2,3,x,y") == {
        "name": "A", "office": "1", "wphone": "2", "hphone": "3", "other": "x,y"}
    assert userinfo.split_gecos(None) == dict.fromkeys(userinfo.FIELDS, "")
    assert userinfo.split_gecos("Name")["name"] == "Name"


def test_phone_change_keeps_names():
    c = _changes(userinfo.plan_update(ALICE, "alice", {"wphone": "123"}))
    assert c == {"gecos": ("replace", ["Alice Admin,,123"]),
                 "telephoneNumber": ("replace", ["123"])}  # cn/sn untouched


def test_name_change_updates_cn_sn_given_name():
    c = _changes(userinfo.plan_update(ALICE, "alice", {"name": "Alice Mary Smith"}))
    assert c["cn"] == ("replace", ["Alice Mary Smith"])
    assert c["sn"] == ("replace", ["Smith"])
    assert c["givenName"] == ("replace", ["Alice Mary"])
    assert c["gecos"] == ("replace", ["Alice Mary Smith"])


def test_clearing_and_defaults():
    c = _changes(userinfo.plan_update(ALICE, "alice", {"hphone": "", "name": ""}))
    assert c["homePhone"] == ("delete", [])
    assert c["cn"] == ("replace", ["alice"])           # empty name -> login
    assert userinfo.plan_update(ALICE, "alice", {}).changes == []


def test_non_inet_org_person_gets_gecos_and_cn_only():
    c = _changes(userinfo.plan_update(MACHINE, "ws01$", {"name": "Front desk", "wphone": "1"}))
    assert set(c) == {"gecos", "cn"}


@pytest.mark.parametrize("field, value, message", [
    ("name", "a,b", "comma"), ("wphone", "1" + NL + "2", "control"),
])
def test_value_checks(field, value, message):
    with pytest.raises(ValueError, match=message):
        userinfo.plan_update(ALICE, "alice", {field: value})
    userinfo.plan_update(ALICE, "alice", {"other": "x,y"})  # commas fine in "other"


def test_shell_checks(tmp_path):
    shells = tmp_path / "shells"
    shells.write_text("# comment" + NL + "/bin/bash" + NL + "/bin/zsh" + NL)
    allowed = userinfo.allowed_shells(str(shells))
    assert allowed == ["/bin/bash", "/bin/zsh"]
    userinfo.check_shell("/bin/zsh", as_admin=False, shells=allowed)
    with pytest.raises(ValueError, match="not listed"):
        userinfo.check_shell("/tmp/evil", as_admin=False, shells=allowed)
    userinfo.check_shell("/opt/custom/sh", as_admin=True, shells=allowed)
    with pytest.raises(ValueError, match="absolute"):
        userinfo.check_shell("bash", as_admin=True, shells=None)
    assert userinfo.allowed_shells(str(tmp_path / "missing")) is None


# ------------------------------------------------------------------- CLI

@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(common, "is_root", lambda: True)
    monkeypatch.setattr(common, "current_login", lambda: "root")


@pytest.fixture
def as_alice(monkeypatch, mock_ldap):
    monkeypatch.setattr(common, "is_root", lambda: False)
    monkeypatch.setattr(common, "current_login", lambda: "alice")
    monkeypatch.setattr(common, "connect_anonymous", lambda cfg: mock_ldap)
    binds = []

    def connect_as(cfg, dn, password):
        binds.append(dn)
        if password != "pw":
            raise LdapError("invalidCredentials")
        return mock_ldap
    monkeypatch.setattr(common, "connect_as", connect_as)
    monkeypatch.setattr(cli_userinfo.getpass, "getpass", lambda prompt: "pw")
    monkeypatch.setattr(userinfo, "allowed_shells", lambda: ["/bin/bash", "/bin/zsh"])
    return binds


def _run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def _u(sess, name):
    return Directory(sess, CONFIG).user(name)


def test_root_changes_any_user(mock_ldap, as_root, capsys):
    rc, out, _ = _run(capsys, "user", "info", "-f", "Robert Brown", "-w", "555", "bob")
    assert rc == 0 and out.strip() == "LDAP updated"
    e = _u(mock_ldap, "bob")
    assert (e.get("cn"), e.get("sn"), e.get("givenName"), e.get("telephoneNumber")) == (
        "Robert Brown", "Brown", "Robert", "555")
    assert e.get("gecos") == "Robert Brown,,555"
    assert mock_ldap.calls == [True] and invalidated(mock_ldap) == [(["bob"], [], False)]


def test_list(mock_ldap, as_root, capsys, monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    try:
        rc, out, _ = _run(capsys, "user", "info", "-l", "alice")
    finally:
        monkeypatch.undo()
        time.tzset()
    lines = out.splitlines()
    assert rc == 0
    assert lines[0] == "Full Name: Alice"
    assert "Work Phone: -" in lines
    assert "Shadow Last Change: Tue Nov 14 2023" in lines
    assert "Shadow Account Satus: unlock" in lines
    assert "Samba Password Last Set: Tue Nov 14 2023 22:13" in lines
    assert mock_ldap.calls == [False]  # read-only


def test_self_service(mock_ldap, as_alice, capsys):
    rc, out, _ = _run(capsys, "user", "info", "-s", "/bin/zsh", "-h", "999")
    assert rc == 0
    assert as_alice == ["uid=alice,ou=Users,dc=example,dc=com"]
    e = _u(mock_ldap, "alice")
    assert (e.get("loginShell"), e.get("homePhone")) == ("/bin/zsh", "999")
    assert e.get("cn") == "Alice"
    assert mock_ldap.calls == []  # admin credentials never used


def test_self_service_refusals(mock_ldap, as_alice, monkeypatch, capsys):
    rc, _, err = _run(capsys, "user", "info", "-w", "1", "bob")
    assert rc == 1 and "only root" in err
    rc, _, err = _run(capsys, "user", "info", "-s", "/tmp/evil")
    assert rc == 2 and "not listed in /etc/shells" in err
    monkeypatch.setattr(cli_userinfo.getpass, "getpass", lambda prompt: "wrong")
    rc, _, err = _run(capsys, "user", "info", "-w", "1")
    assert rc == 1 and "authentication failure" in err


def test_interactive(mock_ldap, as_root, monkeypatch, capsys):
    answers = iter(["", "Alice Smith", "B12", "  ", "", "notes, more"])
    prompts = []
    monkeypatch.setattr("builtins.input", lambda p: prompts.append(p) or next(answers))
    rc, out, _ = _run(capsys, "user", "info", "alice")
    assert rc == 0
    assert prompts[0] == " User Shell []: " and prompts[1] == " Full Name [Alice Admin]: "
    e = _u(mock_ldap, "alice")
    assert e.get("gecos") == "Alice Smith,B12,,,notes, more"
    assert (e.get("cn"), e.get("roomNumber")) == ("Alice Smith", "B12")


def test_interactive_ctrl_c_aborts_cleanly(mock_ldap, as_root, monkeypatch, capsys):
    def interrupt(prompt):
        raise KeyboardInterrupt
    monkeypatch.setattr("builtins.input", interrupt)
    rc, out, err = _run(capsys, "user", "info", "alice")
    assert rc == 130 and "traceback" not in err.lower()
    assert "aborted" in err.lower()
    e = _u(mock_ldap, "alice")
    assert e.get("gecos") == "Alice Admin"  # unchanged
    assert mock_ldap.calls == [True] and invalidated(mock_ldap) == []


def test_comma_and_nothing_to_change(mock_ldap, as_root, capsys):
    rc, _, err = _run(capsys, "user", "info", "-f", "Smith, Alice", "alice")
    assert rc == 2 and "comma" in err
    rc, out, _ = _run(capsys, "user", "info", "-f", "Alice Admin", "alice")
    assert rc == 0 and "nothing to change" in out


def test_verbose_and_shim(mock_ldap, as_root, monkeypatch, capsys):
    rc, out, _ = _run(capsys, "user", "info", "-v", "-r", "B7", "alice")
    assert rc == 0 and "roomNumber: B7" in out
    monkeypatch.setattr("sys.argv", ["smbldap-userinfo", "-h", "123", "bob"])
    assert shims.userinfo() == 0
    assert _u(mock_ldap, "bob").get("homePhone") == "123"
