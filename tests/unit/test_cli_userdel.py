# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""user del (smbldap-userdel) against the mock directory."""
import pytest

from conftest import CONFIG, invalidated
from smbldap_tools.cli import main, shims, write
from smbldap_tools.models import Directory

ALICE = "uid=alice,ou=Users,dc=example,dc=com"


def _run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def _dir(sess):
    return Directory(sess, CONFIG)


@pytest.fixture
def root(monkeypatch):
    monkeypatch.setattr(write.os, "geteuid", lambda: 0)


@pytest.fixture
def alice_home(mock_ldap, tmp_path):
    """Give alice a real home directory under tmp_path."""
    home = tmp_path / "home" / "alice"
    (home / "docs").mkdir(parents=True)
    (home / "docs" / "file.txt").write_text("x")
    mock_ldap.modify(ALICE, [("replace", "homeDirectory", [str(home)])])
    return home


def test_user_del_removes_entry_and_memberships(mock_ldap, capsys):
    rc, out, err = _run(capsys, "user", "del", "alice")
    assert (rc, out, err) == (0, "", "")
    d = _dir(mock_ldap)
    assert d.user("alice") is None
    assert d.group("Domain Admins").values("memberUid") == ()
    assert d.group("staff").values("memberUid") == ("bob",)
    assert mock_ldap.calls == [True]
    assert invalidated(mock_ldap) == [(["alice"], ["Domain Admins", "staff"], False)]


def test_user_del_machine_account(mock_ldap, capsys):
    assert _run(capsys, "user", "del", "ws01$")[0] == 0
    assert _dir(mock_ldap).user("ws01$") is None


def test_user_del_missing(mock_ldap, capsys):
    rc, _, err = _run(capsys, "user", "del", "nobody")
    assert rc == 1 and "user nobody doesn't exist" in err
    assert invalidated(mock_ldap) == []


def test_user_del_removes_home(mock_ldap, alice_home, root, capsys):
    assert _run(capsys, "user", "del", "-r", "alice")[0] == 0
    assert not alice_home.exists()
    assert alice_home.parent.exists()
    assert _dir(mock_ldap).user("alice") is None


def test_user_del_refuses_unsafe_home_and_deletes_nothing(mock_ldap, root, capsys):
    mock_ldap.modify(ALICE, [("replace", "homeDirectory", ["/home"])])
    rc, _, err = _run(capsys, "user", "del", "-r", "alice")
    assert rc == 1
    assert "refusing to delete this home directory: /home; nothing was deleted" in err
    assert _dir(mock_ldap).user("alice") is not None
    assert "alice" in _dir(mock_ldap).group("staff").values("memberUid")


def test_user_del_refuses_shared_home(mock_ldap, alice_home, root, capsys):
    mock_ldap.modify("uid=bob,ou=Users,dc=example,dc=com",
                     [("replace", "homeDirectory", [str(alice_home)])])
    rc, _, err = _run(capsys, "user", "del", "-r", "alice")
    assert rc == 1 and "shared with: bob" in err
    assert alice_home.exists()
    assert _dir(mock_ldap).user("alice") is not None


def test_user_del_home_requires_root(mock_ldap, alice_home, monkeypatch, capsys):
    monkeypatch.setattr(write.os, "geteuid", lambda: 1000)
    rc, _, err = _run(capsys, "user", "del", "-r", "alice")
    assert rc == 1 and "must be root" in err
    assert alice_home.exists()
    assert _dir(mock_ldap).user("alice") is not None
    assert mock_ldap.calls == []


def test_user_del_without_home_option_needs_no_root(mock_ldap, monkeypatch, capsys):
    monkeypatch.setattr(write.os, "geteuid", lambda: 1000)
    assert _run(capsys, "user", "del", "alice")[0] == 0


def test_user_del_missing_home_only_warns(mock_ldap, tmp_path, root, capsys, caplog):
    gone = tmp_path / "home" / "alice"
    mock_ldap.modify(ALICE, [("replace", "homeDirectory", [str(gone)])])
    assert _run(capsys, "user", "del", "-r", "alice")[0] == 0
    assert "does not exist" in caplog.text
    assert _dir(mock_ldap).user("alice") is None


def test_user_del_symlinked_home_is_not_followed(mock_ldap, tmp_path, root, capsys):
    target = tmp_path / "precious"
    target.mkdir()
    (target / "keep.txt").write_text("x")
    link = tmp_path / "home" / "alice"
    link.parent.mkdir()
    link.symlink_to(target)
    mock_ldap.modify(ALICE, [("replace", "homeDirectory", [str(link)])])
    rc, _, err = _run(capsys, "user", "del", "-r", "alice")
    assert rc == 1 and "symbolic link" in err and "was deleted" in err
    assert (target / "keep.txt").exists()


def test_user_del_interactive_uses_rm_ri(mock_ldap, alice_home, root, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(write.subprocess, "run", lambda argv, check: calls.append(argv))
    assert _run(capsys, "user", "del", "-R", "alice")[0] == 0
    assert calls == [["rm", "-r", "-i", "--", str(alice_home)]]


def test_user_del_r_and_R_are_exclusive(capsys):
    assert main(["user", "del", "-r", "-R", "alice"]) == 2


def test_legacy_userdel_shim(mock_ldap, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["smbldap-userdel", "bob"])
    assert shims.userdel() == 0
    assert _dir(mock_ldap).user("bob") is None


@pytest.mark.parametrize("home, ok", [
    ("/home/alice", True),
    ("/srv/homes/alice", True),
    ("/home/alice.old", True),
    ("/home", False),
    ("/", False),
    ("/home/bob", False),
    ("/home/alice/..", False),
    ("home/alice", False),
    ("", False),
    (None, False),
])
def test_home_removal_problem(home, ok):
    assert (write.home_removal_problem(home, "alice") is None) is ok
