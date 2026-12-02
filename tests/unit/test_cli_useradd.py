# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""user add (smbldap-useradd) through the CLI, against the mock directory."""
import os

import pytest

from conftest import CONFIG, DOMAIN_SID, NL, invalidated
from smbldap_tools.cli import main, shims, write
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


def _user(sess, name):
    return Directory(sess, CONFIG).user(name)


def test_user_add_basic(ldap, capsys):
    assert _run(capsys, "user", "add", "carol") == (0, "", "")
    assert _user(ldap, "carol").get("uidNumber") == "1003"
    assert ldap.calls == [True]
    assert invalidated(ldap) == [(["carol"], [], False)]


def test_user_add_samba_with_long_options(ldap, capsys):
    rc, _, _ = _run(capsys, "user", "add", "-a", "--givenName", "Carol", "--surname", "Smith",
                    "-G", "staff", "--sambaHomeDrive", "H", "-Z", "title=Dr", "carol")
    assert rc == 0
    e = _user(ldap, "carol")
    assert e.get("cn") == "Carol Smith"
    assert e.get("sambaSID") == f"{DOMAIN_SID}-3006"
    assert e.get("sambaHomeDrive") == "H:"
    assert e.get("title") == "Dr"


@pytest.mark.parametrize("argv, message", [
    (["user", "add", "bad,name"], "illegal user name"),
    (["user", "add", "-Z", "novalue", "carol"], "expects name=value"),
    (["user", "add", "-X", "no-such-charset", "-N", "x", "carol"], "unknown encoding"),
])
def test_user_add_usage_errors(ldap, capsys, argv, message):
    rc, _, err = _run(capsys, *argv)
    assert rc == 2 and message in err
    assert ldap.calls == []


def test_user_add_kinds_are_exclusive(capsys):
    assert main(["user", "add", "-w", "-W", "ws02"]) == 2


def test_user_add_existing(ldap, capsys):
    rc, _, err = _run(capsys, "user", "add", "alice")
    assert rc == 1 and "user alice already exists" in err


def test_workstation(ldap, capsys, monkeypatch):
    slept = []
    monkeypatch.setattr(write.time, "sleep", slept.append)
    assert _run(capsys, "user", "add", "-W", "-t", "2", "ws02")[0] == 0
    assert _user(ldap, "ws02$").get("sambaAcctFlags") == "[W          ]"
    assert slept == [2]


def test_trust_account_password_prompt(ldap, capsys, monkeypatch):
    answers = iter(["password", "password"])
    monkeypatch.setattr(write.getpass, "getpass", lambda prompt: next(answers))
    assert _run(capsys, "user", "add", "-i", "otherdom")[0] == 0
    assert _user(ldap, "otherdom$").get("sambaNTPassword") == "8846F7EAEE8FB117AD06BDD830B7586C"


def test_trust_account_password_mismatch(ldap, capsys, monkeypatch):
    answers = iter(["one", "two"])
    monkeypatch.setattr(write.getpass, "getpass", lambda prompt: next(answers))
    rc, _, err = _run(capsys, "user", "add", "-i", "otherdom")
    assert rc == 1 and "don't match" in err
    assert _user(ldap, "otherdom$") is None
    assert ldap.calls == []


def test_trust_account_ctrl_d_aborts_cleanly(ldap, capsys, monkeypatch):
    def eof(prompt):
        raise EOFError
    monkeypatch.setattr(write.getpass, "getpass", eof)
    rc, _, err = _run(capsys, "user", "add", "-i", "otherdom")
    assert rc == 130 and "aborted" in err.lower() and "traceback" not in err.lower()
    assert _user(ldap, "otherdom$") is None
    assert ldap.calls == []


def test_ou_prompt(ldap, capsys, monkeypatch):
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt: prompts.append(prompt) or "y")
    assert _run(capsys, "user", "add", "-o", "ou=admin", "carol")[0] == 0
    assert prompts == ["ou=admin,ou=Users,dc=example,dc=com does not exist. Create it (y/N)? "]
    assert _user(ldap, "carol").dn == "uid=carol,ou=admin,ou=Users,dc=example,dc=com"


def test_ou_prompt_declined(ldap, capsys, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    rc, _, err = _run(capsys, "user", "add", "-o", "ou=admin", "carol")
    assert rc == 1 and "nothing was created" in err


def test_create_home_requires_root(ldap, capsys, monkeypatch):
    monkeypatch.setattr(write.os, "geteuid", lambda: 1000)
    rc, _, err = _run(capsys, "user", "add", "-m", "carol")
    assert rc == 1 and "must be root" in err
    assert ldap.calls == []


def test_create_home(ldap, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(write.os, "geteuid", lambda: 0)
    monkeypatch.setattr(write.accounts.os, "lchown", lambda *a: None)  # not root in CI
    skel = tmp_path / "skel"
    skel.mkdir()
    (skel / ".profile").write_text("x")
    home = tmp_path / "carol"
    rc, _, _ = _run(capsys, "user", "add", "-m", "-k", str(skel), "-d", str(home), "carol")
    assert rc == 0
    assert (home / ".profile").read_text() == "x"
    assert oct(home.stat().st_mode & 0o777) == oct(0o700)  # userHomeDirectoryMode


def test_create_home_failure_reports_user_created(ldap, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(write.os, "geteuid", lambda: 0)
    home = tmp_path / "missing-parent" / "carol"
    rc, _, err = _run(capsys, "user", "add", "-m", "-k", str(tmp_path / "noskel"),
                      "-d", str(home), "carol")
    assert rc == 1 and "user carol was created, but creating the home directory" in err
    assert _user(ldap, "carol") is not None


def test_input_encoding(ldap, capsys):
    latin1 = os.fsdecode(bytes([0x43, 0x61, 0x66, 0xE9]))  # "Caf" + e-acute in latin-1
    rc, _, _ = _run(capsys, "user", "add", "-X", "latin-1", "-N", latin1, "carol")
    assert rc == 0
    assert _user(ldap, "carol").get("givenName") == "Caf" + chr(0xE9)


def test_with_smbpasswd_runs_samba_tool(ldap, conf, capsys, tmp_path):
    record = tmp_path / "smbpasswd.log"
    tool = tmp_path / "smbpasswd"
    tool.write_text("#!/bin/sh" + NL + f'echo "$@" > {record}' + NL
                    + f"cat >> {record}" + NL)
    tool.chmod(0o755)
    with conf.open("a") as f:
        f.write('with_smbpasswd="1"' + NL + f'smbpasswd="{tool}"' + NL)
    assert _run(capsys, "user", "add", "-a", "carol")[0] == 0
    lines = record.read_text().splitlines()
    assert lines[0] == "-s -a carol"
    assert len(lines) == 3 and lines[1] == lines[2] and len(lines[1]) == 32


def test_with_smbpasswd_failure(ldap, conf, capsys, tmp_path):
    tool = tmp_path / "smbpasswd"
    tool.write_text("#!/bin/sh" + NL + "echo boom >&2; exit 1" + NL)
    tool.chmod(0o755)
    with conf.open("a") as f:
        f.write('with_smbpasswd="1"' + NL + f'smbpasswd="{tool}"' + NL)
    rc, _, err = _run(capsys, "user", "add", "-a", "carol")
    assert rc == 1 and "smbpasswd -a failed: boom" in err


def test_legacy_useradd_shim(ldap, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["smbldap-useradd", "-a", "-c", "Carol C.", "carol"])
    assert shims.useradd() == 0
    assert _user(ldap, "carol").get("gecos") == "Carol C."
