# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""user/group show/list against the mock directory (see conftest.py)."""
import time

import pytest

from smbldap_tools.cli import main, shims
from smbldap_tools.cli.read import format_entry
from smbldap_tools.ldap_client import Entry

NL = chr(10)


@pytest.fixture
def utc(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def _run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


# ------------------------------------------------------------- user show

def test_user_show_legacy_format_and_redaction(mock_ldap, capsys):
    rc, out, _ = _run(capsys, "user", "show", "alice")
    assert rc == 0
    lines = out.splitlines()
    assert lines[0] == "dn: uid=alice,ou=Users,dc=example,dc=com"
    assert "uidNumber: 1000" in lines
    assert "mail: alice@example.com,a@example.com" in lines  # multi-values comma-joined
    assert "userPassword: <redacted>" in lines
    assert "sambaNTPassword: <redacted>" in lines
    assert "8846F7EAEE8FB117AD06BDD830B7586C" not in out
    assert "sambaPwdLastSet: 1700000000" in lines
    assert mock_ldap.calls == [False]  # read-only: slave connection


def test_user_show_secrets_on_request(mock_ldap, capsys):
    rc, out, _ = _run(capsys, "user", "show", "--show-secrets", "alice")
    assert rc == 0
    assert "sambaNTPassword: 8846F7EAEE8FB117AD06BDD830B7586C" in out.splitlines()


def test_user_show_human_dates(mock_ldap, capsys):
    rc, out, _ = _run(capsys, "user", "show", "-h", "alice")
    assert rc == 0
    lines = out.splitlines()
    assert "sambaPwdLastSet: 2023/11/14" in lines
    assert "shadowLastChange: 2023/11/14" in lines  # 19675 days


def test_user_show_missing_user(mock_ldap, capsys):
    rc, out, err = _run(capsys, "user", "show", "nobody")
    assert rc == 1
    assert "user nobody doesn't exist" in err
    assert out == ""


def test_user_show_help_still_available(capsys):
    assert main(["user", "show", "--help"]) == 0
    assert "human-readable" in capsys.readouterr().out
    assert main(["user", "show", "-?"]) == 0


def test_user_show_bad_charset(mock_ldap, capsys):
    rc, _, err = _run(capsys, "user", "show", "-X", "no-such-charset", "alice")
    assert rc == 2
    assert "unknown character set" in err


def test_legacy_usershow_shim(mock_ldap, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["smbldap-usershow", "-h", "bob"])
    assert shims.usershow() == 0
    assert "dn: uid=bob,ou=Users,dc=example,dc=com" in capsys.readouterr().out


def test_format_entry_marks_unprintable_values():
    entry = Entry("uid=x", {"cn": ("ok",), "jpegPhoto": ("a" + chr(0xDCFF),),
                            "description": ("two" + NL + "lines",)})
    lines = format_entry(entry)
    assert "cn: ok" in lines
    assert "jpegPhoto: **UNPRINTABLE**" in lines
    assert "description: **UNPRINTABLE**" in lines


def test_format_entry_human_ignores_garbage_dates():
    entry = Entry("uid=x", {"sambaPwdLastSet": ("never",), "shadowExpire": ("-1",)})
    lines = format_entry(entry, human=True)
    assert "sambaPwdLastSet: never" in lines
    assert "shadowExpire: 1969/12/31" in lines


# ------------------------------------------------------------ group show

def test_group_show(mock_ldap, capsys):
    rc, out, _ = _run(capsys, "group", "show", "Domain Admins")
    assert rc == 0
    lines = out.splitlines()
    assert lines[0] == "dn: cn=Domain Admins,ou=Groups,dc=example,dc=com"
    assert "memberUid: alice" in lines
    assert "sambaGroupType: 2" in lines


def test_group_show_missing(mock_ldap, capsys):
    rc, _, err = _run(capsys, "group", "show", "nogroup")
    assert rc == 1
    assert "group nogroup doesn't exist" in err


# -------------------------------------------------------------- user list

def test_user_list_default(mock_ldap, capsys):
    rc, out, _ = _run(capsys, "user", "list")
    assert rc == 0
    assert out.splitlines() == [
        "uid  |username             ",
        "",
        "1000 |alice                |",
        "1001 |bob                  |",
        "1002 |ws01$                |",
    ]


def test_user_list_all_columns(mock_ldap, capsys, utc):
    rc, out, _ = _run(capsys, "user", "list", "-a")
    assert rc == 0
    lines = out.splitlines()
    assert lines[0] == (
        "uid  |username             |sambaPwdLastSet        |shadowLastChange  "
        "|sambaPwdMustChange    |sambaKickoffTime      |shadowExpire    "
        "|shadowMax |shadowMin |status UNX|status SMB|gecos      |")
    alice, bob, ws01 = lines[2:]
    assert alice == (
        "1000 |alice                |Tue Nov 14 2023 22:13  |Tue Nov 14 2023   "
        "|-                     |-                     |-               "
        "|-         |-         |unlocked  |[U]       |Alice Admin|")
    # shadowMax column holds shadowMax (the Perl script swapped min/max)
    assert "|90        |1         |locked    |-         |-|" in bob
    assert ws01.startswith("1002 |ws01$")
    # every row lines up with the header up to the gecos column
    assert len(alice) == len(lines[0])


def test_user_list_machines_users_and_template(mock_ldap, capsys):
    _, out, _ = _run(capsys, "user", "list", "-m")
    assert [line.split("|")[1].strip() for line in out.splitlines()[2:]] == ["ws01$"]


def test_user_list_users_only(mock_ldap, capsys):
    _, out, _ = _run(capsys, "user", "list", "-u", "b*")
    assert [line.split("|")[1].strip() for line in out.splitlines()[2:]] == ["bob"]


def test_user_list_m_and_u_conflict(capsys):
    assert main(["user", "list", "-m", "-u"]) == 2
    assert "not allowed with" in capsys.readouterr().err


# ------------------------------------------------------------- group list

def test_group_list_all_columns(mock_ldap, capsys):
    rc, out, _ = _run(capsys, "group", "list", "-dtS")
    assert rc == 0
    lines = out.splitlines()
    assert lines[0] == ("gid  |cn                   |displayName         |sambaGroupType"
                        "|sambaSID                                       |")
    assert lines[2] == (" 512 |Domain Admins        |Domain Admins       |domain        "
                        "|S-1-5-21-2252255531-4061614174-2474224977-512  |")
    assert lines[3] == "1000 |staff                |-|-|-|"


def test_group_list_template_matches_cn(mock_ldap, capsys):
    _, out, _ = _run(capsys, "group", "list", "sta*")
    assert [line.split("|")[1].strip() for line in out.splitlines()[2:]] == ["staff"]


# ---------------------------------------------------------------- errors

def test_ldap_failure_exit_code(conf, monkeypatch, capsys):
    from smbldap_tools.cli import common
    from smbldap_tools.ldap_client import LdapError

    def down(cfg, write=False):
        raise LdapError("socket connection error while opening: [Errno 111]")
    monkeypatch.setattr(common, "connect", down)
    rc, _, err = _run(capsys, "user", "show", "alice")
    assert rc == 1
    assert "LDAP error" in err

