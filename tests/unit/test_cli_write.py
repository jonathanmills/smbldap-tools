# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""group add/del/mod through the CLI, against the mock directory."""
import os

from conftest import CONFIG, DOMAIN_SID
from smbldap_tools.cli import common, main, shims
from smbldap_tools.models import Directory

NL = chr(10)


def _run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def _group(sess, name):
    return Directory(sess, CONFIG).group(name)


def test_group_add_uses_master_and_invalidates_nscd(mock_ldap, capsys):
    rc, out, err = _run(capsys, "group", "add", "devs")
    assert (rc, out, err) == (0, "", "")
    assert mock_ldap.calls == [True]
    assert mock_ldap.nscd == ["group"]
    assert _group(mock_ldap, "devs").get("gidNumber") == "1001"


def test_group_add_print_gid(mock_ldap, capsys):
    rc, out, _ = _run(capsys, "group", "add", "-p", "-g", "2000", "devs")
    assert rc == 0 and out == "2000" + NL


def test_group_add_mapped(mock_ldap, capsys):
    rc, _, _ = _run(capsys, "group", "add", "-a", "-t", "local", "-g", "1001", "devs")
    assert rc == 0
    g = _group(mock_ldap, "devs")
    assert g.get("sambaSID") == f"{DOMAIN_SID}-3003"
    assert g.get("sambaGroupType") == "4"


def test_group_add_existing(mock_ldap, capsys):
    rc, _, err = _run(capsys, "group", "add", "staff")
    assert rc == 1
    assert "group staff already exists" in err
    assert mock_ldap.nscd == []


def test_group_add_usage_errors(mock_ldap, capsys):
    assert main(["group", "add", "-t", "local", "devs"]) == 2
    assert "-t only applies" in capsys.readouterr().err
    assert main(["group", "add", "-s", "S-1-x", "devs"]) == 2
    assert "illegal SID" in capsys.readouterr().err
    assert main(["group", "add", "-g", "-5", "devs"]) == 2
    assert main(["group", "add", "-t", "global", "-a", "devs"]) == 2
    assert _group(mock_ldap, "devs") is None
    assert mock_ldap.calls == []  # never connected


def test_group_del(mock_ldap, capsys):
    rc, _, _ = _run(capsys, "group", "del", "staff")
    assert rc == 0
    assert _group(mock_ldap, "staff") is None
    assert mock_ldap.nscd == ["group"]


def test_group_del_missing(mock_ldap, capsys):
    rc, _, err = _run(capsys, "group", "del", "nogroup")
    assert rc == 1 and "group nogroup doesn't exist" in err


def test_group_mod_members_and_rename(mock_ldap, capsys, caplog):
    rc, _, _ = _run(capsys, "group", "mod", "-m", "localuser, carol", "-x", "bob",
                    "-n", "team", "staff")
    assert rc == 0
    assert "user does not exist: carol" in caplog.text
    assert _group(mock_ldap, "staff") is None
    assert set(_group(mock_ldap, "team").values("memberUid")) == {"alice", "localuser"}


def test_group_mod_gid_conflict(mock_ldap, capsys):
    rc, _, err = _run(capsys, "group", "mod", "-g", "512", "staff")
    assert rc == 1 and "use -o to allow" in err
    assert _run(capsys, "group", "mod", "-o", "-g", "512", "staff")[0] == 0


def test_group_mod_type_without_mapping(mock_ldap, capsys):
    rc, _, err = _run(capsys, "group", "mod", "-t", "local", "staff")
    assert rc == 1 and "no Samba mapping" in err


def test_legacy_shims(mock_ldap, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["smbldap-groupadd", "-a", "-p", "devs"])
    assert shims.groupadd() == 0
    assert capsys.readouterr().out.strip() == "1001"
    monkeypatch.setattr("sys.argv", ["smbldap-groupmod", "-m", "bob", "devs"])
    assert shims.groupmod() == 0
    monkeypatch.setattr("sys.argv", ["smbldap-groupdel", "devs"])
    assert shims.groupdel() == 0
    assert _group(mock_ldap, "devs") is None


def test_nscd_invalidate_runs_configured_binary(tmp_path):
    log = tmp_path / "calls"
    script = tmp_path / "nscd"
    script.write_text("#!/bin/sh" + NL + f'echo "$@" >> {log}' + NL)
    script.chmod(0o755)
    cfg = type("Cfg", (), {"values": type("V", (), {"nscd": str(script)})()})()
    common.nscd_invalidate(cfg, "group")
    assert log.read_text() == "-i group" + NL


def test_nscd_invalidate_skips_missing_or_disabled(tmp_path):
    for path in ("", str(tmp_path / "missing")):
        cfg = type("Cfg", (), {"values": type("V", (), {"nscd": path})()})()
        common.nscd_invalidate(cfg, "group")  # no error
    assert not os.path.exists(tmp_path / "missing")
