# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""config/smbconf.py: settings from smb.conf and `net getlocalsid` (Perl get_parameter)."""
import pytest

from conftest import NL, REAL_LOCAL_SID, REAL_READ_SMB_CONF
from smbldap_tools.cli import main
from smbldap_tools.config import ConfigError, load_config, smbconf
from smbldap_tools.config.smbconf import parse_smb_conf

BS = chr(92)
SID = "S-1-5-21-1111111111-2222222222-3333333333"

SMB_CONF = NL.join([
    "# Samba config",
    "[global]",
    "   workgroup = DOMSMB",
    "   ; a comment",
    "   LDAP Suffix = dc=example," + BS,
    "                 dc=com",
    "   ldapusersuffix = ou=Users",
    '   ldap group suffix = "ou=Groups"',
    "   ldap machine suffix=ou=Computers",
    "[homes]",
    "   workgroup = NOT-THIS",
    "[ Global ]",
    "   ldap idmap suffix = ou=Idmap",
    "",
])


@pytest.fixture
def samba(monkeypatch):
    """Undo conftest.no_samba: the real smb.conf reader and net getlocalsid."""
    monkeypatch.setattr(smbconf, "read_smb_conf", REAL_READ_SMB_CONF)
    monkeypatch.setattr(smbconf, "local_sid", REAL_LOCAL_SID)


def fake_net(tmp_path, output, status=0):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    net = bindir / "net"
    net.write_text(NL.join(["#!/bin/sh", f"echo '{output}'", f"exit {status}", ""]))
    net.chmod(0o755)
    return bindir


def make_conf(tmp_path, monkeypatch, lines, smb=SMB_CONF, net_output=f"SID for domain PDC is: {SID}"):
    conf = tmp_path / "smbldap.conf"
    conf.write_text(NL.join(lines) + NL)
    bind = tmp_path / "smbldap_bind.conf"
    bind.write_text('masterDN="cn=Manager,dc=example,dc=com"' + NL + 'masterPw="pw"' + NL)
    bind.chmod(0o600)
    smb_conf = tmp_path / "smb.conf"
    if smb is not None:
        smb_conf.write_text(smb)
    for var in ("SMBLDAP_BIND_CONF", "SMB_CONF_PATH"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SMBLDAP_CONF", str(conf))
    monkeypatch.setenv("SMBLDAP_SMB_CONF", str(smb_conf))
    monkeypatch.setenv("SMBLDAP_SAMBA_BINDIR", str(fake_net(tmp_path, net_output)))
    return conf


# ------------------------------------------------------------------ parser

def test_parse_global_section_only():
    params = parse_smb_conf(SMB_CONF)
    assert params == {
        "workgroup": "DOMSMB",
        "ldapsuffix": "dc=example,dc=com",
        "ldapusersuffix": "ou=Users",
        "ldapgroupsuffix": "ou=Groups",
        "ldapmachinesuffix": "ou=Computers",
        "ldapidmapsuffix": "ou=Idmap",
    }


def test_parse_value_keeps_inner_equals_and_backslashes():
    text = NL.join(["[global]", "logon home = " + BS + BS + "pdc" + BS + "%U",
                    "ldap admin dn = cn=Manager,dc=x"])
    params = parse_smb_conf(text)
    assert params["logonhome"] == BS + BS + "pdc" + BS + "%U"
    assert params["ldapadmindn"] == "cn=Manager,dc=x"


def test_unreadable_smb_conf_is_empty(tmp_path, samba):
    assert smbconf.read_smb_conf(tmp_path / "missing.conf") == {}


# --------------------------------------------------------------- local SID

def test_local_sid(tmp_path, samba):
    assert smbconf.local_sid(fake_net(tmp_path, f"SID for domain PDC is: {SID}")) == SID


def test_local_sid_failures(tmp_path, samba):
    assert smbconf.local_sid(tmp_path / "nowhere") is None
    assert smbconf.local_sid(fake_net(tmp_path, "secrets.tdb: permission denied", 255)) is None


# ------------------------------------------------------------- load_config

def test_empty_keys_come_from_samba(tmp_path, monkeypatch, samba):
    make_conf(tmp_path, monkeypatch, ['suffix=""', 'SID=""', 'usersdn="ou=People,${suffix}"'])
    cfg = load_config()
    v = cfg.values
    assert v.suffix == "dc=example,dc=com"
    assert v.sambaDomain == "DOMSMB"
    assert v.SID == SID
    assert v.usersdn == "ou=People,dc=example,dc=com"   # set in smbldap.conf: wins
    assert v.groupsdn == "ou=Groups,dc=example,dc=com"
    assert v.computersdn == "ou=Computers,dc=example,dc=com"
    assert v.idmapdn == "ou=Idmap,dc=example,dc=com"
    assert v.sambaUnixIdPooldn == "sambaDomainName=DOMSMB,dc=example,dc=com"
    assert sorted(cfg.sources) == ["SID", "computersdn", "groupsdn", "idmapdn",
                                   "sambaDomain", "suffix"]
    assert cfg.sources["suffix"].endswith("smb.conf (ldap suffix)")
    assert cfg.sources["SID"].endswith("net getlocalsid")


def test_smbldap_conf_values_win(tmp_path, monkeypatch, samba):
    make_conf(tmp_path, monkeypatch, ['suffix="dc=other,dc=org"', 'sambaDomain="OTHER"',
                                  f'SID="{SID[:-1]}4"'])
    cfg = load_config()
    assert cfg.values.suffix == "dc=other,dc=org"
    assert cfg.values.sambaDomain == "OTHER"
    assert cfg.values.SID == SID[:-1] + "4"
    assert cfg.values.groupsdn == "ou=Groups,dc=other,dc=org"
    assert "suffix" not in cfg.sources and "SID" not in cfg.sources


def test_no_smb_conf_and_no_net(tmp_path, monkeypatch, samba):
    make_conf(tmp_path, monkeypatch, ['suffix="dc=example,dc=com"'], smb=None, net_output="")
    cfg = load_config()
    assert cfg.values.sambaDomain == "" and cfg.values.SID == "" and cfg.sources == {}


def test_missing_suffix_names_both_files(tmp_path, monkeypatch, samba):
    make_conf(tmp_path, monkeypatch, ['sambaDomain="X"'], smb="[global]" + NL)
    with pytest.raises(ConfigError, match="no 'ldap suffix' in .*smb.conf"):
        load_config()


def test_config_show_marks_samba_values(tmp_path, monkeypatch, capsys, samba):
    make_conf(tmp_path, monkeypatch, ['SID=""'])
    assert main(["config", "show"]) == 0
    out = capsys.readouterr().out.splitlines()
    i = out.index('suffix="dc=example,dc=com"')
    assert out[i - 1].startswith("# suffix: from ") and out[i - 1].endswith("(ldap suffix)")
    assert out[out.index(f'SID="{SID}"') - 1].endswith("net getlocalsid")
