# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""populate.py, ldif.py and smbldap populate."""
import dataclasses

import pytest
from ldap3 import MOCK_SYNC, Connection, Server

from conftest import ADMIN_DN, CONFIG, DOMAIN_DN, DOMAIN_SID, NL, SUFFIX
from smbldap_tools import ldif, samba
from smbldap_tools.cli import common, main, passwd
from smbldap_tools.config.schema import SmbldapConfig
from smbldap_tools.ldap_client import Session
from smbldap_tools.models import Directory, ModelError, escape_rdn_value, unescape_rdn_value
from smbldap_tools.populate import PopulateOptions, apply_entries, build_entries

BS = chr(92)


def empty_directory() -> Session:
    """A mock server holding only the bind account."""
    conn = Connection(Server("mock"), user=ADMIN_DN, password="adminpw", client_strategy=MOCK_SYNC)
    conn.strategy.add_entry(ADMIN_DN, {"objectClass": ["person"], "cn": "Manager", "sn": "M",
                                       "userPassword": "adminpw"})
    conn.bind()
    return Session(conn, "sub")


def _by_dn(records):
    return {dn: attrs for dn, attrs in records}


# ------------------------------------------------------------------ LDIF

def test_ldif_round_trip():
    records = [("cn=a,dc=x", {"objectClass": ["top", "person"], "cn": ["a"],
                              "description": [" leading space", "caf" + chr(0xE9), "x" * 100],
                              "jpegPhoto": [bytes([0xFF, 0x00, 0x01])]})]
    text = ldif.dump(records)
    assert text.startswith("version: 1" + NL)
    assert "description:: " in text                       # unsafe values are base64
    assert all(len(line) <= 76 for line in text.splitlines())  # folded
    assert ldif.parse(text) == records


def test_ldif_parse_features():
    text = NL.join([
        "version: 1", "# a comment", "dn: cn=a,dc=x", "changetype: add",
        "objectClass: top", "cn:a", "description: one ", " two", "",
        "dn:: " + "Y249YixkYz14",  # base64 of cn=b,dc=x
        "cn: b", ""])
    assert ldif.parse(text) == [
        ("cn=a,dc=x", {"objectClass": ["top"], "cn": ["a"], "description": ["one two"]}),
        ("cn=b,dc=x", {"cn": ["b"]})]


@pytest.mark.parametrize("text, message", [
    ("cn: a", "must start with 'dn:'"),
    ("dn: cn=a" + NL + "changetype: modify", "only 'changetype: add'"),
    ("dn: cn=a" + NL + "jpegPhoto:< file:///x", "URL values"),
    ("dn: cn=a" + NL + "cn:: !!!", "bad base64"),
    ("dn: cn=a" + NL + "no colon here", "expected 'attribute: value'"),
])
def test_ldif_errors(text, message):
    with pytest.raises(ldif.LdifError, match=message):
        ldif.parse(text)


def test_rdn_unescape():
    for value in ("plain", "a,b+c", " #lead", 'q"' + BS, "caf" + chr(0xE9)):
        assert unescape_rdn_value(escape_rdn_value(value)) == value
    assert unescape_rdn_value("a" + BS + "2cb") == "a,b"


# ---------------------------------------------------------------- entries

def test_schema_pool_defaults_to_domain_entry():
    cfg = SmbldapConfig.from_dict({"suffix": "dc=x", "sambaDomain": "DOM"})
    assert cfg.sambaDomaindn == "sambaDomainName=DOM,dc=x"
    assert cfg.sambaUnixIdPooldn == "sambaDomainName=DOM,dc=x"


def test_builtin_tree():
    records = build_entries(CONFIG, PopulateOptions())
    dns = [dn for dn, _ in records]
    assert dns[:5] == [SUFFIX, f"ou=Users,{SUFFIX}", f"ou=Groups,{SUFFIX}",
                       f"ou=Computers,{SUFFIX}", DOMAIN_DN]
    e = _by_dn(records)
    assert e[SUFFIX] == {"objectClass": ["dcObject", "organization"], "dc": ["example"],
                         "o": ["example"]}
    domain = e[DOMAIN_DN]
    assert domain["objectClass"] == ["sambaDomain", "sambaUnixIdPool"]  # pool = domain entry
    assert (domain["sambaSID"], domain["sambaNextRid"]) == ([DOMAIN_SID], ["1000"])
    assert (domain["uidNumber"], domain["gidNumber"]) == (["1000"], ["1000"])
    root = e[f"uid=root,ou=Users,{SUFFIX}"]
    assert (root["uidNumber"], root["gidNumber"], root["sambaSID"]) == (
        ["0"], ["0"], [f"{DOMAIN_SID}-500"])
    assert root["sambaNTPassword"] == [samba.NO_LM_HASH]
    assert "shadowAccount" in root["objectClass"]
    nobody = e[f"uid=nobody,ou=Users,{SUFFIX}"]
    assert (nobody["uidNumber"], nobody["sambaAcctFlags"]) == (["999"], ["[NUD        ]"])
    groups = {dn.split(",")[0][3:]: a for dn, a in records if dn.startswith("cn=")}
    assert len(groups) == 9
    assert groups["Domain Admins"]["memberUid"] == ["root"]
    assert groups["Domain Computers"]["sambaSID"] == [f"{DOMAIN_SID}-515"]
    assert (groups["Administrators"]["sambaSID"], groups["Administrators"]["sambaGroupType"]) == (
        ["S-1-5-32-544"], ["4"])


def test_options_and_algorithmic_rids():
    records = build_entries(CONFIG, PopulateOptions(
        admin_name="admin", admin_uid=500, guest_uid=600, rid_base=1000,
        first_uid=2000, first_gid=3000))
    e = _by_dn(records)
    assert e[f"uid=admin,ou=Users,{SUFFIX}"]["sambaSID"] == [f"{DOMAIN_SID}-2000"]  # 2*500+1000
    assert e[f"uid=nobody,ou=Users,{SUFFIX}"]["sambaSID"] == [f"{DOMAIN_SID}-2200"]
    assert e[DOMAIN_DN]["sambaAlgorithmicRidBase"] == ["1000"]
    assert "sambaNextRid" not in e[DOMAIN_DN]
    assert (e[DOMAIN_DN]["uidNumber"], e[DOMAIN_DN]["gidNumber"]) == (["2000"], ["3000"])


def test_separate_pool_entry():
    cfg = dataclasses.replace(CONFIG, sambaUnixIdPooldn=f"cn=pool,ou=Idmap,{SUFFIX}",
                              idmapdn=f"ou=Idmap,{SUFFIX}")
    e = _by_dn(build_entries(cfg, PopulateOptions()))
    assert e[f"ou=Idmap,{SUFFIX}"]["objectClass"] == ["organizationalUnit"]
    pool = e[f"cn=pool,ou=Idmap,{SUFFIX}"]
    assert pool["objectClass"] == ["organizationalRole", "sambaUnixIdPool"]
    assert "uidNumber" not in e[DOMAIN_DN]


@pytest.mark.parametrize("change, message", [
    ({"sambaDomain": ""}, "sambaDomain is not set"),
    ({"SID": ""}, "SID is not set"),
    ({"usersdn": "ou=Users,dc=other,dc=org"}, "not below the suffix"),
    ({"usersdn": "l=Paris,dc=example,dc=com"}, "which object class"),
])
def test_build_errors(change, message):
    with pytest.raises(ModelError, match=message):
        build_entries(dataclasses.replace(CONFIG, **change), PopulateOptions())


# ------------------------------------------------------------------ apply

def test_apply_on_empty_directory_then_rerun():
    sess = empty_directory()
    records = build_entries(CONFIG, PopulateOptions())
    lines = []
    assert apply_entries(sess, records, CONFIG.sambaUnixIdPooldn, lines.append) == (len(records), 0)
    assert lines[0] == f"adding new entry: {SUFFIX}"
    d = Directory(sess, CONFIG)
    assert d.user("root").get("uidNumber") == "0"
    assert d.next_uid() == 1000                 # pool works
    # a second run adds nothing and does not reset the counters
    lines = []
    assert apply_entries(sess, records, CONFIG.sambaUnixIdPooldn, lines.append) == (0, len(records))
    assert all(line.endswith("already exists, skipped") for line in lines)
    assert d.next_uid() == 1001


def test_apply_upgrades_pool_without_object_class():
    sess = empty_directory()
    sess.add(SUFFIX, {"objectClass": ["dcObject", "organization"], "dc": "example", "o": "e"})
    sess.add(DOMAIN_DN, {"objectClass": ["sambaDomain"], "sambaDomainName": "DOMSMB",
                         "sambaSID": DOMAIN_SID, "sambaNextRid": "1500"})
    lines = []
    apply_entries(sess, build_entries(CONFIG, PopulateOptions()), CONFIG.sambaUnixIdPooldn,
                  lines.append)
    assert f"entry {DOMAIN_DN} already exists; added the ID pool attributes" in lines
    domain = Directory(sess, CONFIG).domain_entry()
    assert domain.has_object_class("sambaUnixIdPool")
    assert (domain.get("uidNumber"), domain.get("sambaNextRid")) == ("1000", "1500")


# -------------------------------------------------------------------- CLI

@pytest.fixture
def empty_ldap(conf, monkeypatch):
    sess = empty_directory()
    sess.close = lambda: None
    monkeypatch.setattr(common, "connect", lambda cfg, write=False: sess)
    monkeypatch.setattr(common, "invalidate_caches", lambda cfg, inv: None)
    return sess


def test_cli_populate_without_password(empty_ldap, capsys):
    assert main(["populate", "--no-admin-password"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"Populating LDAP directory for domain DOMSMB ({DOMAIN_SID})")
    assert f"adding new entry: uid=root,ou=Users,{SUFFIX}" in out
    assert Directory(empty_ldap, CONFIG).group("Domain Users") is not None


def test_cli_populate_sets_admin_password(empty_ldap, monkeypatch, capsys):
    monkeypatch.setattr(common, "is_root", lambda: True)
    monkeypatch.setattr(common, "current_login", lambda: "root")
    answers = iter(["password", "password"])
    monkeypatch.setattr(passwd.getpass, "getpass", lambda prompt: next(answers))
    assert main(["populate", "-a", "admin"]) == 0
    assert "Please provide a password for the domain admin:" in capsys.readouterr().out
    assert Directory(empty_ldap, CONFIG).user("admin").get("sambaNTPassword") == samba.nt_hash(
        "password")


def test_cli_export_needs_no_directory_or_bind_file(conf, tmp_path, monkeypatch, capsys):
    (tmp_path / "smbldap_bind.conf").unlink()
    monkeypatch.setattr(common, "connect", lambda *a, **k: pytest.fail("must not connect"))
    out_file = tmp_path / "base.ldif"
    assert main(["populate", "-e", str(out_file)]) == 0
    records = ldif.parse(out_file.read_text())
    assert records[0][0] == SUFFIX and len(records) == 16  # no idmapdn in the test config


def test_cli_import(empty_ldap, tmp_path, capsys):
    f = tmp_path / "in.ldif"
    f.write_text(ldif.dump([(SUFFIX, {"objectClass": ["dcObject", "organization"],
                                      "dc": ["example"], "o": ["Example"]}),
                            (f"ou=People,{SUFFIX}", {"objectClass": ["organizationalUnit"],
                                                     "ou": ["People"]})]))
    assert main(["populate", "-i", str(f), "--no-admin-password"]) == 0
    assert empty_ldap.exists(f"ou=People,{SUFFIX}")


def test_cli_import_errors(empty_ldap, tmp_path, capsys):
    bad = tmp_path / "bad.ldif"
    bad.write_text("cn: nodn" + NL)
    assert main(["populate", "-i", str(bad)]) == 2
    assert "must start with 'dn:'" in capsys.readouterr().err
    assert main(["populate", "-i", str(tmp_path / "missing.ldif")]) == 1


def test_populate_shim(empty_ldap, monkeypatch, capsys):
    from smbldap_tools.cli import shims
    monkeypatch.setattr("sys.argv", ["smbldap-populate", "--no-admin-password", "-u", "5000"])
    assert shims.populate() == 0
    assert Directory(empty_ldap, CONFIG).next_uid() == 5000
