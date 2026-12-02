# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""ldapSchema="ad" (Active Directory, as SSSD's ldap_schema = ad) against an
AD-shaped mock directory. What only a real AD can check (schema, password
rules, linked attributes) is in tests/integration/test_ad.py."""
import io

import pytest
from ldap3 import MOCK_SYNC, Connection, Server

from conftest import NL
from smbldap_tools.cli import common, main
from smbldap_tools.config.schema import SmbldapConfig
from smbldap_tools.ldap_client import Session
from smbldap_tools.models import Directory
from smbldap_tools.usermod import unix_to_filetime

SUFFIX = "DC=example,DC=com"
USERS = f"CN=Users,{SUFFIX}"
POOL = f"CN=example,CN=ypservers,CN=ypServ30,CN=RpcServices,CN=System,{SUFFIX}"
ALICE = f"CN=Alice Admin,{USERS}"            # the CN is not the login
BOB = f"CN=bob,{USERS}"
POSIXERS = f"CN=posixers,{USERS}"
ADMIN = f"CN=Administrator,{USERS}"

CONFIG_LINES = [
    f'suffix="{SUFFIX}"', 'ldapSchema="ad"',
    'usersdn="CN=Users,${suffix}"', 'groupsdn="CN=Users,${suffix}"',
    'computersdn="CN=Computers,${suffix}"', f'sambaUnixIdPooldn="{POOL}"',
    'masterLDAP="ldaps://dc.example.com/"', 'slaveLDAP="ldaps://dc.example.com/"',
    'defaultUserGid="10000"', 'userHome="/home/%U"', 'nscd=""', 'sss_cache=""',
]
CONFIG = SmbldapConfig.from_dict({"suffix": SUFFIX, "ldapSchema": "ad", "usersdn": USERS,
                                  "groupsdn": USERS, "sambaUnixIdPooldn": POOL})


def user(name, cn, uid=None, **extra):
    attrs = {"objectClass": ["top", "person", "organizationalPerson", "user"],
             "cn": cn, "sAMAccountName": name, "distinguishedName": f"CN={cn},{USERS}",
             "userAccountControl": "512"}
    if uid is not None:
        attrs.update({"uidNumber": str(uid), "gidNumber": "10000",
                      "unixHomeDirectory": f"/home/{name}", "loginShell": "/bin/bash"})
    attrs.update(extra)
    return attrs


def ad_session():
    conn = Connection(Server("mock"), user=ADMIN, password="pw", client_strategy=MOCK_SYNC)
    entries = {
        SUFFIX: {"objectClass": ["top", "domain"], "dc": "example"},
        USERS: {"objectClass": ["top", "container"], "cn": "Users"},
        f"CN=Computers,{SUFFIX}": {"objectClass": ["top", "container"], "cn": "Computers"},
        POOL: {"objectClass": ["top", "msSFU30DomainInfo"], "cn": "example",
               "msSFU30MaxUidNumber": "10005", "msSFU30MaxGidNumber": "10005"},
        ADMIN: {"objectClass": ["top", "person", "user"], "cn": "Administrator",
                "sAMAccountName": "Administrator", "userPassword": "pw"},
        ALICE: user("alice", "Alice Admin", 10001),
        BOB: user("bob", "bob", 10002),
        f"CN=carol,{USERS}": user("carol", "carol"),        # no Unix attributes
        f"CN=WS01,CN=Computers,{SUFFIX}": {
            "objectClass": ["top", "person", "user", "computer"], "cn": "WS01",
            "sAMAccountName": "WS01$", "uidNumber": "10003"},
        POSIXERS: {"objectClass": ["top", "group"], "cn": "posixers",
                   "sAMAccountName": "posixers", "gidNumber": "10000",
                   "groupType": "-2147483646", "member": [ALICE, BOB]},
        f"CN=Domain Users,{USERS}": {"objectClass": ["top", "group"], "cn": "Domain Users",
                                     "sAMAccountName": "Domain Users"},
    }
    for dn, attrs in entries.items():
        conn.strategy.add_entry(dn, attrs)
    conn.bind()
    return Session(conn, "sub")


@pytest.fixture
def ad(tmp_path, monkeypatch):
    conf = tmp_path / "smbldap.conf"
    conf.write_text(NL.join(CONFIG_LINES) + NL)
    bind = tmp_path / "smbldap_bind.conf"
    bind.write_text(f'masterDN="{ADMIN}"' + NL + 'masterPw="pw"' + NL)
    bind.chmod(0o600)
    for var in ("SMBLDAP_BIND_CONF", "SMBLDAP_MASTER_DN", "SMBLDAP_MASTER_PW"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SMBLDAP_CONF", str(conf))
    sess = ad_session()
    sess.close = lambda: None
    sess.binds = []
    monkeypatch.setattr(common, "connect", lambda cfg, write=False: sess)

    def connect_as(cfg, dn, password):
        sess.binds.append(dn)
        return sess
    monkeypatch.setattr(common, "connect_as", connect_as)
    monkeypatch.setattr(common, "invalidate_caches", lambda cfg, inv: None)
    monkeypatch.setattr(common, "is_root", lambda: True)
    return sess


def run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def entry(sess, dn):
    found = sess.search(dn, "(objectClass=*)", scope="base", missing_ok=True)
    return found[0] if found else None


def d(sess):
    return Directory(sess, CONFIG)


# ------------------------------------------------------------------ lookups

def test_lookups_use_ad_names(ad):
    assert d(ad).user("alice").dn == ALICE
    assert d(ad).group("posixers").dn == POSIXERS
    assert d(ad).member_names(d(ad).group("posixers")) == ["alice", "bob"]
    assert d(ad).groups_of("alice") == ["posixers"]
    assert d(ad).user_by_uid(10002).dn == BOB


def test_lists_show_only_posix_accounts_and_groups(ad, capsys):
    rc, out, _ = run(capsys, "user", "list", "-l")
    assert rc == 0
    assert "alice" in out and "bob" in out and "carol" not in out
    assert "enabled" in out
    rc, out, _ = run(capsys, "user", "list", "-u")
    assert "WS01$" not in out
    rc, out, _ = run(capsys, "group", "list")
    assert "posixers" in out and "Domain Users" not in out


# ----------------------------------------------------------------- user add

def test_user_add(ad, capsys):
    rc, _, err = run(capsys, "user", "add", "-G", "posixers", "-N", "Dave", "-S", "Doe", "dave")
    assert rc == 0, err
    dave = entry(ad, f"CN=dave,{USERS}")
    assert set(dave.values("objectClass")) == {"top", "person", "organizationalPerson", "user"}
    assert dave.get("sAMAccountName") == "dave"
    assert dave.get("userPrincipalName") == "dave@example.com"
    assert (dave.get("uidNumber"), dave.get("gidNumber")) == ("10005", "10000")
    assert dave.get("unixHomeDirectory") == "/home/dave" and dave.get("homeDirectory") is None
    assert dave.get("userAccountControl") == "514"            # disabled until a password
    assert dave.get("displayName") == "Dave Doe" and dave.get("cn") == "dave"
    assert entry(ad, POOL).get("msSFU30MaxUidNumber") == "10006"
    assert f"CN=dave,{USERS}" in entry(ad, POSIXERS).values("member")
    assert "created disabled" in err and "smbldap passwd dave" in err


def test_user_add_with_password_enables_it(ad, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("S3cret-pw!" + NL))
    rc, _, err = run(capsys, "user", "add", "-P", "-p", "dave")
    assert rc == 0, err
    dave = entry(ad, f"CN=dave,{USERS}")
    assert dave.get("userAccountControl") == "512"
    assert dave.attrs.get("unicodePwd") or dave.values("unicodePwd")


@pytest.mark.parametrize("argv, message", [
    (["user", "add", "-a", "dave"], "-a (a Samba"),
    (["user", "add", "-w", "ws02"], "creating computer accounts"),
    (["user", "add", "-H", "[U]", "dave"], "-H (a Samba"),
    (["user", "mod", "-L", "alice"], "-L (a Samba or shadow"),
    (["user", "mod", "--shadowMax", "9", "alice"], "--shadowMax"),
    (["group", "add", "-a", "devs"], "Samba group mapping"),
    (["migrate", "unix-groups", "-G", "/etc/group"], "migrate is not supported"),
])
def test_unsupported_options(ad, capsys, argv, message):
    rc, _, err = run(capsys, *argv)
    assert rc == 2 and message in err and 'ldapSchema="ad"' in err


def test_user_add_login_too_long(ad, capsys):
    rc, _, err = run(capsys, "user", "add", "a" * 21)
    assert rc == 1 and "longer than 20 characters" in err


# ----------------------------------------------------------------- user mod

def test_user_mod_account_control_and_attributes(ad, capsys):
    assert run(capsys, "user", "mod", "-I", "-d", "/srv/alice", "-B", "1",
               "-N", "Alice", "-S", "Smith", "alice")[0] == 0
    alice = entry(ad, ALICE)
    assert alice.get("userAccountControl") == "514"
    assert alice.get("unixHomeDirectory") == "/srv/alice"
    assert alice.get("pwdLastSet") == "0"
    assert alice.get("displayName") == "Alice Smith" and alice.get("cn") == "Alice Admin"
    assert run(capsys, "user", "mod", "-J", "-e", "2030-01-02", "alice")[0] == 0
    alice = entry(ad, ALICE)
    assert alice.get("userAccountControl") == "512"
    assert int(alice.get("accountExpires")) > unix_to_filetime(1_893_456_000)   # 2030


def test_rename_keeps_a_full_name_cn(ad, capsys):
    assert run(capsys, "user", "mod", "-r", "alicia", "alice")[0] == 0
    alice = entry(ad, ALICE)                     # same DN: the CN is the full name
    assert alice.get("sAMAccountName") == "alicia"
    assert d(ad).user("alicia").dn == ALICE


def test_rename_follows_a_login_cn(ad, capsys):
    ad.modify(BOB, [("add", "uid", ["bob"]),
                    ("add", "userPrincipalName", ["bob@example.com"])])
    assert run(capsys, "user", "mod", "-r", "robert", "bob")[0] == 0
    robert = entry(ad, f"CN=robert,{USERS}")
    assert robert is not None and entry(ad, BOB) is None
    assert robert.get("sAMAccountName") == "robert" and robert.get("uid") == "robert"
    assert robert.get("userPrincipalName") == "robert@example.com"
    assert f"CN=robert,{USERS}" in entry(ad, POSIXERS).values("member")


# ----------------------------------------------------------- user del, groups

def test_user_del_and_empty_groups_are_fine(ad, capsys):
    assert run(capsys, "user", "del", "bob")[0] == 0
    assert run(capsys, "group", "mod", "-x", "alice", "posixers")[0] == 0
    assert entry(ad, POSIXERS).values("member") == ()          # AD groups may be empty


def test_group_add_and_rename(ad, capsys):
    assert run(capsys, "group", "add", "devs")[0] == 0             # empty is allowed
    devs = entry(ad, f"CN=devs,{USERS}")
    assert devs.get("sAMAccountName") == "devs" and devs.get("groupType") == "-2147483646"
    assert devs.get("gidNumber") == "10005"
    assert entry(ad, POOL).get("msSFU30MaxGidNumber") == "10006"
    assert run(capsys, "group", "mod", "-m", "alice", "-n", "developers", "devs")[0] == 0
    dev = entry(ad, f"CN=developers,{USERS}")
    assert dev.get("sAMAccountName") == "developers" and dev.values("member") == (ALICE,)


# ------------------------------------------------------------------- passwd

def test_passwd_needs_an_encrypted_connection(ad, capsys, monkeypatch, tmp_path):
    conf = tmp_path / "smbldap.conf"
    conf.write_text(conf.read_text().replace("ldaps://", "ldap://"))
    rc, _, err = run(capsys, "passwd", "-p", "alice")
    assert rc == 1 and "encrypted connection" in err


def test_passwd_admin_reset_and_own_change(ad, capsys, monkeypatch):
    written = []
    real = ad.modify

    def spy(dn, changes, permissive=False):
        written.append(changes)
        return real(dn, changes, permissive)
    monkeypatch.setattr(ad, "modify", spy)
    monkeypatch.setattr("sys.stdin", io.StringIO("N3w-pass!" + NL))
    assert run(capsys, "passwd", "-p", "-B", "alice")[0] == 0
    value = ('"N3w-pass!"').encode("utf-16-le")
    assert written[0] == [("replace", "unicodePwd", [value])]
    assert written[1] == [("replace", "pwdLastSet", ["0"])]

    # (the mock can only delete a stored value; AD checks the old password)
    real(ALICE, [("replace", "unicodePwd", [('"0ld-pass!"').encode("utf-16-le")])])
    written.clear()
    monkeypatch.setattr(common, "is_root", lambda: False)
    monkeypatch.setattr(common, "current_login", lambda: "alice")
    answers = iter(["0ld-pass!", "N3w-pass!", "N3w-pass!"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    assert run(capsys, "passwd")[0] == 0
    assert ad.binds == ["alice@example.com"]                # implicit UPN, no search
    assert written[0] == [("delete", "unicodePwd", [('"0ld-pass!"').encode("utf-16-le")]),
                          ("add", "unicodePwd", [value])]


# --------------------------------------------------------- populate, user info

def test_populate_sets_missing_counters(ad, capsys):
    ad.modify(POOL, [("delete", "msSFU30MaxUidNumber", []),
                     ("delete", "msSFU30MaxGidNumber", [])])
    rc, out, _ = run(capsys, "populate", "-u", "10000", "-g", "20000")
    assert rc == 0
    pool = entry(ad, POOL)
    assert pool.get("msSFU30MaxUidNumber") == "10004"     # above alice/bob/WS01$
    assert pool.get("msSFU30MaxGidNumber") == "20000"
    rc, out, _ = run(capsys, "populate")
    assert "already set" in out


def test_user_info(ad, capsys, monkeypatch):
    monkeypatch.setattr("smbldap_tools.userinfo.allowed_shells", lambda: None)
    assert run(capsys, "user", "info", "-f", "Alice Smith", "-r", "B-12", "alice")[0] == 0
    alice = entry(ad, ALICE)
    assert alice.get("displayName") == "Alice Smith" and alice.get("cn") == "Alice Admin"
    assert alice.get("physicalDeliveryOfficeName") == "B-12"
