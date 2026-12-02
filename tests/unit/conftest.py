# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Shared fixtures: config files on disk and an in-memory LDAP directory
(ldap3's MOCK_SYNC strategy) populated like a small Samba domain."""
import pytest
from ldap3 import MOCK_SYNC, Connection, Server

from smbldap_tools import models
from smbldap_tools.cli import common
from smbldap_tools.config import smbconf
from smbldap_tools.config.schema import SmbldapConfig
from smbldap_tools.ldap_client import Session

NL = chr(10)
BS = chr(92)

SUFFIX = "dc=example,dc=com"
DOMAIN_SID = "S-1-5-21-2252255531-4061614174-2474224977"
DOMAIN_DN = f"sambaDomainName=DOMSMB,{SUFFIX}"
ADMIN_DN = f"cn=Manager,{SUFFIX}"

CONFIG_LINES = [
    f'suffix="{SUFFIX}"',
    f'SID="{DOMAIN_SID}"',
    'sambaDomain="DOMSMB"',
    'usersdn="ou=Users,${suffix}"',
    'computersdn="ou=Computers,${suffix}"',
    'groupsdn="ou=Groups"',
    'sambaUnixIdPooldn="sambaDomainName=${sambaDomain},${suffix}"',
    'userGecos="Quote " and dollar $x"',
]

CONFIG = SmbldapConfig.from_dict({
    "suffix": SUFFIX, "SID": DOMAIN_SID, "sambaDomain": "DOMSMB",
    "usersdn": "ou=Users", "computersdn": "ou=Computers", "groupsdn": "ou=Groups",
    "sambaUnixIdPooldn": DOMAIN_DN,
})


def directory_entries(domain_attrs=None):
    """dn -> attributes of the standard test domain."""
    domain = {"objectClass": ["sambaDomain", "sambaUnixIdPool"],
              "sambaDomainName": "DOMSMB", "sambaSID": DOMAIN_SID,
              "uidNumber": "1003", "gidNumber": "1001"}
    domain.update(domain_attrs or {})
    return {
        SUFFIX: {"objectClass": ["dcObject", "organization"], "dc": "example", "o": "Example"},
        ADMIN_DN: {"objectClass": ["person"], "cn": "Manager", "sn": "Manager",
                   "userPassword": "adminpw"},
        f"ou=Users,{SUFFIX}": {"objectClass": ["organizationalUnit"], "ou": "Users"},
        f"ou=Computers,{SUFFIX}": {"objectClass": ["organizationalUnit"], "ou": "Computers"},
        f"ou=Groups,{SUFFIX}": {"objectClass": ["organizationalUnit"], "ou": "Groups"},
        DOMAIN_DN: domain,
        f"uid=alice,ou=Users,{SUFFIX}": {
            "objectClass": ["posixAccount", "shadowAccount", "sambaSamAccount", "inetOrgPerson"],
            "uid": "alice", "cn": "Alice", "sn": "A", "uidNumber": "1000", "gidNumber": "513",
            "homeDirectory": "/home/alice", "gecos": "Alice Admin",
            "userPassword": "{SSHA}secretsecret", "sambaNTPassword": "8846F7EAEE8FB117AD06BDD830B7586C",
            "sambaSID": f"{DOMAIN_SID}-3000", "sambaAcctFlags": "[U          ]",
            "sambaPwdLastSet": "1700000000", "shadowLastChange": "19675",
            "mail": ["alice@example.com", "a@example.com"],
        },
        f"uid=bob,ou=Users,{SUFFIX}": {
            "objectClass": ["posixAccount", "shadowAccount", "inetOrgPerson"],
            "uid": "bob", "cn": "Bob", "sn": "B", "uidNumber": "1001", "gidNumber": "513",
            "homeDirectory": "/home/bob", "userPassword": "{SSHA}!locked",
            "shadowMax": "90", "shadowMin": "1",
        },
        f"uid=ws01$,ou=Computers,{SUFFIX}": {
            "objectClass": ["posixAccount", "sambaSamAccount", "account"],
            "uid": "ws01$", "cn": "ws01$", "uidNumber": "1002", "gidNumber": "515",
            "homeDirectory": "/dev/null", "sambaSID": f"{DOMAIN_SID}-3004",
            "sambaAcctFlags": "[W          ]",
        },
        f"cn=Domain Admins,ou=Groups,{SUFFIX}": {
            "objectClass": ["posixGroup", "sambaGroupMapping"], "cn": "Domain Admins",
            "gidNumber": "512", "sambaSID": f"{DOMAIN_SID}-512", "sambaGroupType": "2",
            "displayName": "Domain Admins", "memberUid": ["alice"],
        },
        f"cn=staff,ou=Groups,{SUFFIX}": {
            "objectClass": ["posixGroup"], "cn": "staff", "gidNumber": "1000",
            "memberUid": ["alice", "bob"],
        },
    }


def make_session(domain_attrs=None) -> Session:
    conn = Connection(Server("mock"), user=ADMIN_DN, password="adminpw",
                      client_strategy=MOCK_SYNC)
    for dn, attrs in directory_entries(domain_attrs).items():
        conn.strategy.add_entry(dn, attrs)
    conn.bind()
    return Session(conn, "sub")


@pytest.fixture
def session():
    return make_session()


@pytest.fixture
def conf(tmp_path, monkeypatch):
    """smbldap.conf + smbldap_bind.conf in tmp_path, selected via SMBLDAP_CONF."""
    for var in ("SMBLDAP_CONF", "SMBLDAP_BIND_CONF", "SMBLDAP_MASTER_DN",
                "SMBLDAP_MASTER_PW", "SMBLDAP_SLAVE_DN", "SMBLDAP_SLAVE_PW"):
        monkeypatch.delenv(var, raising=False)
    main_conf = tmp_path / "smbldap.conf"
    main_conf.write_text(NL.join(CONFIG_LINES) + NL)
    bind = tmp_path / "smbldap_bind.conf"
    bind.write_text(NL.join([f'masterDN="{ADMIN_DN}"', 'masterPw="t0pS3cret"']) + NL)
    bind.chmod(0o600)
    monkeypatch.setenv("SMBLDAP_CONF", str(main_conf))
    return main_conf


@pytest.fixture
def mock_ldap(conf, monkeypatch):
    """CLI commands talk to the mock directory instead of a server.

    sess.calls records the write flag of every connect(); sess.caches the
    cache invalidations (see invalidated()). The session survives the
    command closing it, so a test can inspect the directory afterwards.
    """
    sess = make_session()
    sess.close = lambda: None
    sess.calls, sess.caches = [], []

    def connect(cfg, write=False):
        sess.calls.append(write)
        return sess
    monkeypatch.setattr(common, "connect", connect)
    monkeypatch.setattr(common, "invalidate_caches", lambda cfg, inv: sess.caches.append(inv))
    return sess


def invalidated(sess):
    """[(sorted users, sorted groups, everything), ...] recorded by mock_ldap."""
    return [(sorted(i.users), sorted(i.groups), i.everything) for i in sess.caches]


@pytest.fixture(autouse=True)
def no_local_accounts(monkeypatch):
    """Keep tests independent of the machine's /etc/passwd and /etc/group:
    only the user "localuser" and the gid 4000 exist locally."""
    monkeypatch.setattr(models, "local_user_exists", lambda name: name == "localuser")
    monkeypatch.setattr(models, "local_gid_exists", lambda gid: gid == 4000)


#: the real Samba lookups, for the tests of config/smbconf.py
REAL_READ_SMB_CONF = smbconf.read_smb_conf
REAL_LOCAL_SID = smbconf.local_sid


@pytest.fixture(autouse=True)
def no_samba(monkeypatch):
    """Keep tests independent of the machine's smb.conf and `net getlocalsid`."""
    monkeypatch.setattr(smbconf, "read_smb_conf", lambda path: {})
    monkeypatch.setattr(smbconf, "local_sid", lambda bindir: None)
