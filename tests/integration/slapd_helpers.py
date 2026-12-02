# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Helpers for the tests against a real OpenLDAP server.

The tests run only when TEST_LDAP_URI is set (`make test-integration`
starts a server in a container and sets it). The server must be the one
from tests/integration/run-slapd.sh: suffix dc=example,dc=com, rootdn
cn=Manager,dc=example,dc=com, Samba and misc schemas loaded. EVERYTHING
below the suffix is deleted before each test.

Environment:
  TEST_LDAP_URI       e.g. ldap://127.0.0.1:3890
  TEST_LDAP_PASSWORD  rootdn password (default: secret)
  TEST_LDAP_CAFILE    the server certificate, enables the verified-TLS test
  TEST_LDAP_GROUP_SCHEMA  rfc2307 (default) or rfc2307bis: the server's group
                      schema, used as ldapSchema in the test configuration
"""
import os
from pathlib import Path

from smbldap_tools.config import Config, load_config
from smbldap_tools.config.paths import ConfigPaths
from smbldap_tools.config.schema import SmbldapConfig
from smbldap_tools.config.secrets import BindCredentials, SecretStr
from smbldap_tools.ldap_client import LdapClient, LdapError
from smbldap_tools.models import Directory

NL = chr(10)
BS = chr(92)
SUFFIX = "dc=example,dc=com"
ADMIN_DN = f"cn=Manager,{SUFFIX}"
DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"

URI = os.environ.get("TEST_LDAP_URI", "")
PASSWORD = os.environ.get("TEST_LDAP_PASSWORD", "secret")
CAFILE = os.environ.get("TEST_LDAP_CAFILE", "")
GROUP_SCHEMA = os.environ.get("TEST_LDAP_GROUP_SCHEMA", "rfc2307")
BIS = GROUP_SCHEMA == "rfc2307bis"
AD = GROUP_SCHEMA == "ad"

# Active Directory (tests/integration/ad: realm EXAMPLE.COM): the tests work
# in their own OU, which wipe() empties; the uid/gid counters are on the NIS
# domain object that `samba-tool domain provision --use-rfc2307` creates.
AD_OU = "OU=smbldap-test,DC=example,DC=com"
AD_POOL = "CN=example,CN=ypservers,CN=ypServ30,CN=RpcServices,CN=System,DC=example,DC=com"
AD_COUNTERS = ("msSFU30MaxUidNumber", "msSFU30MaxGidNumber")
if AD:
    ADMIN_DN = "Administrator@example.com"


def config_lines(uri=None, **extra):
    """smbldap.conf for the test server; keyword arguments add/override keys."""
    values = {
        "suffix": SUFFIX, "SID": DOMAIN_SID, "sambaDomain": "DOMSMB",
        "masterLDAP": uri or URI, "slaveLDAP": uri or URI, "ldapTLS": "0",
        "usersdn": "ou=Users,${suffix}", "computersdn": "ou=Computers,${suffix}",
        "groupsdn": "ou=Groups,${suffix}", "idmapdn": "ou=Idmap,${suffix}",
        "sambaUnixIdPooldn": "sambaDomainName=${sambaDomain},${suffix}",
        "hash_encrypt": "SSHA", "crypt_salt_format": "$6$%.16s",
        "userHome": "/home/%U", "userSmbHome": BS + BS + "PDC" + BS + "%U",
        "userHomeDrive": "H:", "mailDomain": "example.com", "nscd": "", "sss_cache": "",
        "defaultMaxPasswordAge": "", "ldapSchema": GROUP_SCHEMA,
    }
    if AD:
        values.update({
            "suffix": "DC=example,DC=com", "SID": "", "sambaDomain": "",
            "usersdn": AD_OU, "groupsdn": AD_OU, "computersdn": AD_OU, "idmapdn": "",
            "sambaUnixIdPooldn": AD_POOL, "userSmbHome": "", "userHomeDrive": "",
            "verify": "none", "defaultUserGid": "10000",
        })
    values.update(extra)
    return [f'{k}="{v}"' for k, v in values.items()]


def memory_config(**extra) -> Config:
    """A Config for the test server without any files."""
    from smbldap_tools.config.parser import parse_text
    values = SmbldapConfig.from_dict(parse_text(NL.join(config_lines(**extra))))
    creds = BindCredentials(ADMIN_DN, SecretStr(PASSWORD), ADMIN_DN, SecretStr(PASSWORD))
    return Config(values, creds, ConfigPaths(Path("-"), Path("-"), Path("-"), Path("-"), ()))


def write_config(tmp_path: Path, monkeypatch, **extra) -> Path:
    conf = tmp_path / "smbldap.conf"
    conf.write_text(NL.join(config_lines(**extra)) + NL)
    bind = tmp_path / "smbldap_bind.conf"
    bind.write_text(f'masterDN="{ADMIN_DN}"' + NL + f'masterPw="{PASSWORD}"' + NL)
    bind.chmod(0o600)
    for var in ("SMBLDAP_BIND_CONF", "SMBLDAP_MASTER_DN", "SMBLDAP_MASTER_PW",
                "SMBLDAP_SLAVE_DN", "SMBLDAP_SLAVE_PW"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SMBLDAP_CONF", str(conf))
    return conf


def _config():
    return load_config(dict(os.environ))


def admin_session():
    return LdapClient(_config()).connect_master()


def directory():
    """A fresh admin Directory for assertions (caller closes .session)."""
    cfg = _config()
    return Directory(LdapClient(cfg).connect_master(), cfg.values)


def can_bind(dn: str, password: str) -> bool:
    try:
        with LdapClient(_config()).connect_as(dn, password):
            return True
    except LdapError:
        return False


def wipe():
    if AD:
        return _wipe_ad()
    with admin_session() as s:
        entries = s.search(SUFFIX, "(objectClass=*)", scope="sub", attrs=["1.1"],
                           missing_ok=True)
        for e in sorted(entries, key=lambda e: e.dn.count(","), reverse=True):
            s.delete(e.dn)


def _wipe_ad():
    """AD: empty the test OU (recreate it) and remove the uid/gid counters."""
    with admin_session() as s:
        entries = s.search(AD_OU, "(objectClass=*)", scope="sub", attrs=["1.1"],
                           missing_ok=True)
        for e in sorted(entries, key=lambda e: e.dn.count(","), reverse=True):
            s.delete(e.dn)
        s.add(AD_OU, {"objectClass": ["top", "organizationalUnit"], "ou": "smbldap-test"})
        pool = s.search(AD_POOL, "(objectClass=*)", scope="base", attrs=list(AD_COUNTERS))
        present = [a for a in AD_COUNTERS if pool and pool[0].get(a) is not None]
        if present:
            s.modify(AD_POOL, [("delete", a, []) for a in present])
