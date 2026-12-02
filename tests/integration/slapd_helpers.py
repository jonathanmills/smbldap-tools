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
                      schema, used as groupSchema in the test configuration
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
        "defaultMaxPasswordAge": "", "groupSchema": GROUP_SCHEMA,
    }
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
    with admin_session() as s:
        entries = s.search(SUFFIX, "(objectClass=*)", scope="sub", attrs=["1.1"],
                           missing_ok=True)
        for e in sorted(entries, key=lambda e: e.dn.count(","), reverse=True):
            s.delete(e.dn)
