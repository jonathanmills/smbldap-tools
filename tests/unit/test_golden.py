# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Golden tests: the shipped legacy config files must parse to the expected values.

This is the backwards-compatibility guarantee: if these pass, existing
/etc/smbldap-tools config files keep working with the new Python code.
"""
from pathlib import Path

from smbldap_tools.config.parser import parse_file
from smbldap_tools.config.schema import SmbldapConfig

GOLDEN = Path(__file__).resolve().parent.parent / "golden"


def test_golden_main_conf():
    cfg = SmbldapConfig.from_dict(parse_file(GOLDEN / "smbldap.conf"))

    # General
    assert cfg.SID == "S-1-5-21-2252255531-4061614174-2474224977"
    assert cfg.sambaDomain == "DOMSMB"

    # LDAP
    assert cfg.slaveLDAP == "ldap://ldap.example.com/"
    assert cfg.masterLDAP == "ldap://ldap.example.com/"
    assert cfg.ldapTLS == "1"
    assert cfg.verify == "require"
    assert cfg.cafile == "/etc/smbldap-tools/ca.pem"
    assert cfg.clientcert == "/etc/smbldap-tools/smbldap-tools.example.com.pem"
    assert cfg.clientkey == "/etc/smbldap-tools/smbldap-tools.example.com.key"
    assert cfg.suffix == "dc=example,dc=com"
    assert cfg.scope == "sub"

    # DN fields: ${suffix} / ${sambaDomain} interpolated, suffix not double-appended
    assert cfg.usersdn == "ou=Users,dc=example,dc=com"
    assert cfg.computersdn == "ou=Computers,dc=example,dc=com"
    assert cfg.groupsdn == "ou=Groups,dc=example,dc=com"
    assert cfg.idmapdn == "ou=Idmap,dc=example,dc=com"
    assert cfg.sambaUnixIdPooldn == "sambaDomainName=DOMSMB,dc=example,dc=com"

    # Password hashing (legacy key names password_hash/password_crypt_salt_format renamed)
    assert cfg.hash_encrypt == "SSHA"
    assert cfg.crypt_salt_format == "%s"

    # Unix account defaults
    assert cfg.userLoginShell == "/bin/bash"
    assert cfg.userHome == "/home/%U"  # %U must NOT be interpolated at load time
    assert cfg.userHomeDirectoryMode == "700"
    assert cfg.userGecos == "System User"
    assert cfg.defaultUserGid == "513"
    assert cfg.defaultComputerGid == "515"
    assert cfg.skeletonDir == "/etc/skel"
    assert cfg.shadowAccount == "1"
    assert cfg.defaultMaxPasswordAge == "45"

    # Samba defaults: UNC paths keep their backslashes exactly (as in Perl)
    bs = chr(92)
    assert cfg.userSmbHome == bs + bs + "PDC-SRV" + bs + "%U"
    assert cfg.userProfile == bs + bs + "PDC-SRV" + bs + "profiles" + bs + "%U"
    assert cfg.userHomeDrive == "H:"
    assert cfg.userScript == "logon.bat"
    assert cfg.mailDomain == "example.com"
    assert cfg.lanmanPassword == "0"

    # Tool configuration
    assert cfg.with_smbpasswd == "0"
    assert cfg.smbpasswd == "/usr/bin/smbpasswd"
    assert cfg.with_slappasswd == "0"
    assert cfg.slappasswd == "/usr/sbin/slappasswd"


def test_golden_bind_conf():
    bind = parse_file(GOLDEN / "smbldap_bind.conf")
    assert bind["masterDN"] == "cn=Manager,dc=example,dc=com"
    assert bind["masterPw"] == "secret"
    assert bind["slaveDN"] == bind["masterDN"]
    assert bind["slavePw"] == bind["masterPw"]

def test_shipped_examples_load():
    examples = GOLDEN.parent.parent / "examples"
    cfg = SmbldapConfig.from_dict(parse_file(examples / "smbldap.conf"))
    assert cfg.suffix == "dc=example,dc=com"
    assert cfg.ldapSchema == "rfc2307"


def test_schema_mode_examples_load():
    """examples/smbldap-<mode>.conf.example: one per ldapSchema mode, each a
    complete smbldap.conf that loads and selects its mode."""
    examples = GOLDEN.parent.parent / "examples"
    found = {}
    for path in sorted(examples.glob("smbldap-*.conf.example")):
        mode = path.name[len("smbldap-"):-len(".conf.example")]
        cfg = SmbldapConfig.from_dict(parse_file(path))
        assert cfg.ldapSchema == mode, path.name
        assert cfg.suffix.lower() == "dc=example,dc=com" and cfg.usersdn and cfg.groupsdn
        found[mode] = cfg
    assert set(found) == {"rfc2307", "rfc2307bis", "ad"}
    ad = found["ad"]
    assert ad.sambaUnixIdPooldn.startswith("CN=example,CN=ypservers")
    assert ad.masterLDAP.startswith("ldaps://")
    bind = parse_file(examples / "smbldap_bind.conf")
    assert bind["masterDN"]
