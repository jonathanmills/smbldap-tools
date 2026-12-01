# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

import pytest

from smbldap_tools.config.schema import ConfigError, SmbldapConfig, interpolate


def test_suffix_required():
    with pytest.raises(ConfigError, match="suffix"):
        SmbldapConfig.from_dict({})


def test_legacy_key_renamed():
    cfg = SmbldapConfig.from_dict({"suffix": "dc=example,dc=com", "password_hash": "SSHA"})
    assert cfg.hash_encrypt == "SSHA"


def test_dollar_interpolation_and_suffix_append():
    cfg = SmbldapConfig.from_dict({
        "suffix": "dc=example,dc=com",
        "usersdn": "ou=Users,${suffix}",
        "groupsdn": "ou=Groups",  # no suffix -> appended
    })
    assert cfg.usersdn == "ou=Users,dc=example,dc=com"
    assert cfg.groupsdn == "ou=Groups,dc=example,dc=com"


def test_circular_reference_fatal():
    with pytest.raises(ConfigError, match="circular"):
        interpolate({"a": "${b}", "b": "${a}"})


def test_undefined_var_left_as_is():
    assert interpolate({"a": "${nope}/x"})["a"] == "${nope}/x"


def test_validation():
    with pytest.raises(ConfigError, match="verify"):
        SmbldapConfig.from_dict({"suffix": "dc=x", "verify": "bogus"})
    with pytest.raises(ConfigError, match="SID"):
        SmbldapConfig.from_dict({"suffix": "dc=x", "SID": "not-a-sid"})


def test_legacy_port_and_ssl_keys_are_known_and_validated():
    cfg = SmbldapConfig.from_dict({"suffix": "dc=x", "masterPort": "389", "ldapSSL": "1"})
    assert cfg.masterPort == "389" and cfg.ldapSSL == "1" and not cfg.extra
    for bad in ({"masterPort": "http"}, {"slavePort": "70000"}, {"ldapSSL": "yes"}):
        with pytest.raises(ConfigError):
            SmbldapConfig.from_dict({"suffix": "dc=x", **bad})


def test_legacy_user_home_prefix():
    cfg = SmbldapConfig.from_dict({"suffix": "dc=x", "userHomePrefix": "/export/home/"})
    assert cfg.userHome == "/export/home/%U"
    assert "userHomePrefix" not in cfg.extra
    cfg = SmbldapConfig.from_dict({"suffix": "dc=x", "userHomePrefix": "/old",
                                   "userHome": "/new/%U"})
    assert cfg.userHome == "/new/%U"  # userHome wins


def test_hash_encrypt_validated_and_normalised():
    assert SmbldapConfig.from_dict({"suffix": "dc=x", "hash_encrypt": "ssha"}).hash_encrypt == "SSHA"
    assert SmbldapConfig.from_dict({"suffix": "dc=x", "hash_encrypt": "EXOP"}).hash_encrypt == "exop"
    with pytest.raises(ConfigError, match="hash_encrypt"):
        SmbldapConfig.from_dict({"suffix": "dc=x", "hash_encrypt": "BCRYPT"})
