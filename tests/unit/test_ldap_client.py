# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""LdapClient tests with ldap3 Server/Connection replaced by recorders."""
import ssl
from pathlib import Path

import pytest
from ldap3 import AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND, BASE, LEVEL, SUBTREE

from smbldap_tools import ldap_client
from smbldap_tools.config import Config
from smbldap_tools.config.paths import ConfigPaths
from smbldap_tools.config.schema import SmbldapConfig
from smbldap_tools.config.secrets import BindCredentials, SecretStr


class Recorder:
    def __init__(self, *args, **kwargs):
        self.args, self.kwargs = args, kwargs


@pytest.fixture
def fake_ldap3(monkeypatch):
    monkeypatch.setattr(ldap_client, "Server", Recorder)
    monkeypatch.setattr(ldap_client, "Connection", Recorder)
    monkeypatch.setattr(ldap_client, "Tls", Recorder)


def _client(**overrides):
    values = SmbldapConfig.from_dict({"suffix": "dc=example,dc=com", **overrides})
    bind = BindCredentials("cn=Manager,dc=example,dc=com", SecretStr("m4ster"),
                           "cn=Reader,dc=example,dc=com", SecretStr("sl4ve"))
    paths = ConfigPaths(Path("x"), Path("y"), Path("z"), Path("w"), ())
    return ldap_client.LdapClient(Config(values, bind, paths))


def test_bind_uses_real_password_not_redacted(fake_ldap3):
    conn = _client().connect_master()
    assert conn.kwargs["password"] == "m4ster"
    assert conn.kwargs["user"] == "cn=Manager,dc=example,dc=com"
    assert type(conn.kwargs["password"]) is str


def test_slave_connection_uses_slave_credentials(fake_ldap3):
    conn = _client(slaveLDAP="ldap://replica/").connect_slave()
    assert conn.kwargs["password"] == "sl4ve"
    assert conn.args[0].args[0] == "ldap://replica/"


def test_plain_ldap_without_tls(fake_ldap3):
    conn = _client(ldapTLS="0").connect_master()
    assert conn.kwargs["auto_bind"] == AUTO_BIND_NO_TLS
    server = conn.args[0]
    assert server.kwargs["tls"] is None
    assert server.kwargs["use_ssl"] is False


def test_starttls_happens_before_bind(fake_ldap3):
    conn = _client(ldapTLS="1", verify="require", cafile="/ca.pem").connect_master()
    assert conn.kwargs["auto_bind"] == AUTO_BIND_TLS_BEFORE_BIND
    tls = conn.args[0].kwargs["tls"]
    assert tls.kwargs["validate"] == ssl.CERT_REQUIRED
    assert tls.kwargs["ca_certs_file"] == "/ca.pem"


def test_ldaps_gets_tls_settings_and_no_starttls(fake_ldap3):
    conn = _client(masterLDAP="ldaps://ldap.example.com/", ldapTLS="1",
                   verify="optional", cafile="/ca.pem").connect_master()
    assert conn.kwargs["auto_bind"] == AUTO_BIND_NO_TLS
    server = conn.args[0]
    assert server.kwargs["use_ssl"] is True
    assert server.kwargs["tls"].kwargs["validate"] == ssl.CERT_OPTIONAL
    assert server.kwargs["tls"].kwargs["ca_certs_file"] == "/ca.pem"


@pytest.mark.parametrize("name, expected", [("base", BASE), ("one", LEVEL), ("sub", SUBTREE)])
def test_scope_mapping(name, expected):
    assert _client(scope=name).scope == expected
