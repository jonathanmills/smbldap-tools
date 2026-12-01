# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""LdapClient tests with ldap3 Server/Connection replaced by recorders."""
import ssl
from pathlib import Path

import pytest
from ldap3 import AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND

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
    conn = _client().connect_master().conn
    assert conn.kwargs["password"] == "m4ster"
    assert conn.kwargs["user"] == "cn=Manager,dc=example,dc=com"
    assert type(conn.kwargs["password"]) is str


def test_slave_connection_uses_slave_credentials(fake_ldap3):
    conn = _client(slaveLDAP="ldap://replica/").connect_slave().conn
    assert conn.kwargs["password"] == "sl4ve"
    assert conn.args[0].args[0] == "replica"


@pytest.mark.parametrize("value, port, ldaps, expected", [
    ("ldap://h/", "", False, "ldap://h/"),               # URI: used as given
    ("ldaps://h:1636", "999", False, "ldaps://h:1636"),  # port key ignored for URIs
    ("127.0.0.1", "", False, "ldap://127.0.0.1"),        # legacy bare host
    ("127.0.0.1", "1389", False, "ldap://127.0.0.1:1389"),
    ("ldap.example.com", "", True, "ldaps://ldap.example.com"),
])
def test_server_uri_legacy_forms(value, port, ldaps, expected):
    assert ldap_client.server_uri(value, port, ldaps) == expected


@pytest.mark.parametrize("uri, expected", [
    ("ldap://127.0.0.1:1/", ("ldap", "127.0.0.1", 1)),   # trailing slash after port
    ("ldap://host/", ("ldap", "host", None)),
    ("LDAPS://Host:636", ("ldaps", "host", 636)),
    ("ldap://[::1]:389/", ("ldap", "::1", 389)),
])
def test_parse_uri(uri, expected):
    assert ldap_client.parse_uri(uri) == expected


@pytest.mark.parametrize("uri", ["http://host/", "ldap://", "ldap://host:99999/",
                                 "ldap://host:x/"])
def test_parse_uri_rejects(uri):
    with pytest.raises(ldap_client.LdapError):
        ldap_client.parse_uri(uri)


def test_server_gets_port_and_timeout(fake_ldap3):
    server = _client(masterLDAP="ldap://ldap.example.com:1389/").connect_master().conn.args[0]
    assert server.args == ("ldap.example.com",)
    assert server.kwargs["port"] == 1389
    assert server.kwargs["connect_timeout"] == ldap_client.CONNECT_TIMEOUT


def test_legacy_bare_host_with_port_keys(fake_ldap3):
    client = _client(masterLDAP="10.0.0.1", masterPort="1389", ldapSSL="1")
    server = client.connect_master().conn.args[0]
    assert server.args == ("10.0.0.1",)
    assert server.kwargs["port"] == 1389
    assert server.kwargs["use_ssl"] is True


def test_slave_failure_falls_back_to_master(monkeypatch, caplog):
    monkeypatch.setattr(ldap_client, "Server", Recorder)
    monkeypatch.setattr(ldap_client, "Tls", Recorder)

    def connection(server, **kwargs):
        if server.args[0] == "replica":
            raise ldap_client.LdapError("replica down")
        return Recorder(server, **kwargs)
    monkeypatch.setattr(ldap_client, "Connection", connection)

    conn = _client(slaveLDAP="ldap://replica/", masterLDAP="ldap://master/").connect_slave().conn
    assert conn.args[0].args[0] == "master"
    assert conn.kwargs["user"] == "cn=Reader,dc=example,dc=com"  # slave credentials
    assert "trying the master" in caplog.text


def test_slave_failure_without_separate_master_raises(monkeypatch):
    monkeypatch.setattr(ldap_client, "Server", Recorder)

    def connection(server, **kwargs):
        raise ldap_client.LdapError("down")
    monkeypatch.setattr(ldap_client, "Connection", connection)
    with pytest.raises(ldap_client.LdapError, match="down"):
        _client(slaveLDAP="ldap://same/", masterLDAP="ldap://same/").connect_slave()


def test_plain_ldap_without_tls(fake_ldap3):
    conn = _client(ldapTLS="0").connect_master().conn
    assert conn.kwargs["auto_bind"] == AUTO_BIND_NO_TLS
    server = conn.args[0]
    assert server.kwargs["tls"] is None
    assert server.kwargs["use_ssl"] is False


def test_starttls_happens_before_bind(fake_ldap3):
    conn = _client(ldapTLS="1", verify="require", cafile="/ca.pem").connect_master().conn
    assert conn.kwargs["auto_bind"] == AUTO_BIND_TLS_BEFORE_BIND
    tls = conn.args[0].kwargs["tls"]
    assert tls.kwargs["validate"] == ssl.CERT_REQUIRED
    assert tls.kwargs["ca_certs_file"] == "/ca.pem"


def test_ldaps_gets_tls_settings_and_no_starttls(fake_ldap3):
    conn = _client(masterLDAP="ldaps://ldap.example.com/", ldapTLS="1",
                   verify="optional", cafile="/ca.pem").connect_master().conn
    assert conn.kwargs["auto_bind"] == AUTO_BIND_NO_TLS
    server = conn.args[0]
    assert server.kwargs["use_ssl"] is True
    assert server.kwargs["tls"].kwargs["validate"] == ssl.CERT_OPTIONAL
    assert server.kwargs["tls"].kwargs["ca_certs_file"] == "/ca.pem"


@pytest.mark.parametrize("name", ["base", "one", "sub"])
def test_session_uses_configured_scope(fake_ldap3, name):
    assert _client(scope=name).connect_master().default_scope == name
