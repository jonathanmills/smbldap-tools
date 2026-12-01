"""Thin ldap3 wrapper. All LDAP access in smbldap-tools goes through here,
so the backend could be swapped without touching command logic."""
from __future__ import annotations

import ssl

from ldap3 import ALL, SUBTREE, Connection, Server, Tls

from .config import Config

_VERIFY_MAP = {
    "none": ssl.CERT_NONE,
    "optional": ssl.CERT_OPTIONAL,
    "require": ssl.CERT_REQUIRED,
}
_SCOPE_MAP = {"base": "BASE", "one": "LEVEL", "sub": SUBTREE}


class LdapClient:
    def __init__(self, config: Config):
        self._cfg = config.values
        self._creds = config.bind

    def _server(self, uri: str) -> Server:
        use_tls = self._cfg.ldapTLS == "1" and uri.startswith("ldap://")
        tls = None
        if use_tls:
            tls = Tls(
                ca_certs_file=self._cfg.cafile or None,
                local_certificate_file=self._cfg.clientcert or None,
                local_private_key_file=self._cfg.clientkey or None,
                validate=_VERIFY_MAP[self._cfg.verify],
            )
        return Server(uri, use_ssl=uri.startswith("ldaps://"), tls=tls, get_info=ALL)

    def _connect(self, uri: str, dn: str, pw: str) -> Connection:
        conn = Connection(self._server(uri), user=dn, password=str(pw), auto_bind=True)
        return conn

    def connect_master(self) -> Connection:  # write operations
        return self._connect(self._cfg.masterLDAP, self._creds.master_dn, self._creds.master_pw)

    def connect_slave(self) -> Connection:   # read operations
        return self._connect(self._cfg.slaveLDAP, self._creds.slave_dn, self._creds.slave_pw)

    @property
    def scope(self) -> str:
        return _SCOPE_MAP[self._cfg.scope]