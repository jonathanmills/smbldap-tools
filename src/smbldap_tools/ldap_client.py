# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Thin ldap3 wrapper. All LDAP access in smbldap-tools goes through here,
so the backend could be swapped without touching command logic."""
from __future__ import annotations

import ssl

from ldap3 import (ALL, AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND, BASE, LEVEL,
                   SUBTREE, Connection, Server, Tls)
from ldap3.core.exceptions import LDAPException

from .config import Config
from .config.secrets import SecretStr

#: Base class of every error the LDAP backend raises; callers catch this
#: instead of importing the backend library themselves.
LdapError = LDAPException

_VERIFY_MAP = {
    "none": ssl.CERT_NONE,
    "optional": ssl.CERT_OPTIONAL,
    "require": ssl.CERT_REQUIRED,
}
_SCOPE_MAP = {"base": BASE, "one": LEVEL, "sub": SUBTREE}


class LdapClient:
    def __init__(self, config: Config):
        self._cfg = config.values
        self._creds = config.bind

    def _uses_starttls(self, uri: str) -> bool:
        return self._cfg.ldapTLS == "1" and uri.lower().startswith("ldap://")

    def _tls(self) -> Tls:
        return Tls(
            ca_certs_file=self._cfg.cafile or None,
            local_certificate_file=self._cfg.clientcert or None,
            local_private_key_file=self._cfg.clientkey or None,
            validate=_VERIFY_MAP[self._cfg.verify],
        )

    def _server(self, uri: str) -> Server:
        use_ssl = uri.lower().startswith("ldaps://")
        tls = self._tls() if (use_ssl or self._uses_starttls(uri)) else None
        return Server(uri, use_ssl=use_ssl, tls=tls, get_info=ALL)

    def _connect(self, uri: str, dn: str, pw: SecretStr) -> Connection:
        # STARTTLS must happen before the bind, or credentials go out in clear.
        auto_bind = AUTO_BIND_TLS_BEFORE_BIND if self._uses_starttls(uri) else AUTO_BIND_NO_TLS
        return Connection(self._server(uri), user=dn, password=pw.reveal(),
                          auto_bind=auto_bind)

    def connect_master(self) -> Connection:  # write operations
        return self._connect(self._cfg.masterLDAP, self._creds.master_dn, self._creds.master_pw)

    def connect_slave(self) -> Connection:   # read operations
        return self._connect(self._cfg.slaveLDAP, self._creds.slave_dn, self._creds.slave_pw)

    @property
    def scope(self) -> str:
        return _SCOPE_MAP[self._cfg.scope]
