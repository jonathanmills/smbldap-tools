# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Thin ldap3 wrapper. All LDAP access in smbldap-tools goes through here,
so the backend could be swapped without touching command logic.

Callers only see LdapClient, Session, Entry and LdapError; nothing outside
this module imports ldap3.
"""
from __future__ import annotations

import logging
import ssl
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ldap3 import (ALL, AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND, BASE, LEVEL,
                   MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, SUBTREE, Connection, Server,
                   Tls)
from ldap3.core.exceptions import LDAPException
from ldap3.utils.dn import parse_dn, to_dn

from .config import Config
from .config.secrets import SecretStr

log = logging.getLogger(__name__)

#: Base class of every error the LDAP backend raises; callers catch this
#: instead of importing the backend library themselves.
LdapError = LDAPException

_VERIFY_MAP = {
    "none": ssl.CERT_NONE,
    "optional": ssl.CERT_OPTIONAL,
    "require": ssl.CERT_REQUIRED,
}
_SCOPE_MAP = {"base": BASE, "one": LEVEL, "sub": SUBTREE}

# LDAP result codes (RFC 4511) that callers care about.
RC_SUCCESS = 0
RC_SIZE_LIMIT_EXCEEDED = 4
RC_NO_SUCH_ATTRIBUTE = 16
RC_NO_SUCH_OBJECT = 32
RC_ATTRIBUTE_OR_VALUE_EXISTS = 20

PAGE_SIZE = 500

#: LDAP_SERVER_PERMISSIVE_MODIFY_OID (OpenLDAP, Active Directory)
PERMISSIVE_MODIFY_OID = "1.2.840.113556.1.4.1413"

_MODIFY_OPS = {"add": MODIFY_ADD, "delete": MODIFY_DELETE, "replace": MODIFY_REPLACE}

#: One attribute change: (operation, attribute, values); operation is
#: "add", "delete" or "replace". Delete with no values removes the attribute.
Change = tuple[str, str, list[str]]
CONNECT_TIMEOUT = 60  # seconds, as in the Perl version


def server_uri(value: str, port: str = "", ldaps: bool = False) -> str:
    """Normalise masterLDAP/slaveLDAP. A full URI is used as given; a bare
    host (legacy configs) becomes ldap[s]://host[:port] like the Perl code."""
    if "://" in value:
        return value
    return f"{'ldaps' if ldaps else 'ldap'}://{value}" + (f":{port}" if port else "")


def parse_uri(uri: str) -> tuple[str, str, int | None]:
    """'ldap://host:389/' -> ('ldap', 'host', 389). The path (always '/' in
    practice) is ignored; ldap3 would otherwise read '389/' as the port."""
    parts = urlsplit(uri)
    scheme = parts.scheme.lower()
    if scheme not in ("ldap", "ldaps") or not parts.hostname:
        raise LdapError(f"unsupported LDAP server URI: {uri!r}")
    try:
        port = parts.port
    except ValueError as exc:
        raise LdapError(f"invalid port in LDAP server URI {uri!r}") from exc
    return scheme, parts.hostname, port


@dataclass(frozen=True)
class Entry:
    """A directory entry. Values are decoded as UTF-8; bytes that are not
    valid UTF-8 survive as surrogate escapes (they fail str.isprintable())."""
    dn: str
    attrs: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def values(self, name: str) -> tuple[str, ...]:
        """All values of an attribute, matching the name case-insensitively."""
        lname = name.lower()
        for key, vals in self.attrs.items():
            if key.lower() == lname:
                return vals
        return ()

    def get(self, name: str) -> str | None:
        vals = self.values(name)
        return vals[0] if vals else None

    def has_object_class(self, name: str) -> bool:
        return name.lower() in {v.lower() for v in self.values("objectClass")}


def split_dn(dn: str) -> list[tuple[str, str]]:
    """'ou=Users,dc=x' -> [('ou', 'Users'), ('dc', 'x')]. Values stay
    escaped (see models.unescape_rdn_value). ValueError for a bad DN."""
    try:
        return [(attr, value) for attr, value, _ in parse_dn(dn)]
    except LDAPException as exc:
        raise ValueError(f"invalid DN {dn!r}: {exc}") from exc


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="surrogateescape")


class Session:
    """One bound connection. Use as a context manager to unbind on exit."""

    def __init__(self, conn: Connection, default_scope: str = "sub"):
        self.conn = conn
        self.default_scope = default_scope

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        try:
            self.conn.unbind()
        except LDAPException:  # pragma: no cover - best effort on shutdown
            pass

    def _fail(self, what: str) -> LdapError:
        r = self.conn.result or {}
        detail = r.get("description") or "error"
        if r.get("message"):
            detail += f" ({r['message']})"
        exc = LdapError(f"{what}: {detail}")
        exc.result = r.get("result")   # LDAP result code, e.g. RC_NO_SUCH_ATTRIBUTE
        return exc

    def search(self, base: str, filter: str, scope: str | None = None,
               attrs: list[str] | None = None, missing_ok: bool = False) -> list[Entry]:
        """Paged search. scope is base|one|sub (default: the configured scope);
        attrs=None returns all user attributes. With missing_ok, a base DN
        that does not exist yields [] instead of an error."""
        response = self.conn.extend.standard.paged_search(
            search_base=base, search_filter=filter,
            search_scope=_SCOPE_MAP[scope or self.default_scope],
            attributes=attrs or ["*"], paged_size=PAGE_SIZE, generator=False)
        rc = (self.conn.result or {}).get("result", RC_SUCCESS)
        if rc == RC_NO_SUCH_OBJECT and missing_ok:
            return []
        if rc == RC_SIZE_LIMIT_EXCEEDED:
            log.warning("size limit exceeded searching %s; results are incomplete", base)
        elif rc != RC_SUCCESS:
            raise self._fail(f"search {filter} under {base}")
        return [
            Entry(item["dn"], {k: tuple(_decode(v) for v in vals)
                               for k, vals in item["raw_attributes"].items()})
            for item in (response or []) if item.get("type") == "searchResEntry"
        ]

    def swap_value(self, dn: str, attr: str, old: str, new: str) -> bool:
        """Atomically replace one value (delete old + add new in one modify).

        Returns False if the old value was no longer there, i.e. somebody
        else changed it first; the caller should re-read and retry.
        """
        ok = self.conn.modify(dn, {attr: [(MODIFY_DELETE, [old]), (MODIFY_ADD, [new])]})
        if ok:
            return True
        rc = (self.conn.result or {}).get("result")
        if rc in (RC_NO_SUCH_ATTRIBUTE, RC_ATTRIBUTE_OR_VALUE_EXISTS):
            return False
        raise self._fail(f"modify {attr} of {dn}")


    def exists(self, dn: str) -> bool:
        return bool(self.search(dn, "(objectClass=*)", scope="base", attrs=["1.1"],
                                missing_ok=True))

    def is_single_valued(self, attr: str) -> bool | None:
        """SINGLE-VALUE flag of `attr` from the server schema; None if the
        schema is not available (e.g. not read, or a mock server)."""
        schema = getattr(self.conn.server, "schema", None)
        types = getattr(schema, "attribute_types", None) if schema else None
        if not types:
            return None
        definition = types.get(attr)
        return bool(definition.single_value) if definition is not None else None

    # ------------------------------------------------------------- writes

    def add(self, dn: str, attrs: dict[str, list[str] | str]) -> None:
        if not self.conn.add(dn, attributes=attrs):
            raise self._fail(f"add {dn}")

    def delete(self, dn: str) -> None:
        if not self.conn.delete(dn):
            raise self._fail(f"delete {dn}")

    def modify(self, dn: str, changes: list[Change], permissive: bool = False) -> None:
        """Apply all changes in one (atomic) modify operation. permissive
        sends the (non-critical) permissive-modify control: adding a value
        that exists is then not an error (OpenLDAP still rejects deleting
        a value that is not there)."""
        if not changes:
            return
        spec: dict[str, list] = {}
        for op, attr, values in changes:
            spec.setdefault(attr, []).append((_MODIFY_OPS[op], list(values)))
        controls = [(PERMISSIVE_MODIFY_OID, False, None)] if permissive else None
        if not self.conn.modify(dn, spec, controls=controls):
            raise self._fail(f"modify {dn}")

    def password_exop(self, dn: str, new: str, old: str | None = None) -> None:
        """RFC 3062 Password Modify: the server hashes and stores the password."""
        ok = self.conn.extend.standard.modify_password(user=dn, old_password=old,
                                                       new_password=new)
        if not ok:
            raise self._fail(f"password modify for {dn}")

    def move(self, dn: str, new_parent: str) -> str:
        """Move an entry under another parent, keeping its RDN; returns the new DN.
        (Kept separate from rename(): ldap3's mock ignores a new RDN when a
        new superior is given, and two steps work on every server.)"""
        rdn = to_dn(dn)[0]
        if not self.conn.modify_dn(dn, rdn, delete_old_dn=True, new_superior=new_parent):
            raise self._fail(f"move {dn} to {new_parent}")
        return f"{rdn},{new_parent}"

    def rename(self, dn: str, new_rdn: str) -> str:
        """Change the RDN, keeping the parent; returns the new DN."""
        if not self.conn.modify_dn(dn, new_rdn, delete_old_dn=True):
            raise self._fail(f"rename {dn} to {new_rdn}")
        return ",".join([new_rdn] + to_dn(dn)[1:])


class LdapClient:
    def __init__(self, config: Config):
        self._cfg = config.values
        self._creds = config.bind

    @property
    def master_uri(self) -> str:
        return server_uri(self._cfg.masterLDAP, self._cfg.masterPort, self._cfg.ldapSSL == "1")

    @property
    def slave_uri(self) -> str:
        return server_uri(self._cfg.slaveLDAP, self._cfg.slavePort, self._cfg.ldapSSL == "1")

    def _uses_starttls(self, scheme: str) -> bool:
        return self._cfg.ldapTLS == "1" and scheme == "ldap"

    def _tls(self) -> Tls:
        return Tls(
            ca_certs_file=self._cfg.cafile or None,
            local_certificate_file=self._cfg.clientcert or None,
            local_private_key_file=self._cfg.clientkey or None,
            validate=_VERIFY_MAP[self._cfg.verify],
        )

    def _server(self, uri: str) -> Server:
        scheme, host, port = parse_uri(uri)
        use_ssl = scheme == "ldaps"
        tls = self._tls() if (use_ssl or self._uses_starttls(scheme)) else None
        return Server(host, port=port, use_ssl=use_ssl, tls=tls, get_info=ALL,
                      connect_timeout=CONNECT_TIMEOUT)

    def _connect(self, uri: str, dn: str, pw: SecretStr) -> Session:
        # STARTTLS must happen before the bind, or credentials go out in clear.
        starttls = self._uses_starttls(parse_uri(uri)[0])
        # auto_referrals off: AD answers domain-wide searches with referrals to
        # other naming contexts, which must not be followed (with our creds)
        conn = Connection(self._server(uri), user=dn, password=pw.reveal(),
                          auto_bind=AUTO_BIND_TLS_BEFORE_BIND if starttls else AUTO_BIND_NO_TLS,
                          auto_referrals=False)
        return Session(conn, self._cfg.scope)

    def connect_anonymous(self) -> Session:
        """Anonymous bind on the slave (used to find a user's own DN)."""
        conn = Connection(self._server(self.slave_uri), auto_referrals=False, auto_bind=(
            AUTO_BIND_TLS_BEFORE_BIND if self._uses_starttls(parse_uri(self.slave_uri)[0])
            else AUTO_BIND_NO_TLS))
        return Session(conn, self._cfg.scope)

    def connect_as(self, dn: str, password: str, master: bool = True) -> Session:
        """Bind as an arbitrary DN (e.g. a user changing their own password)."""
        uri = self.master_uri if master else self.slave_uri
        return self._connect(uri, dn, SecretStr(password))

    def connect_master(self) -> Session:  # write operations
        return self._connect(self.master_uri, self._creds.master_dn, self._creds.master_pw)

    def connect_slave(self) -> Session:   # read operations
        """Connect to the slave; if that fails and the master is a different
        server, warn and fall back to the master (with the slave credentials),
        as the Perl connect_ldap_slave did."""
        try:
            return self._connect(self.slave_uri, self._creds.slave_dn, self._creds.slave_pw)
        except LdapError as exc:
            if self.slave_uri == self.master_uri:
                raise
            log.warning("cannot use LDAP slave %s (%s); trying the master %s",
                        self.slave_uri, exc, self.master_uri)
            return self._connect(self.master_uri, self._creds.slave_dn, self._creds.slave_pw)
