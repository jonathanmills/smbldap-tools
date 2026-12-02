#!/usr/bin/env python3
# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.
"""tools/ad_probe.py: find out how an Active Directory looks to smbldap-tools.

Collects what an `ldapSchema="ad"` mode needs to know (schema of the POSIX
classes and attributes, IDMU uid/gid counters, how POSIX data is stored,
LDAP behaviour) into a JSON report, REDACTED by default (domain, hosts,
OUs, bind DN replaced; no user or group names or values are written).
Review the report before sharing it.

READ-ONLY unless --write-tests is given. The write tests create a test
user and test groups in the OU given with --test-ou (needs rights to
create, modify and delete objects there), exercise the operations the
tools would use, and always delete what they created.

Requirements: Python 3.6+ and ldap3 (pip install ldap3), e.g.
    python3 -m venv /tmp/adprobe && /tmp/adprobe/bin/pip install ldap3

Examples (read-only over LDAPS; then the write tests over StartTLS):
    python3 ad_probe.py --host dc1.corp.example --ssl --cafile ca.pem
        --bind-dn "CN=svc-ldap,OU=Service,DC=corp,DC=example"
    python3 ad_probe.py --host dc1.corp.example --starttls --cafile ca.pem
        --bind-dn "admin@corp.example" --write-tests
        --test-ou "OU=smbldap-test,DC=corp,DC=example"
(each command on one line)

The password is asked for (or taken from AD_PROBE_PASSWORD).
"""
import argparse
import getpass
import json
import os
import random
import re
import secrets
import ssl
import sys
import time

try:
    from ldap3 import (BASE, LEVEL, MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, NONE, SUBTREE,
                       Connection, Server, Tls)
except ImportError:
    print("ad_probe.py needs ldap3: pip install ldap3", file=sys.stderr)
    sys.exit(2)

NL = chr(10)
BS = chr(92)
PERMISSIVE_MODIFY = "1.2.840.113556.1.4.1413"
PAGED_RESULTS = "1.2.840.113556.1.4.319"

CAPABILITIES = {
    "1.2.840.113556.1.4.800": "Active Directory",
    "1.2.840.113556.1.4.1670": "AD Windows 2003+",
    "1.2.840.113556.1.4.1791": "LDAP integration (signing/sealing)",
    "1.2.840.113556.1.4.1935": "AD Windows 2008+",
    "1.2.840.113556.1.4.2080": "AD Windows 2008 R2+",
    "1.2.840.113556.1.4.2237": "AD Windows 2012+",
    "1.2.840.113556.1.4.1851": "AD LDS (ADAM)",
}

CLASSES = ["user", "group", "person", "computer", "posixAccount", "posixGroup",
           "shadowAccount", "groupOfNames", "inetOrgPerson", "msSFU30DomainInfo"]

ATTRIBUTES = ["uid", "uidNumber", "gidNumber", "unixHomeDirectory", "homeDirectory",
              "loginShell", "gecos", "memberUid", "unixUserPassword", "userPassword",
              "shadowLastChange", "shadowExpire", "msSFU30Name", "msSFU30NisDomain",
              "msSFU30MaxUidNumber", "msSFU30MaxGidNumber", "msSFU30PosixMember",
              "sAMAccountName", "userPrincipalName", "member", "memberOf",
              "primaryGroupID", "userAccountControl", "accountExpires", "pwdLastSet",
              "groupType", "unicodePwd"]

USERS = "(&(objectCategory=person)(objectClass=user))"
GROUPS = "(objectClass=group)"


# ------------------------------------------------------------------ helpers

def values(item, name):
    """Decoded values of an attribute in an ldap3 response item (any case)."""
    for key, raw in (item.get("raw_attributes") or {}).items():
        if key.lower() == name.lower():
            return [v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
                    for v in raw]
    return []


def first(item, name, default=None):
    vals = values(item, name)
    return vals[0] if vals else default


def result_of(conn):
    r = conn.result or {}
    return {"result": r.get("result"), "description": r.get("description"),
            "message": (r.get("message") or "").strip()}


def connect(args, user, password):
    tls = None
    if args.ssl or args.starttls:
        tls = Tls(validate=ssl.CERT_NONE if args.insecure else ssl.CERT_REQUIRED,
                  ca_certs_file=args.cafile or None)
    port = args.port or (636 if args.ssl else 389)
    # no client-side schema: the server decides what is valid
    server = Server(args.host, port=port, use_ssl=args.ssl, tls=tls, connect_timeout=15,
                    get_info=NONE)
    conn = Connection(server, user=user, password=password, auto_referrals=False,
                      raise_exceptions=False, receive_timeout=120, check_names=False)
    try:
        conn.open()   # returns nothing useful; check conn.closed
    except Exception as exc:  # noqa: BLE001 - report any socket/TLS problem
        raise SystemExit(f"cannot connect to {args.host}:{port}: {type(exc).__name__}: {exc}")
    if conn.closed:
        raise SystemExit(f"cannot connect to {args.host}:{port}: {conn.result}")
    try:
        if args.starttls and not conn.start_tls():
            raise SystemExit(f"StartTLS failed: {conn.result}")
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"StartTLS failed: {type(exc).__name__}: {exc}")
    return conn


def search_one(conn, base, flt="(objectClass=*)", attrs=None, scope=BASE):
    conn.search(base, flt, scope, attributes=attrs or ["*"])
    items = [r for r in (conn.response or []) if r.get("type") == "searchResEntry"]
    return items[0] if items else None


def paged(conn, base, flt, attrs, page=500):
    """All entries (and the number of referrals) of a paged subtree search."""
    entries, refs = [], 0
    for item in conn.extend.standard.paged_search(base, flt, SUBTREE, attributes=attrs,
                                                  paged_size=page, generator=True):
        if item.get("type") == "searchResEntry":
            entries.append(item)
        elif item.get("type") == "searchResRef":
            refs += 1
    return entries, refs, result_of(conn)


# ------------------------------------------------------------- read-only

def probe_rootdse(conn, report):
    attrs = ["defaultNamingContext", "schemaNamingContext", "configurationNamingContext",
             "rootDomainNamingContext", "dnsHostName", "serverName", "domainFunctionality",
             "forestFunctionality", "domainControllerFunctionality", "supportedCapabilities",
             "supportedControl", "supportedLDAPVersion", "supportedSASLMechanisms",
             "isGlobalCatalogReady", "vendorName", "vendorVersion"]
    item = search_one(conn, "", attrs=attrs) or {}
    dse = {a: values(item, a) for a in attrs}
    report["rootdse"] = {
        "domainFunctionality": first(item, "domainFunctionality"),
        "forestFunctionality": first(item, "forestFunctionality"),
        "domainControllerFunctionality": first(item, "domainControllerFunctionality"),
        "capabilities": [CAPABILITIES.get(c, c) for c in dse["supportedCapabilities"]],
        "permissive_modify_supported": PERMISSIVE_MODIFY in dse["supportedControl"],
        "paged_results_supported": PAGED_RESULTS in dse["supportedControl"],
        "supportedLDAPVersion": dse["supportedLDAPVersion"],
        "supportedSASLMechanisms": dse["supportedSASLMechanisms"],
        "isGlobalCatalogReady": first(item, "isGlobalCatalogReady"),
        "vendor": first(item, "vendorName"), "vendorVersion": first(item, "vendorVersion"),
    }
    return dse


def probe_schema(conn, schema_nc, report):
    cls_attrs = ["lDAPDisplayName", "objectClassCategory", "subClassOf", "auxiliaryClass",
                 "systemAuxiliaryClass", "mustContain", "systemMustContain", "mayContain",
                 "systemMayContain"]
    flt = "(&(objectClass=classSchema)(|" + "".join(
        f"(lDAPDisplayName={c})" for c in CLASSES) + "))"
    conn.search(schema_nc, flt, LEVEL, attributes=cls_attrs)
    kinds = {"0": "88-class", "1": "structural", "2": "abstract", "3": "auxiliary"}
    classes = {}
    for item in conn.response or []:
        if item.get("type") != "searchResEntry":
            continue
        name = first(item, "lDAPDisplayName")
        info = {a: sorted(values(item, a)) for a in cls_attrs[2:]}
        info["kind"] = kinds.get(first(item, "objectClassCategory"),
                                 first(item, "objectClassCategory"))
        classes[name] = info
    report["schema_classes"] = {c: classes.get(c, "NOT IN SCHEMA") for c in CLASSES}

    at_attrs = ["lDAPDisplayName", "attributeID", "attributeSyntax", "oMSyntax",
                "isSingleValued", "rangeLower", "rangeUpper", "searchFlags", "linkID",
                "systemOnly"]
    flt = "(&(objectClass=attributeSchema)(|" + "".join(
        f"(lDAPDisplayName={a})" for a in ATTRIBUTES) + "))"
    conn.search(schema_nc, flt, LEVEL, attributes=at_attrs)
    attributes = {}
    for item in conn.response or []:
        if item.get("type") != "searchResEntry":
            continue
        info = {a: first(item, a) for a in at_attrs[1:]}
        flags = int(info.get("searchFlags") or 0)
        info["indexed"] = bool(flags & 1)
        attributes[first(item, "lDAPDisplayName")] = info
    report["schema_attributes"] = {a: attributes.get(a, "NOT IN SCHEMA") for a in ATTRIBUTES}


def probe_limits(conn, config_nc, report):
    base = ("CN=Default Query Policy,CN=Query-Policies,CN=Directory Service,"
            f"CN=Windows NT,CN=Services,{config_nc}")
    item = search_one(conn, base, attrs=["lDAPAdminLimits"])
    limits = values(item, "lDAPAdminLimits") if item else []
    report["query_policy"] = sorted(v for v in limits if v.split("=")[0] in (
        "MaxPageSize", "MaxResultSetSize", "MaxValRange", "MaxQueryDuration"))


def probe_idmu(conn, domain_nc, report):
    base = f"CN=ypservers,CN=ypServ30,CN=RpcServices,CN=System,{domain_nc}"
    conn.search(base, "(objectClass=*)", LEVEL,
                attributes=["objectClass", "msSFU30MaxUidNumber", "msSFU30MaxGidNumber",
                            "msSFU30Domains", "cn"])
    rc = result_of(conn)
    domains = []
    for item in conn.response or []:
        if item.get("type") == "searchResEntry":
            domains.append({
                "objectClass": values(item, "objectClass"),
                "msSFU30MaxUidNumber": first(item, "msSFU30MaxUidNumber"),
                "msSFU30MaxGidNumber": first(item, "msSFU30MaxGidNumber"),
            })
    report["idmu"] = {"container_search": rc, "nis_domains": domains}


def _numbers(entries, attr):
    nums = []
    for e in entries:
        v = first(e, attr)
        if v is not None and v.lstrip("-").isdigit():
            nums.append(int(v))
    dup = len(nums) - len(set(nums))
    return {"count": len(nums), "min": min(nums) if nums else None,
            "max": max(nums) if nums else None, "duplicates": dup}


def probe_data(conn, domain_nc, report, samples):
    data = {}
    users, refs, rc = paged(conn, domain_nc, USERS,
                            ["uidNumber", "gidNumber", "uid", "sAMAccountName",
                             "unixHomeDirectory", "homeDirectory", "loginShell", "gecos"])
    data["users_search"] = {"result": rc, "referrals_returned": refs}
    posix = [u for u in users if first(u, "uidNumber") is not None]
    data["users_total"] = len(users)
    data["users_with_uidNumber"] = len(posix)
    data["uidNumber"] = _numbers(posix, "uidNumber")
    data["posix_users_gidNumber"] = _numbers(posix, "gidNumber")
    data["posix_users_with"] = {a: sum(1 for u in posix if first(u, a) is not None)
                                for a in ("uid", "unixHomeDirectory", "homeDirectory",
                                          "loginShell", "gecos", "gidNumber")}
    data["posix_users_uid_equals_sAMAccountName"] = sum(
        1 for u in posix if first(u, "uid") is not None
        and first(u, "uid").lower() == (first(u, "sAMAccountName") or "").lower())
    homes = [first(u, "homeDirectory") or "" for u in posix]
    data["posix_users_homeDirectory_looks_windows"] = sum(
        1 for h in homes if h.startswith(BS * 2) or h[1:2] == ":")
    data["posix_users_homeDirectory_looks_unix"] = sum(1 for h in homes if h.startswith("/"))

    groups, _, _ = paged(conn, domain_nc, GROUPS,
                         ["gidNumber", "memberUid", "member", "groupType", "sAMAccountName"])
    pgroups = [g for g in groups if first(g, "gidNumber") is not None]
    data["groups_total"] = len(groups)
    data["groups_with_gidNumber"] = len(pgroups)
    data["gidNumber"] = _numbers(pgroups, "gidNumber")
    data["posix_groups_with_memberUid"] = sum(1 for g in pgroups if values(g, "memberUid"))
    data["posix_groups_with_member"] = sum(1 for g in pgroups if values(g, "member"))
    data["posix_groups_empty"] = sum(1 for g in pgroups
                                     if not values(g, "member") and not values(g, "memberUid"))
    data["posix_group_groupType_values"] = sorted({first(g, "groupType") for g in pgroups})

    for label, flt in (("objectClass=posixAccount", "(objectClass=posixAccount)"),
                       ("objectClass=posixGroup", "(objectClass=posixGroup)"),
                       ("objectClass=shadowAccount", "(objectClass=shadowAccount)"),
                       ("objectClass=groupOfNames", "(objectClass=groupOfNames)")):
        found, _, rc = paged(conn, domain_nc, flt, ["1.1"])
        data[f"entries_matching_{label}"] = len(found) if rc["result"] == 0 else rc
    report["data"] = data

    # attribute NAMES (no values) and objectClass of a few POSIX users/groups
    report["samples"] = {"users": [], "groups": []}
    for kind, base_filter in (("users", USERS + "(uidNumber=*)"),
                              ("groups", GROUPS + "(gidNumber=*)")):
        flt = f"(&{base_filter})"
        conn.search(domain_nc, flt, SUBTREE, attributes=["*"], size_limit=samples)
        for item in conn.response or []:
            if item.get("type") != "searchResEntry":
                continue
            names = sorted((item.get("raw_attributes") or {}).keys())
            report["samples"][kind].append({
                "objectClass": values(item, "objectClass"),
                "attribute_names": names,
                "member_count": len(values(item, "member")),
                "memberUid_count": len(values(item, "memberUid")),
            })


# ------------------------------------------------------------ write tests

class Steps:
    def __init__(self, report):
        self.list = report.setdefault("write_tests", [])

    def record(self, name, conn=None, ok=None, info=False, **extra):
        """info=True: a probe whose result is information, not pass/fail."""
        entry = {"step": name}
        if conn is not None:
            entry.update(result_of(conn))
            entry["ok"] = None if info else (entry["result"] == 0 if ok is None else ok)
        elif ok is not None:
            entry["ok"] = ok
        entry.update(extra)
        self.list.append(entry)
        mark = {True: "ok  ", False: "FAIL", None: "info"}[entry.get("ok")]
        print(f"  [{mark}] {name}" + (f" -> {entry.get('description')}"
                                       if entry.get("ok") is not True
                                       and entry.get("description") else ""))
        return entry.get("ok")


def free_number(conn, domain_nc, attr):
    for _ in range(50):
        n = 2147480000 + random.randint(0, 3000)
        conn.search(domain_nc, f"({attr}={n})", SUBTREE, attributes=["1.1"])
        if not [r for r in conn.response or [] if r.get("type") == "searchResEntry"]:
            return n
    raise SystemExit(f"no free test {attr} found")


def strong_password():
    return secrets.token_urlsafe(18) + "aA1!"


def run_write_tests(conn, args, domain_nc, report):
    s = Steps(report)
    tag = secrets.token_hex(3)
    sam = f"sp-probe-{tag}"          # <= 20 characters
    user_dn = f"CN={sam},{args.test_ou}"
    user_dn2 = f"CN={sam}-renamed,{args.test_ou}"
    grp = f"sp-pgrp-{tag}"
    grp_dn = f"CN={grp},{args.test_ou}"
    grp2_dn = f"CN=sp-pgrp2-{tag},{args.test_ou}"
    uid = free_number(conn, domain_nc, "uidNumber")
    gid = free_number(conn, domain_nc, "gidNumber")
    password = strong_password()
    encrypted = bool(args.ssl or args.starttls)
    report["write_test_connection_encrypted"] = encrypted
    created = []
    print("write tests:")
    try:
        # users: AD attributes + RFC 2307 attributes, no POSIX object class
        conn.add(user_dn, ["top", "person", "organizationalPerson", "user"], {
            "sAMAccountName": sam, "userPrincipalName": f"{sam}@probe.invalid",
            "userAccountControl": "514", "uidNumber": str(uid), "gidNumber": str(gid),
            "unixHomeDirectory": f"/home/{sam}", "loginShell": "/bin/bash",
            "gecos": "smbldap probe"})
        if s.record("create user with Unix attributes, no posixAccount class", conn):
            created.append(user_dn)
        item = search_one(conn, user_dn, attrs=["objectClass", "uidNumber", "uid"])
        s.record("user objectClass values after create", ok=None,
                 objectClass=values(item, "objectClass") if item else None,
                 uid_attribute_set=bool(item and values(item, "uid")))
        conn.search(domain_nc, f"(&(objectClass=posixAccount)(sAMAccountName={sam}))",
                    SUBTREE, attributes=["1.1"])
        s.record("(objectClass=posixAccount) finds the new user", ok=None,
                 found=any(r.get("type") == "searchResEntry" for r in conn.response or []))
        conn.modify(user_dn, {"objectClass": [(MODIFY_ADD, ["posixAccount"])]})
        s.record("add objectClass posixAccount explicitly", conn)
        conn.search(domain_nc, f"(&(objectClass=posixAccount)(sAMAccountName={sam}))",
                    SUBTREE, attributes=["1.1"])
        s.record("(objectClass=posixAccount) finds it afterwards", ok=None,
                 found=any(r.get("type") == "searchResEntry" for r in conn.response or []))
        conn.modify(user_dn, {"uid": [(MODIFY_REPLACE, [sam])]})
        s.record("set uid = sAMAccountName", conn)

        # passwords
        pwd = ('"' + password + '"').encode("utf-16-le")
        conn.modify(user_dn, {"unicodePwd": [(MODIFY_REPLACE, [pwd])]})
        s.record(f"set unicodePwd (connection encrypted: {encrypted})", conn)
        conn.modify(user_dn, {"userAccountControl": [(MODIFY_REPLACE, ["512"])]})
        s.record("enable account (userAccountControl 512)", conn)
        try:
            uconn = connect(args, user_dn, password)
            ok = uconn.bind()
            s.record("simple bind as the new user (what SSSD does)", uconn, ok=ok)
            uconn.unbind()
        except SystemExit as exc:
            s.record("simple bind as the new user (what SSSD does)", ok=False, error=str(exc))
        conn.modify(user_dn, {"userPassword": [(MODIFY_REPLACE, ["{SSHA}probeprobeprobe"])]})
        s.record("write a hashed userPassword", conn)
        if conn.result.get("result") == 0:
            try:
                uconn = connect(args, user_dn, password)
                s.record("bind with the unicodePwd password after userPassword write",
                         uconn, ok=uconn.bind())
                uconn.unbind()
            except SystemExit as exc:
                s.record("bind after userPassword write", ok=False, error=str(exc))
            conn.modify(user_dn, {"userPassword": [(MODIFY_DELETE, [])]})

        # groups
        conn.add(grp_dn, ["top", "group"], {"sAMAccountName": grp, "gidNumber": str(gid),
                                            "groupType": "-2147483646"})
        if s.record("create EMPTY global security group with gidNumber", conn):
            created.append(grp_dn)
        conn.add(grp2_dn, ["top", "group"], {"gidNumber": str(gid + 1)})
        if s.record("create group WITHOUT sAMAccountName or groupType", conn):
            created.append(grp2_dn)
            item = search_one(conn, grp2_dn, attrs=["sAMAccountName", "groupType"])
            name = first(item, "sAMAccountName", "") if item else ""
            s.record("generated sAMAccountName / default groupType", ok=None,
                     sAMAccountName_pattern=re.sub("[0-9A-Za-z]", "x", name),
                     groupType=first(item, "groupType") if item else None)
        conn.modify(grp_dn, {"member": [(MODIFY_ADD, [user_dn])]})
        s.record("add member DN", conn)
        item = search_one(conn, user_dn, attrs=["memberOf"])
        s.record("memberOf computed on the user", ok=None,
                 memberOf_has_group=any(v.lower() == grp_dn.lower()
                                        for v in values(item, "memberOf")) if item else None)
        conn.modify(grp_dn, {"member": [(MODIFY_ADD, [user_dn])]})
        s.record("add the same member again (plain)", conn, info=True)
        conn.modify(grp_dn, {"member": [(MODIFY_ADD, [user_dn])]},
                    controls=[(PERMISSIVE_MODIFY, False, None)])
        s.record("add the same member again (permissive modify)", conn, info=True)
        absent = f"CN=sp-absent-{tag},{args.test_ou}"
        conn.modify(grp_dn, {"member": [(MODIFY_DELETE, [absent])]},
                    controls=[(PERMISSIVE_MODIFY, False, None)])
        s.record("delete an absent member value (permissive modify)", conn, info=True)
        conn.modify(grp_dn, {"memberUid": [(MODIFY_ADD, [sam])]})
        s.record("add memberUid to the group", conn)

        # renames
        conn.modify_dn(user_dn, f"CN={sam}-renamed")
        if s.record("rename the user's DN (CN)", conn):
            created = [user_dn2 if d == user_dn else d for d in created]
            item = search_one(conn, grp_dn, attrs=["member"])
            members = [v.lower() for v in values(item, "member")] if item else []
            s.record("group member DN after the rename", ok=None,
                     has_new_dn=user_dn2.lower() in members,
                     has_old_dn=user_dn.lower() in members)
        current = user_dn2 if user_dn2 in created else user_dn
        conn.modify(current, {"sAMAccountName": [(MODIFY_REPLACE, [sam + "r"])]})
        s.record("change sAMAccountName (login rename)", conn)

        # deleting the last member of a group
        conn.modify(grp_dn, {"memberUid": [(MODIFY_DELETE, [])]})
        conn.delete(current)
        if s.record("delete the user (the group's only member)", conn):
            created.remove(current)
            item = search_one(conn, grp_dn, attrs=["member"])
            s.record("group after its last member was deleted", ok=None,
                     group_exists=item is not None,
                     member_values_left=len(values(item, "member")) if item else None)
    finally:
        for dn in reversed(created):
            conn.delete(dn)
            s.record("cleanup: delete test object", conn)


# --------------------------------------------------------------- redaction

def redact(text, secrets_map):
    for real, fake in sorted(secrets_map.items(), key=lambda kv: -len(kv[0])):
        if real:
            text = re.sub(re.escape(real), fake, text, flags=re.IGNORECASE)
    return text


def redaction_map(args, dse, report):
    out = {}
    for key, fake in (("rootDomainNamingContext", "DC=example,DC=com"),
                      ("defaultNamingContext", "DC=example,DC=com")):
        for nc in dse.get(key, []):
            out[nc] = fake
            out[".".join(p.split("=", 1)[1] for p in nc.split(","))] = "example.com"
    for host in dse.get("dnsHostName", []) + [args.host]:
        out[host] = "dc.example.com"
    for name in dse.get("serverName", []):
        out[name.split(",CN=Sites", 1)[0]] = "CN=DC,CN=Servers,CN=SITE"
    if args.bind_dn:
        out[args.bind_dn] = "CN=probe-admin"
    if args.test_ou:
        out[args.test_ou.split(",DC=", 1)[0]] = "OU=probe-test"
    return out


# --------------------------------------------------------------------- main

def main():
    p = argparse.ArgumentParser(description=__doc__.split(NL + NL)[0])
    p.add_argument("--host", required=True, help="domain controller host name")
    p.add_argument("--port", type=int, help="default 636 with --ssl, else 389")
    tls = p.add_mutually_exclusive_group()
    tls.add_argument("--ssl", action="store_true", help="LDAPS")
    tls.add_argument("--starttls", action="store_true", help="StartTLS on port 389")
    p.add_argument("--cafile", help="CA certificate(s) to verify the DC's certificate")
    p.add_argument("--insecure", action="store_true", help="do not verify the certificate")
    p.add_argument("--bind-dn", required=True, help="DN or user@domain to bind as")
    p.add_argument("--samples", type=int, default=5,
                   help="POSIX users/groups whose attribute NAMES are listed (default 5)")
    p.add_argument("--write-tests", action="store_true",
                   help="also run the write tests (creates and deletes test objects)")
    p.add_argument("--test-ou", help="OU for the write tests (required with --write-tests)")
    p.add_argument("--yes", action="store_true", help="do not ask before the write tests")
    p.add_argument("--no-redact", action="store_true", help="keep real names in the report")
    p.add_argument("--output", default="ad-probe-report.json", help="report file")
    args = p.parse_args()
    if args.write_tests and not args.test_ou:
        p.error("--write-tests needs --test-ou")

    password = os.environ.get("AD_PROBE_PASSWORD") or getpass.getpass(
        f"password for {args.bind_dn}: ")
    conn = connect(args, args.bind_dn, password)
    if not conn.bind():
        raise SystemExit(f"bind failed: {result_of(conn)}")
    report = {"probe_version": 1, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "connection": {"ssl": args.ssl, "starttls": args.starttls,
                             "certificate_verified": bool((args.ssl or args.starttls)
                                                          and not args.insecure)},
              "python": sys.version.split()[0]}
    try:
        import ldap3
        report["ldap3"] = ldap3.__version__
    except AttributeError:
        pass

    print("reading RootDSE, schema, IDMU, data shape (read-only) ...")
    dse = probe_rootdse(conn, report)
    domain_nc = (dse.get("defaultNamingContext") or [""])[0]
    probe_schema(conn, (dse.get("schemaNamingContext") or [""])[0], report)
    probe_limits(conn, (dse.get("configurationNamingContext") or [""])[0], report)
    probe_idmu(conn, domain_nc, report)
    probe_data(conn, domain_nc, report, args.samples)

    if args.write_tests:
        print(f"write tests will create and delete test objects in: {args.test_ou}")
        if not args.yes and input("type 'yes' to continue: ").strip() != "yes":
            print("write tests skipped")
        else:
            run_write_tests(conn, args, domain_nc, report)
    conn.unbind()

    text = json.dumps(report, indent=2, sort_keys=True)
    if not args.no_redact:
        text = redact(text, redaction_map(args, dse, report))
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(text + NL)
    d = report["data"]
    print(f"users: {d['users_total']} ({d['users_with_uidNumber']} with uidNumber), "
          f"groups: {d['groups_total']} ({d['groups_with_gidNumber']} with gidNumber), "
          f"IDMU NIS domains: {len(report['idmu']['nis_domains'])}")
    print(f"report written to {args.output}"
          + ("" if args.no_redact else " (redacted; please review before sharing)"))


if __name__ == "__main__":
    main()
