# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Self-service account information (smbldap-userinfo, like chfn/chsh).

gecos holds "full name,room,work phone,home phone,other"; the same values
go to cn/sn/givenName, roomNumber, telephoneNumber and homePhone on
inetOrgPerson accounts.

Unlike the Perl script, attributes are only written when their value
changes. Perl rebuilt cn/sn/givenName from the gecos name on every run,
so changing just a phone number on an account created with the default
gecos "System User" renamed the person to "System User".
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from .ldap_client import Change, Entry

FIELDS = ("name", "office", "wphone", "hphone", "other")
LABELS = {"shell": "User Shell", "name": "Full Name", "office": "Room Number",
          "wphone": "Work Phone", "hphone": "Home Phone", "other": "Other"}
ATTR_BY_FIELD = {"office": "roomNumber", "wphone": "telephoneNumber", "hphone": "homePhone"}
#: Active Directory: the "Office" field of a user is physicalDeliveryOfficeName
AD_ATTR_BY_FIELD = {**ATTR_BY_FIELD, "office": "physicalDeliveryOfficeName"}


def split_gecos(gecos: str | None) -> dict[str, str]:
    """'Name,room,work,home,other...' -> dict; anything after the fourth
    comma belongs to "other" (Perl dropped it)."""
    parts = (gecos or "").split(",", 4)
    parts += [""] * (5 - len(parts))
    return dict(zip(FIELDS, parts))


def current_values(entry: Entry) -> dict[str, str]:
    values = split_gecos(entry.get("gecos"))
    values["shell"] = entry.get("loginShell") or ""
    return values


def allowed_shells(path: str = "/etc/shells") -> list[str] | None:
    """Shells a normal user may choose (None if the file does not exist)."""
    try:
        with open(path, encoding="utf-8") as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return None


@dataclass
class InfoUpdate:
    changes: list[Change]
    gecos: str
    values: dict[str, str]


def check_value(field: str, value: str) -> None:
    if field not in ("other", "shell") and "," in value:
        raise ValueError(f"a comma cannot be used in the {LABELS[field]}")
    if any(ord(c) < 32 for c in value):
        raise ValueError(f"control characters are not allowed in the {LABELS[field]}")


def check_shell(shell: str, as_admin: bool, shells: list[str] | None) -> None:
    """Root may set any absolute path; a normal user only a shell listed in
    /etc/shells (as chsh does). Perl only had a TODO here and silently
    replaced bad values by the old shell or /bin/sh."""
    if not os.path.isabs(shell):
        raise ValueError(f"the shell must be an absolute path, got {shell!r}")
    if not as_admin and shells is not None and shell not in shells:
        raise ValueError(f"{shell} is not listed in /etc/shells")


def plan_update(entry: Entry, user: str, new: dict[str, str], ad: bool = False) -> InfoUpdate:
    """Changes for the new field values (fields missing from `new` keep
    their current value; "" clears a field). ad: an Active Directory user
    (the full name goes to displayName, cn being the RDN)."""
    old = current_values(entry)
    values = {k: new.get(k, old[k]) for k in ("shell",) + FIELDS}
    for field, value in values.items():
        check_value(field, value)
    if not values["name"]:
        values["name"] = user
    gecos = ",".join(values[f] for f in FIELDS).rstrip(",")

    changes: list[Change] = []

    def setter(attr: str, value: str) -> None:
        if value:
            if entry.values(attr) != (value,):
                changes.append(("replace", attr, [value]))
        elif entry.values(attr):
            changes.append(("delete", attr, []))

    if gecos != (entry.get("gecos") or ""):
        changes.append(("replace", "gecos", [gecos]))
    setter("loginShell", values["shell"])
    person = ad or entry.has_object_class("inetOrgPerson")
    if values["name"] != old["name"]:
        changes.append(("replace", "displayName" if ad else "cn", [values["name"]]))
        if person:
            words = values["name"].split()
            setter("sn", words[-1] if words else user)
            setter("givenName", " ".join(words[:-1]))
    if person:
        # given fields are applied even if gecos already had that value,
        # since the attribute may differ (setter skips equal values)
        for field, attr in (AD_ATTR_BY_FIELD if ad else ATTR_BY_FIELD).items():
            if field in new or values[field] != old[field]:
                setter(attr, values[field])
    return InfoUpdate(changes, gecos, values)


def format_info(entry: Entry, local_date, local_datetime) -> list[str]:
    """`user info -l` output (Perl labels and order)."""
    rows = [
        ("cn", "Full Name"), ("sn", "Family Name"), ("givenName", "First Name"),
        ("loginShell", "User Shell"), ("roomNumber", "Room Number"),
        ("telephoneNumber", "Work Phone"), ("homePhone", "Home Phone"), ("other", "Other"),
        ("shadowMax", "Maximum number of days between Shadow password change"),
        ("shadowMin", "Minimum number of days between Shadow password change"),
        ("shadowWarning", "Shadow Warning"), ("shadowInactive", "Shadow  Inactive"),
        ("shadowExpire", "Shadow Expires"), ("shadowLastChange", "Shadow Last Change"),
        ("userPassword", "Shadow Account Satus"),
        ("sambaPwdLastSet", "Samba Password Last Set"),
        ("sambaPwdMustChange", "Samba Password Must Change"),
        ("sambaAcctFlags", "Samba Flags"),
    ]
    lines = []
    for attr, label in rows:
        value = entry.get(attr)
        if attr == "other":
            value = split_gecos(entry.get("gecos"))["other"] or None
        elif attr in ("shadowExpire", "shadowLastChange") and value is not None:
            value = local_date(value)
        elif attr == "userPassword":
            value = "unknown" if not value else "lock" if "!" in value else "unlock"
        elif attr in ("sambaPwdLastSet", "sambaPwdMustChange") and value not in (None, "0"):
            value = local_datetime(value)
        lines.append(f"{label}: {value if value is not None else '-'}")
    return lines
