# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""smbldap migrate ... against a real OpenLDAP server: the server checks
the schema of the entries the migration builds, and binds check the
imported crypt hashes."""
import pytest

from slapd_helpers import AD, BIS, DOMAIN_SID, SUFFIX, can_bind, directory
from smbldap_tools import samba
from smbldap_tools.cli import main

pytestmark = pytest.mark.skipif(AD, reason="slapd tests (the AD server has test_ad.py)")

NL = chr(10)
CR = chr(13)
USERS = f"ou=Users,{SUFFIX}"
#: crypt("S3cret pw", "$6$migrate1$") (computed once with glibc)
SHA512_CRYPT = ("$6$migrate1$L6h7YXoQDiNaFNFl3d9oyvqcBJaN7SlFEsDtP6381yY."
                "EmxEYjBw3RVkFtgjd2d0aEm3TZ6IeypU9eon93MoN1")


def run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def write(tmp_path, name, *lines):
    path = tmp_path / name
    path.write_text(NL.join(lines) + NL)
    return str(path)


def lookup(kind, name):
    d = directory()
    try:
        return d.user(name) if kind == "user" else d.group(name)
    finally:
        d.session.close()


def test_unix_accounts_and_groups(populated, tmp_path, capsys):
    passwd = write(tmp_path, "passwd", "carol:x:1500:513:Carol Smith:/home/carol:/bin/sh")
    shadow = write(tmp_path, "shadow", f"carol:{SHA512_CRYPT}:19000:0:99999:7:::",
                   "dave:!:19000:0:99999:7:::")
    rc, _, err = run(capsys, "migrate", "unix-accounts", "-a", "-P", passwd, "-S", shadow)
    assert rc == 0, err
    carol = lookup("user", "carol")
    # populate makes a domain with sambaNextRid: RIDs are allocated, not 2*uid+1000
    assert carol.get("sambaSID") == f"{DOMAIN_SID}-1001"
    assert can_bind(carol.dn, "S3cret pw") and not can_bind(carol.dn, "wrong")
    # shadow-only entries are account + shadowAccount (not posixAccount)
    assert run(capsys, "migrate", "unix-accounts", "-S", shadow)[0] == 0

    group = write(tmp_path, "group", "devs:x:2000:carol,dave")
    rc, _, err = run(capsys, "migrate", "unix-groups", "-a", "-G", group)
    assert rc == 0, err
    devs = lookup("group", "devs")
    # dave is only an `account` (shadow) entry: no posixAccount DN for 2307bis
    assert directory().member_names(devs) == (["carol"] if BIS else ["carol", "dave"])
    assert devs.has_object_class("groupOfNames") == BIS
    assert devs.get("sambaSID") == f"{DOMAIN_SID}-1002"
    assert devs.get("sambaGroupType") == "2"


def test_delete_class_changes_the_structural_class(populated, tmp_path, capsys):
    shadow = write(tmp_path, "shadow", "frank:!:19000:0:99999:7:::")
    assert run(capsys, "migrate", "unix-accounts", "-S", shadow)[0] == 0
    passwd = write(tmp_path, "passwd", "frank:x:1502:513:Frank F:/home/frank:/bin/sh")
    # account -> inetOrgPerson needs a new entry: without -d the server refuses
    assert run(capsys, "migrate", "unix-accounts", "-P", passwd)[0] == 1
    rc, _, err = run(capsys, "migrate", "unix-accounts", "-d", "account", "-P", passwd)
    assert rc == 0, err
    frank = lookup("user", "frank")
    assert frank.has_object_class("inetOrgPerson") and frank.get("shadowMax") == "99999"


def test_pwdump(populated, tmp_path, capsys):
    nt = samba.nt_hash("S3cret pw")
    dump = write(tmp_path, "pwdump", f"carol:1105:{'0' * 32}:{nt}:Carol:::",
                 f"ws02$:1107:{'0' * 32}:{nt}:::")
    rc, _, err = run(capsys, "migrate", "pwdump-accounts", dump)
    assert rc == 0, err
    assert lookup("user", "carol").get("sambaNTPassword") == nt
    assert lookup("user", "ws02$") is not None

    groups = tmp_path / "groups.txt"
    groups.write_text(CR + NL.join(["Group name     Print Operators", "Comment", "Members",
                                    "-" * 79, "carol                    root",
                                    "The command completed successfully."]))
    rc, _, err = run(capsys, "migrate", "pwdump-groups", str(groups))
    assert rc == 0, err
    assert sorted(directory().member_names(lookup("group", "Print Operators"))) == \
        ["carol", "root"]
