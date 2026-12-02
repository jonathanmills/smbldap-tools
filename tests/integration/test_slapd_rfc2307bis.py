# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""groupSchema="rfc2307bis" against slapd with RFC 2307bis groups (posixGroup
auxiliary) and the memberof and refint overlays (run-slapd.sh with
LDAP_GROUP_SCHEMA=rfc2307bis): the server enforces groupOfNames' required
member, computes memberOf, and rewrites member DNs itself on renames and
deletes while the tools update the same groups."""
import pytest

from slapd_helpers import BIS, SUFFIX, admin_session, directory, write_config
from smbldap_tools.cli import main

pytestmark = pytest.mark.skipif(not BIS, reason="server is not RFC 2307bis "
                                "(make test-integration runs both)")

USERS = f"ou=Users,{SUFFIX}"
GROUPS = f"ou=Groups,{SUFFIX}"


def run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def group(name):
    d = directory()
    try:
        return d.group(name)
    finally:
        d.session.close()


def member_of(dn):
    """The memberOf values the server computed for an entry (operational)."""
    with admin_session() as s:
        return sorted(s.search(dn, "(objectClass=*)", scope="base",
                               attrs=["memberOf"])[0].values("memberOf"))


def test_server_rejects_plain_posix_groups(populated):
    from smbldap_tools.ldap_client import LdapError
    with admin_session() as s, pytest.raises(LdapError, match="(?i)structural"):
        s.add(f"cn=plain,{GROUPS}", {"objectClass": ["posixGroup"], "cn": "plain",
                                     "gidNumber": "4242"})


def test_populate_and_memberof(populated):
    admins = group("Domain Admins")
    assert admins.has_object_class("groupOfNames")
    assert admins.values("member") == (f"uid=root,{USERS}",)
    assert admins.values("memberUid") == ()
    assert group("Domain Guests").values("member") == (f"uid=nobody,{USERS}",)
    assert f"cn=Domain Admins,{GROUPS}" in member_of(f"uid=root,{USERS}")


def test_group_lifecycle(populated, capsys):
    rc, _, err = run(capsys, "group", "add", "devs")
    assert rc == 1 and "needs at least one member" in err      # our check, not the server's
    assert run(capsys, "user", "add", "gina")[0] == 0
    assert run(capsys, "group", "add", "-m", "gina", "devs")[0] == 0
    assert member_of(f"uid=gina,{USERS}") == [f"cn=devs,{GROUPS}"]
    assert run(capsys, "group", "mod", "-m", "root", "-x", "gina", "devs")[0] == 0
    assert group("devs").values("member") == (f"uid=root,{USERS}",)
    rc, _, err = run(capsys, "group", "mod", "-x", "root", "devs")
    assert rc == 1 and "would have no members left" in err
    assert run(capsys, "group", "del", "devs")[0] == 0
    assert member_of(f"uid=root,{USERS}") == sorted(
        f"cn={g},{GROUPS}" for g in ("Account Operators", "Administrators", "Backup Operators",
                                     "Domain Admins", "Domain Computers", "Domain Users",
                                     "Print Operators", "Replicators"))


def test_rename_and_move_with_refint(populated, capsys, answers):
    """refint rewrites member DNs during the rename and the move; the tools
    re-read the groups and find nothing left to do (no errors)."""
    assert run(capsys, "user", "add", "-G", "Domain Admins", "dave")[0] == 0
    answers("y")   # create ou=admins
    rc, _, err = run(capsys, "user", "mod", "-r", "david", "--ou", "admins", "dave")
    assert rc == 0, err
    new_dn = f"uid=david,ou=admins,{USERS}"
    assert group("Domain Admins").values("member") == (f"uid=root,{USERS}", new_dn)
    assert member_of(new_dn) == [f"cn=Domain Admins,{GROUPS}"]


def test_user_del_and_last_member(populated, capsys):
    assert run(capsys, "user", "add", "gina")[0] == 0
    assert run(capsys, "group", "add", "-m", "gina", "solo")[0] == 0
    # refint could not remove the last member value: the delete is refused
    rc, _, err = run(capsys, "user", "del", "gina")
    assert rc == 1 and "solo would have no members left" in err
    assert directory().user("gina") is not None
    assert run(capsys, "group", "mod", "-m", "root", "solo")[0] == 0
    assert run(capsys, "user", "del", "gina")[0] == 0
    assert group("solo").values("member") == (f"uid=root,{USERS}",)


def test_member_uid_sync(populated, tmp_path, monkeypatch, capsys):
    write_config(tmp_path, monkeypatch, groupMemberUid="1")
    assert run(capsys, "user", "add", "gina")[0] == 0
    assert run(capsys, "group", "add", "-m", "gina,root", "both")[0] == 0
    both = group("both")
    assert both.values("memberUid") == ("gina", "root")
    assert sorted(both.values("member")) == [f"uid=gina,{USERS}", f"uid=root,{USERS}"]
    assert run(capsys, "user", "mod", "-r", "gwen", "gina")[0] == 0
    both = group("both")
    assert sorted(both.values("memberUid")) == ["gwen", "root"]
    assert f"uid=gwen,{USERS}" in both.values("member")
