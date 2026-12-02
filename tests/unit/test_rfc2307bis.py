# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""ldapSchema="rfc2307bis": groupOfNames groups with member DNs, against the
mock directory (whose groups are converted to 2307bis form)."""
import dataclasses

import pytest

from conftest import CONFIG, NL, SUFFIX, invalidated, make_session
from smbldap_tools import populate
from smbldap_tools.cli import main
from smbldap_tools.config import ConfigError
from smbldap_tools.config.schema import SmbldapConfig
from smbldap_tools.ldap_client import RC_ATTRIBUTE_OR_VALUE_EXISTS, LdapError
from smbldap_tools.models import Directory, ModelError
from test_accounts import add_mapped_groups

USERS = f"ou=Users,{SUFFIX}"
ALICE = f"uid=alice,{USERS}"
BOB = f"uid=bob,{USERS}"
STAFF = f"cn=staff,ou=Groups,{SUFFIX}"
ADMINS = f"cn=Domain Admins,ou=Groups,{SUFFIX}"
BIS = dataclasses.replace(CONFIG, ldapSchema="rfc2307bis")
BIS_UID = dataclasses.replace(CONFIG, ldapSchema="rfc2307bis", groupMemberUid="1")


def to_2307bis(sess):
    """Groups as on a 2307bis server: groupOfNames + member DNs, no memberUid."""
    for group in sess.search(f"ou=Groups,{SUFFIX}", "(objectClass=posixGroup)"):
        uids = group.values("memberUid")
        changes = [("add", "objectClass", ["groupOfNames"])]
        if uids:
            changes += [("add", "member", [f"uid={u},{USERS}" for u in uids]),
                        ("delete", "memberUid", list(uids))]
        sess.modify(group.dn, changes)
    return sess


def group(sess, dn):
    return sess.search(dn, "(objectClass=*)", scope="base")[0]


def members(sess, dn):
    return sorted(group(sess, dn).values("member"))


@pytest.fixture
def d():
    return Directory(to_2307bis(make_session()), BIS)


@pytest.fixture
def ldap(mock_ldap, conf):
    """CLI against the 2307bis mock directory (ldapSchema in smbldap.conf)."""
    conf.write_text(conf.read_text() + 'ldapSchema="rfc2307bis"' + NL)
    add_mapped_groups(mock_ldap)
    return to_2307bis(mock_ldap)


def run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


# ------------------------------------------------------------------ config

def test_config_values(caplog):
    assert SmbldapConfig.from_dict({"suffix": SUFFIX}).ldapSchema == "rfc2307"
    assert SmbldapConfig.from_dict({"suffix": SUFFIX, "ldapSchema": "RFC2307bis"}) \
        .ldapSchema == "rfc2307bis"
    # the 2.1.0 name still works, with a warning
    assert SmbldapConfig.from_dict({"suffix": SUFFIX, "groupSchema": "rfc2307bis"}) \
        .ldapSchema == "rfc2307bis"
    assert "deprecated config key 'groupSchema', use 'ldapSchema'" in caplog.text
    with pytest.raises(ConfigError, match="ldapSchema must be rfc2307, rfc2307bis, ad"):
        SmbldapConfig.from_dict({"suffix": SUFFIX, "ldapSchema": "ipa"})
    assert SmbldapConfig.from_dict({"suffix": SUFFIX, "ldapSchema": "ad"}).ldapSchema == "ad"
    with pytest.raises(ConfigError, match="suffix must be the domain DN"):
        SmbldapConfig.from_dict({"suffix": "o=example", "ldapSchema": "ad"})
    with pytest.raises(ConfigError, match="groupMemberUid must be"):
        SmbldapConfig.from_dict({"suffix": SUFFIX, "groupMemberUid": "yes"})


# ----------------------------------------------------------- member_changes

def test_member_changes(d):
    staff = group(d.session, STAFF)
    assert d.member_changes(staff, add=[("carol", f"uid=carol,{USERS}")]) == \
        [("add", "member", [f"uid=carol,{USERS}"])]
    assert d.member_changes(staff, add=[("alice", ALICE.upper())]) == []   # DNs: no case
    assert d.member_changes(staff, remove=[("bob", BOB)]) == [("delete", "member", [BOB])]
    with pytest.raises(ModelError, match="staff would have no members left"):
        d.member_changes(staff, remove=[("bob", BOB), ("alice", ALICE)])


def test_member_uid_sync_and_cleanup(d):
    staff = group(d.session, STAFF)
    synced = Directory(d.session, BIS_UID)
    assert synced.member_changes(staff, add=[("carol", f"uid=carol,{USERS}")]) == [
        ("add", "member", [f"uid=carol,{USERS}"]), ("add", "memberUid", ["carol"])]
    d.session.modify(STAFF, [("add", "memberUid", ["bob"])])      # stale memberUid
    staff = group(d.session, STAFF)
    assert d.member_changes(staff, remove=[("bob", BOB)]) == [
        ("delete", "member", [BOB]), ("delete", "memberUid", ["bob"])]


def test_update_retries_when_the_server_changed_the_group(d):
    """refint renamed the member between our read and our write."""
    real_modify = d.session.modify
    calls = []

    def racing_modify(dn, changes, permissive=False):
        calls.append(changes)
        if len(calls) == 1:
            real_modify(STAFF, [("delete", "member", [BOB]),
                                ("add", "member", [f"uid=robert,{USERS}"])])
            exc = LdapError("modify: attributeOrValueExists")
            exc.result = RC_ATTRIBUTE_OR_VALUE_EXISTS
            raise exc
        return real_modify(dn, changes, permissive)
    d.session.modify = racing_modify
    assert d.update_group_members(STAFF, add=[("robert", f"uid=robert,{USERS}")],
                                  remove=[("bob", BOB)]) is False
    assert members(d.session, STAFF) == [ALICE, f"uid=robert,{USERS}"]
    assert len(calls) == 1


def test_member_names(d):
    d.session.modify(STAFF, [("add", "member", [ADMINS])])   # a nested group
    assert d.member_names(group(d.session, STAFF)) == ["alice", "bob", ADMINS]
    assert d.groups_of("bob") == ["staff"]


# --------------------------------------------------------------- group add

def test_group_add_needs_members(ldap, capsys):
    rc, _, err = run(capsys, "group", "add", "devs")
    assert rc == 1 and "needs at least one member" in err
    rc, _, err = run(capsys, "group", "add", "-m", "localuser,nosuch", "devs")
    assert rc == 1 and "needs at least one member" in err
    assert Directory(ldap, BIS).group("devs") is None


def test_group_add_with_members(ldap, capsys, caplog):
    assert run(capsys, "group", "add", "-m", "alice,localuser,bob,alice", "devs")[0] == 0
    devs = Directory(ldap, BIS).group("devs")
    assert set(devs.values("objectClass")) == {"top", "groupOfNames", "posixGroup"}
    assert sorted(devs.values("member")) == [ALICE, BOB]
    assert devs.values("memberUid") == ()
    assert "localuser is not an LDAP account" in caplog.text
    assert invalidated(ldap)[-1] == (["alice", "bob", "localuser"], ["devs"], False)


def test_group_add_with_member_uid_sync(ldap, conf, capsys):
    conf.write_text(conf.read_text() + 'groupMemberUid="1"' + NL)
    assert run(capsys, "group", "add", "-m", "bob", "devs")[0] == 0
    devs = Directory(ldap, BIS).group("devs")
    assert devs.values("member") == (BOB,) and devs.values("memberUid") == ("bob",)


# --------------------------------------------------------------- group mod

def test_group_mod_members(ldap, capsys):
    assert run(capsys, "group", "mod", "-m", "localuser", "staff")[0] == 0   # warning only
    assert run(capsys, "group", "mod", "-x", "bob", "staff")[0] == 0
    assert members(ldap, STAFF) == [ALICE]
    rc, _, err = run(capsys, "group", "mod", "-x", "alice", "staff")
    assert rc == 1 and "would have no members left" in err
    assert members(ldap, STAFF) == [ALICE]
    assert run(capsys, "group", "mod", "-m", "bob", "-x", "alice", "staff")[0] == 0
    assert members(ldap, STAFF) == [BOB]


# -------------------------------------------------------------- user add/del

def test_user_add_to_groups(ldap, capsys):
    assert run(capsys, "user", "add", "-G", "staff", "carol")[0] == 0
    assert f"uid=carol,{USERS}" in members(ldap, STAFF)
    assert "memberUid" not in str(group(ldap, STAFF).attrs)


def test_user_del(ldap, capsys):
    assert run(capsys, "user", "del", "bob")[0] == 0
    assert members(ldap, STAFF) == [ALICE]
    # alice is now the last member of staff (and of Domain Admins)
    rc, _, err = run(capsys, "user", "del", "alice")
    assert rc == 1 and "would have no members left" in err
    assert Directory(ldap, BIS).user("alice") is not None          # nothing changed
    assert members(ldap, ADMINS) == [ALICE]


# ----------------------------------------------------------------- user mod

def test_user_rename_updates_member_dns(ldap, capsys):
    assert run(capsys, "user", "mod", "-r", "robert", "bob")[0] == 0
    assert members(ldap, STAFF) == [ALICE, f"uid=robert,{USERS}"]


def test_user_move_updates_member_dns(ldap, capsys, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert run(capsys, "user", "mod", "--ou", "staff", "bob")[0] == 0
    assert members(ldap, STAFF) == [ALICE, f"uid=bob,ou=staff,{USERS}"]


def test_user_rename_after_refint_already_did_it(ldap, capsys, monkeypatch):
    """The server's refint rewrote the member DN during the rename."""
    real_rename = ldap.rename

    def rename_with_refint(dn, new_rdn):
        new_dn = real_rename(dn, new_rdn)
        ldap.modify(STAFF, [("delete", "member", [dn]), ("add", "member", [new_dn])])
        return new_dn
    monkeypatch.setattr(ldap, "rename", rename_with_refint)
    assert run(capsys, "user", "mod", "-r", "robert", "bob")[0] == 0
    assert members(ldap, STAFF) == [ALICE, f"uid=robert,{USERS}"]


def test_user_mod_groups(ldap, capsys):
    assert run(capsys, "user", "mod", "-G", "+Domain Admins", "bob")[0] == 0
    assert members(ldap, ADMINS) == [ALICE, BOB]
    assert run(capsys, "user", "mod", "-G", "-staff", "bob")[0] == 0
    assert members(ldap, STAFF) == [ALICE]
    # removing alice from every group would empty staff: refused, nothing written
    rc, _, err = run(capsys, "user", "mod", "-G", "Domain Admins", "-r", "alicia", "alice")
    assert rc == 1 and "staff would have no members left" in err
    assert Directory(ldap, BIS).user("alice") is not None


# ---------------------------------------------------------------- populate

def test_populate_groups_have_initial_members():
    opts = populate.PopulateOptions()
    records = dict(populate.build_entries(BIS, opts))
    groups = {dn: attrs for dn, attrs in records.items() if "gidNumber" in attrs
              and "posixGroup" in attrs["objectClass"]}
    assert len(groups) == len(populate.WELL_KNOWN_GROUPS)
    for attrs in groups.values():
        assert "groupOfNames" in attrs["objectClass"] and attrs["member"]
        assert "memberUid" not in attrs
    assert records[f"cn=Domain Guests,ou=Groups,{SUFFIX}"]["member"] == [f"uid=nobody,{USERS}"]
    assert records[ADMINS]["member"] == [f"uid=root,{USERS}"]
    synced = dict(populate.build_entries(BIS_UID, opts))
    assert synced[ADMINS]["memberUid"] == ["root"]
    plain = dict(populate.build_entries(CONFIG, opts))
    assert "member" not in plain[ADMINS] and plain[ADMINS]["memberUid"] == ["root"]
    assert "memberUid" not in plain[f"cn=Domain Users,ou=Groups,{SUFFIX}"]


def test_populate_prints_initial_members(mock_ldap, conf, capsys):
    conf.write_text(conf.read_text() + 'ldapSchema="rfc2307bis"' + NL)
    rc, out, _ = run(capsys, "populate", "-e", str(conf.parent / "out.ldif"))
    assert rc == 0
    assert "RFC 2307bis groups cannot be empty; initial members:" in out
    assert "  Domain Guests: nobody" in out and "  Domain Users: root" in out


# ----------------------------------------------------------------- migrate

def test_migrate_unix_groups(ldap, tmp_path, capsys, caplog):
    path = tmp_path / "group"
    path.write_text(NL.join(["devs:x:2000:alice,nosuch,bob", "empty:x:2001:",
                             "staff:x:1000:"]) + NL)
    rc, _, _ = run(capsys, "migrate", "unix-groups", "-G", str(path))
    assert rc == 1                                          # the empty group
    d = Directory(ldap, BIS)
    devs = d.group("devs")
    assert "groupOfNames" in devs.values("objectClass")
    assert sorted(devs.values("member")) == [ALICE, BOB] and devs.values("memberUid") == ()
    assert d.group("empty") is None
    assert "empty has no LDAP members" in caplog.text
    assert members(ldap, STAFF) == [ALICE, BOB]             # no users listed: kept


def test_migrate_pwdump_groups(ldap, tmp_path, capsys):
    cr = chr(13)
    path = tmp_path / "net.txt"
    path.write_text(cr + NL.join(["Group name     Print Operators", "Members", "-" * 79,
                                  "alice                    windowsonly",
                                  "The command completed successfully."]) + NL)
    rc, _, err = run(capsys, "migrate", "pwdump-groups", str(path))
    assert rc == 0, err
    printers = Directory(ldap, BIS).group("Print Operators")
    assert printers.values("member") == (ALICE,)
    assert "Group Print Operators now has 1 member(s)" in err
