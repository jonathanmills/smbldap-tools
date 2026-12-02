# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Group add/delete/modify in models.Directory, against the mock domain."""
import pytest

from conftest import CONFIG, DOMAIN_SID, make_session
from smbldap_tools.models import Directory, ModelError, escape_rdn_value

BS = chr(92)
GROUPS = "ou=Groups,dc=example,dc=com"


@pytest.fixture
def d():
    return Directory(make_session(), CONFIG)


def test_escape_rdn_value():
    assert escape_rdn_value("staff") == "staff"
    assert escape_rdn_value("a,b+c") == "a" + BS + ",b" + BS + "+c"
    assert escape_rdn_value(" #x ") == BS + " #x" + BS + " "
    assert escape_rdn_value('q"' + BS) == "q" + BS + '"' + BS + BS


# ------------------------------------------------------------------ add

def test_add_plain_group_takes_next_gid(d):
    dn, gid = d.add_group("devs")
    assert (dn, gid) == (f"cn=devs,{GROUPS}", 1001)  # pool gidNumber=1001, free
    g = d.group("devs")
    assert g.get("gidNumber") == "1001"
    assert set(g.values("objectClass")) == {"top", "posixGroup"}
    assert g.get("sambaSID") is None
    assert d.add_group("ops")[1] == 1002  # pool advanced


def test_add_existing_group_fails(d):
    with pytest.raises(ModelError, match="already exists"):
        d.add_group("staff")


def test_explicit_gid_must_be_free(d):
    with pytest.raises(ModelError, match="already used by cn=staff"):
        d.add_group("devs", gid=1000)
    with pytest.raises(ModelError, match="system group"):
        d.add_group("devs", gid=4000)  # exists in the local group database
    assert d.group("devs") is None
    d.add_group("devs", gid=1000, allow_duplicate_gid=True)
    assert d.group("devs").get("gidNumber") == "1000"


def test_add_auto_mapped_group(d):
    d.add_group("devs", gid=1001, auto_map=True)
    g = d.group("devs")
    assert g.get("sambaSID") == f"{DOMAIN_SID}-3003"  # 2*1001 + 1000 + 1
    assert g.get("sambaGroupType") == "2"
    assert g.get("displayName") == "devs"
    assert g.has_object_class("sambaGroupMapping")


def test_add_with_rid_and_sid(d):
    d.add_group("devs", gid=1001, rid=5000, group_type="local")
    g = d.group("devs")
    assert g.get("sambaSID") == f"{DOMAIN_SID}-5000"
    assert g.get("sambaGroupType") == "4"
    d.add_group("Administrators", gid=544, sid="S-1-5-32-544", group_type="builtin")
    assert d.group("Administrators").get("sambaSID") == "S-1-5-32-544"


def test_add_refuses_sid_in_use_and_writes_nothing(d):
    with pytest.raises(ModelError, match="already used by uid=alice"):
        d.add_group("devs", gid=1001, rid=3000)
    assert d.group("devs") is None


def test_add_name_with_special_characters(d):
    dn, _ = d.add_group("a,b", gid=1001)
    assert dn == "cn=a" + BS + ",b," + GROUPS
    assert d.group("a,b").get("gidNumber") == "1001"


def test_add_aix_group(d):
    d.add_group("devs", gid=1001, aix=True)
    g = d.group("devs")
    assert g.has_object_class("AIXAuxGroup")
    assert g.get("AIXGroupAdminList") == "root"


# --------------------------------------------------------------- delete

def test_delete_group(d):
    entry, primary = d.delete_group("staff")
    assert entry.dn == f"cn=staff,{GROUPS}" and primary == []
    assert entry.values("memberUid") == ("alice", "bob")
    assert d.group("staff") is None


def test_delete_by_gid_number(d):
    d.delete_group("1000")
    assert d.group("staff") is None


def test_delete_missing_group(d):
    with pytest.raises(ModelError, match="doesn't exist"):
        d.delete_group("nogroup")


def test_delete_primary_group_warns(d, caplog):
    d.add_group("Domain Users", gid=513)  # alice and bob have gidNumber 513
    assert d.delete_group("Domain Users")[1] == ["alice", "bob"]
    assert "primary group of: alice, bob" in caplog.text


# --------------------------------------------------------------- modify

def test_modify_missing_group(d):
    with pytest.raises(ModelError, match="doesn't exist"):
        d.modify_group("nogroup", gid=5)


def test_modify_group_non_numeric_gid():
    sess = make_session()
    sess.add(f"cn=bad,{GROUPS}", {"objectClass": ["posixGroup"], "cn": "bad",
                                  "gidNumber": "soon"})
    with pytest.raises(ModelError, match="non-numeric gidNumber"):
        Directory(sess, CONFIG).modify_group("bad", gid=5)


def test_modify_gid(d):
    d.modify_group("staff", gid=1500)
    assert d.group("staff").get("gidNumber") == "1500"
    d.modify_group("staff", gid=1500)  # unchanged: no conflict with itself


def test_modify_gid_conflict_writes_nothing(d):
    with pytest.raises(ModelError, match="already used by cn=Domain Admins"):
        d.modify_group("staff", gid=512, add_members=["localuser"])
    staff = d.group("staff")
    assert staff.get("gidNumber") == "1000"
    assert "localuser" not in staff.values("memberUid")
    d.modify_group("staff", gid=512, allow_duplicate_gid=True)
    assert d.group("staff").get("gidNumber") == "512"


def test_add_members(d, caplog):
    d.modify_group("Domain Admins", add_members=["bob", "alice", "carol", "localuser", "bob"])
    assert set(d.group("Domain Admins").values("memberUid")) == {"alice", "bob", "localuser"}
    assert "already in the group: alice" in caplog.text
    assert "does not exist: carol" in caplog.text
    assert "already in the group: bob" in caplog.text  # listed twice


def test_remove_members(d, caplog):
    d.modify_group("staff", remove_members=["bob", "localuser"])
    assert d.group("staff").values("memberUid") == ("alice",)
    assert "not in the group: localuser" in caplog.text


def test_cannot_remove_user_from_samba_primary_group(caplog):
    sess = make_session()
    sess.modify("uid=alice,ou=Users,dc=example,dc=com",
                [("add", "sambaPrimaryGroupSID", [f"{DOMAIN_SID}-512"])])
    d = Directory(sess, CONFIG)
    d.modify_group("Domain Admins", remove_members=["alice"])
    assert d.group("Domain Admins").values("memberUid") == ("alice",)
    assert "primary group: alice" in caplog.text


def test_rename_updates_matching_display_name(d):
    dn = d.modify_group("Domain Admins", new_name="Admins")
    assert dn == f"cn=Admins,{GROUPS}"
    assert d.group("Domain Admins") is None
    g = d.group("Admins")
    assert g.get("displayName") == "Admins"
    assert g.get("gidNumber") == "512"


def test_rename_to_existing_name_fails(d):
    with pytest.raises(ModelError, match="already exists"):
        d.modify_group("staff", new_name="Domain Admins")


def test_map_existing_group(d):
    d.modify_group("staff", auto_map=True)
    g = d.group("staff")
    assert g.has_object_class("sambaGroupMapping")
    assert g.get("sambaSID") == f"{DOMAIN_SID}-3001"  # gid 1000
    assert g.get("sambaGroupType") == "2"


def test_auto_map_uses_new_gid(d):
    d.modify_group("staff", gid=1001, auto_map=True)
    assert d.group("staff").get("sambaSID") == f"{DOMAIN_SID}-3003"


def test_type_change(d):
    d.modify_group("Domain Admins", group_type="local")
    assert d.group("Domain Admins").get("sambaGroupType") == "4"
    with pytest.raises(ModelError, match="no Samba mapping"):
        d.modify_group("staff", group_type="local")


def test_remap_keeps_type_and_checks_sid_owner(d):
    d.modify_group("Domain Admins", rid=512)  # its own SID: fine
    with pytest.raises(ModelError, match="already used by uid=alice"):
        d.modify_group("Domain Admins", rid=3000)
    d.modify_group("Domain Admins", rid=600)
    g = d.group("Domain Admins")
    assert g.get("sambaSID") == f"{DOMAIN_SID}-600"
    assert g.get("sambaGroupType") == "2"
