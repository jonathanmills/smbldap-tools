# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

import dataclasses

import pytest

from conftest import CONFIG, DOMAIN_DN, DOMAIN_SID, make_session
from smbldap_tools.ldap_client import Entry, LdapError
from smbldap_tools.models import Directory, ModelError, escape_filter, group_type_name

BS = chr(92)


def _dir(session=None, **cfg):
    return Directory(session or make_session(), dataclasses.replace(CONFIG, **cfg))


# ------------------------------------------------------------- escaping

def test_escape_filter():
    assert escape_filter("bob") == "bob"
    assert escape_filter("a*b(c)d" + BS) == "a" + BS + "2ab" + BS + "28c" + BS + "29d" + BS + "5c"
    assert escape_filter("x" + chr(0)) == "x" + BS + "00"
    assert escape_filter("*ourn*", wildcards=True) == "*ourn*"
    assert escape_filter("*)(uid=*", wildcards=True) == "*" + BS + "29" + BS + "28uid=*"


def test_injection_attempt_matches_nothing(session):
    assert _dir(session).find_users("*") == []
    assert _dir(session).find_users("alice)(uid=*") == []


# --------------------------------------------------------------- lookups

def test_user_lookup(session):
    d = _dir(session)
    alice = d.user("alice")
    assert alice.dn == "uid=alice,ou=Users,dc=example,dc=com"
    assert alice.get("uidnumber") == "1000"  # case-insensitive attribute names
    assert alice.values("mail") == ("alice@example.com", "a@example.com")
    assert alice.has_object_class("sambasamaccount")
    assert d.user("nobody") is None


def test_users_listing_by_kind_and_template(session):
    d = _dir(session)
    assert {e.get("uid") for e in d.users()} == {"alice", "bob", "ws01$"}
    assert {e.get("uid") for e in d.users(kind="users")} == {"alice", "bob"}
    assert {e.get("uid") for e in d.users(kind="machines")} == {"ws01$"}
    assert {e.get("uid") for e in d.users("*li*")} == {"alice"}
    only = d.users(attrs=["uid"])
    assert all(set(e.attrs) == {"uid"} for e in only)


def test_group_lookups(session):
    d = _dir(session)
    assert d.group("staff").get("gidNumber") == "1000"
    assert d.group("512") is None
    assert d.group("512", or_gid=True).get("cn") == "Domain Admins"
    assert {e.get("cn") for e in d.groups()} == {"Domain Admins", "staff"}
    assert {e.get("cn") for e in d.groups("Domain*")} == {"Domain Admins"}
    assert sorted(d.groups_of("alice")) == ["Domain Admins", "staff"]
    assert d.groups_of("bob") == ["staff"]


def test_lookups_by_number_and_sid(session):
    d = _dir(session)
    assert d.user_by_uid(1001).get("uid") == "bob"
    assert d.group_by_gid(512).get("cn") == "Domain Admins"
    assert d.account_by_sid(DOMAIN_SID + "-3004").get("uid") == "ws01$"
    assert d.uid_is_free(4242) and not d.uid_is_free(1000)
    assert d.gid_is_free(4242) and not d.gid_is_free(1000)
    assert d.rid_is_free(3002) and not d.rid_is_free(3000)


def test_ambiguous_name_is_an_error():
    sess = make_session()
    sess.conn.strategy.add_entry("uid=alice,ou=Computers,dc=example,dc=com",
                                 {"objectClass": ["posixAccount"], "uid": "alice",
                                  "uidNumber": "5000"})
    with pytest.raises(ModelError, match="2 entries match"):
        _dir(sess).user("alice")


def test_missing_base_is_an_ldap_error(session):
    with pytest.raises(LdapError, match="noSuchObject"):
        _dir(session, groupsdn="ou=Nope,dc=example,dc=com").groups()


def test_group_type_names():
    assert group_type_name("2") == "domain"
    assert group_type_name("5") == "builtin"
    assert group_type_name("9") is None
    assert group_type_name(None) is None
    assert group_type_name("x") is None


# ------------------------------------------------------------ allocation

def test_next_uid_advances_pool_and_skips_used(session):
    d = _dir(session)
    # pool says 1003 (free) -> returns 1003, pool becomes 1004
    assert d.next_uid() == 1003
    assert d.next_uid() == 1004
    assert d._id_pool("uidNumber").get("uidNumber") == "1005"


def test_next_uid_skips_numbers_already_taken():
    sess = make_session({"uidNumber": "1000"})  # 1000-1002 exist already
    assert _dir(sess).next_uid() == 1003


def test_next_gid(session):
    assert _dir(session).next_gid() == 1001
    sess = make_session({"gidNumber": "1000"})  # staff has 1000
    assert _dir(sess).next_gid() == 1001


def test_missing_pool_entry(session):
    with pytest.raises(ModelError, match="not found"):
        _dir(session, sambaUnixIdPooldn="cn=nope,dc=example,dc=com").next_uid()
    with pytest.raises(ModelError, match="not set"):
        _dir(session, sambaUnixIdPooldn="").next_uid()


def test_rid_base_variants():
    # neither attribute: legacy default 1000
    assert _dir(make_session()).rid_base() == 1000
    assert _dir(make_session({"sambaAlgorithmicRidBase": "2000"})).rid_base() == 2000
    # only sambaNextRid: RIDs are allocated from the counter
    assert _dir(make_session({"sambaNextRid": "3000"})).rid_base() is None


def test_rid_base_non_numeric_is_a_model_error():
    with pytest.raises(ModelError, match="non-numeric sambaAlgorithmicRidBase"):
        _dir(make_session({"sambaAlgorithmicRidBase": "soon"})).rid_base()


def test_algorithmic_user_and_group_rids():
    d = _dir(make_session())
    assert d.user_rid(1000) == 3000
    assert d.group_rid(1000) == 3001


def test_next_rid_from_counter_skips_used_sids():
    # sambaNextRid holds the latest RID: next is 3001; 3004 is taken by ws01$
    d = _dir(make_session({"sambaNextRid": "3000"}))
    assert d.user_rid(4242) == 3001
    assert [d.next_rid() for _ in range(3)] == [3002, 3003, 3005]


def test_domain_entry_required(session):
    with pytest.raises(ModelError, match="sambaDomain entry"):
        _dir(session, sambaDomain="OTHER").rid_base()


class RacingSession:
    """Fake session whose first swap loses a race (another client won)."""

    def __init__(self):
        self.value = "1003"
        self.swaps = []

    def search(self, base, filter, scope=None, attrs=None, missing_ok=False):
        if "sambaUnixIdPool" in filter:
            return [Entry(DOMAIN_DN, {"uidNumber": (self.value,)})]
        return []  # every uid is free

    def swap_value(self, dn, attr, old, new):
        self.swaps.append((old, new))
        if len(self.swaps) == 1:
            self.value = "1004"  # the other client took 1003
            return False
        assert old == self.value
        self.value = new
        return True


def test_allocation_retries_after_lost_race():
    s = RacingSession()
    assert Directory(s, CONFIG).next_uid() == 1004
    assert s.swaps == [("1003", "1004"), ("1004", "1005")]


def test_allocation_gives_up_eventually(monkeypatch):
    s = RacingSession()
    s.swap_value = lambda *a: False
    monkeypatch.setattr("smbldap_tools.models.MAX_ALLOCATION_TRIES", 5)
    with pytest.raises(ModelError, match="after 5 attempts"):
        Directory(s, CONFIG).next_uid()
