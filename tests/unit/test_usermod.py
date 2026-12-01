# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""usermod.py: planning and applying account changes (smbldap-usermod)."""
import time

import pytest

from conftest import CONFIG, DOMAIN_SID, make_session
from smbldap_tools import accounts, usermod
from smbldap_tools.models import Directory, ModelError
from smbldap_tools.usermod import UserModOptions, apply_list_action, parse_date
from test_accounts import add_mapped_groups

USERS = "ou=Users,dc=example,dc=com"
ALICE = f"uid=alice,{USERS}"


@pytest.fixture
def sess():
    s = make_session()
    add_mapped_groups(s)
    return s


@pytest.fixture
def utc(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def _mod(sess, name, confirm=lambda dns: False, now=lambda: 1_800_000_000, **kw):
    d = Directory(sess, CONFIG)
    plan = usermod.plan_user_mod(d, name, UserModOptions(**kw), now=now)
    return usermod.apply_user_mod(d, plan, confirm_ous=confirm)


def _u(sess, name):
    return Directory(sess, CONFIG).user(name)


def _g(sess, name):
    return Directory(sess, CONFIG).group(name)


# --------------------------------------------------------------- helpers

def test_parse_date_absolute(utc):
    assert parse_date("2030-01-15") == 1894672800       # 02:00 local, as in Perl
    assert parse_date("2030-01-15 13:45:00") == 1894715100
    assert parse_date("2030-1-5") == parse_date("2030-01-05")


def test_parse_date_relative():
    assert parse_date("10", now=0) == 10 * 86400
    assert parse_date("10d", now=0) == 10 * 86400
    assert parse_date("1y", now=0) == int(365.3 * 86400)
    assert parse_date("2m10d", now=0) == int((2 * 30.4 + 10) * 86400)


@pytest.mark.parametrize("bad", ["", "0", "tomorrow", "2030/01/15", "1w"])
def test_parse_date_rejects(bad):
    with pytest.raises(ValueError):
        parse_date(bad)


def test_apply_list_action():
    assert apply_list_action("a,b", ["x"]) == ["a", "b"]
    assert apply_list_action("+a, x", ["x"]) == ["x", "a"]
    assert apply_list_action("-x", ["x", "y"]) == ["y"]
    assert apply_list_action("-", ["x"]) == []


# ---------------------------------------------------- simple attributes

def test_simple_attributes(sess):
    _mod(sess, "bob", shell="/bin/zsh", gecos="Bob B.", home="/srv/bob")
    e = _u(sess, "bob")
    assert (e.get("loginShell"), e.get("gecos"), e.get("description"),
            e.get("homeDirectory")) == ("/bin/zsh", "Bob B.", "Bob B.", "/srv/bob")


def test_missing_user(sess):
    with pytest.raises(ModelError, match="doesn't exist"):
        _mod(sess, "nobody", shell="/bin/sh")


def test_given_name_and_surname(sess):
    _mod(sess, "alice", given_name="Alicia")
    e = _u(sess, "alice")
    assert (e.get("givenName"), e.get("cn"), e.get("displayName")) == (
        "Alicia", "Alicia A", "Alicia A")


def test_default_names_stay_login(sess):
    accounts.add_user(Directory(sess, CONFIG), accounts.UserAddOptions(name="carol"))
    _mod(sess, "carol", surname="carol")  # givenName = sn = login
    assert _u(sess, "carol").get("cn") == "carol"


# --------------------------------------------------------------- uid/gid

def test_uid_change_moves_algorithmic_sid(sess):
    _mod(sess, "alice", uid=1500)
    e = _u(sess, "alice")
    assert e.get("uidNumber") == "1500"
    assert e.get("sambaSID") == f"{DOMAIN_SID}-4000"


def test_uid_conflicts(sess, monkeypatch):
    with pytest.raises(ModelError, match="already used by uid=bob"):
        _mod(sess, "alice", uid=1001)
    monkeypatch.setattr(usermod, "local_uid_exists", lambda uid: uid == 4001)
    with pytest.raises(ModelError, match="system account"):
        _mod(sess, "alice", uid=4001)
    _mod(sess, "bob", uid=1000, non_unique=True)
    assert _u(sess, "bob").get("uidNumber") == "1000"


def test_primary_group(sess):
    _mod(sess, "bob", group="staff")
    assert _u(sess, "bob").get("gidNumber") == "1000"
    _mod(sess, "alice", group="Domain Admins")
    e = _u(sess, "alice")
    assert (e.get("gidNumber"), e.get("sambaPrimaryGroupSID")) == ("512", f"{DOMAIN_SID}-512")


def test_samba_primary_group_must_be_mapped_and_nothing_changes(sess):
    with pytest.raises(ModelError, match="not mapped"):
        _mod(sess, "alice", group="staff", shell="/bin/zsh")
    e = _u(sess, "alice")
    assert (e.get("gidNumber"), e.get("loginShell")) == ("513", None)
    with pytest.raises(ModelError, match="group nogroup doesn't exist"):
        _mod(sess, "bob", group="nogroup")


# ------------------------------------------------------------------ Samba

def test_add_samba(sess):
    _mod(sess, "bob", add_samba=True)
    e = _u(sess, "bob")
    assert e.has_object_class("sambaSamAccount")
    assert e.get("sambaSID") == f"{DOMAIN_SID}-3002"            # 2*1001 + 1000
    assert e.get("sambaPrimaryGroupSID") == f"{DOMAIN_SID}-513"
    assert e.get("sambaAcctFlags") == "[UX]"
    assert (e.get("cn"), e.get("displayName")) == ("Bob", "Bob")  # cn kept


def test_add_samba_twice_and_samba_options_on_posix_account(sess):
    with pytest.raises(ModelError, match="already is a Samba account"):
        _mod(sess, "alice", add_samba=True)
    with pytest.raises(ModelError, match="cannot apply -C -I"):
        _mod(sess, "bob", home_path="x", disable=True)


def test_expire(sess, utc):
    _mod(sess, "alice", expire="2030-01-15")
    e = _u(sess, "alice")
    assert e.get("shadowExpire") == str(1894672800 // 86400)
    assert e.get("sambaKickoffTime") == "1894672800"
    _mod(sess, "bob", expire="2030-01-15")  # POSIX only: shadow part only
    assert _u(sess, "bob").get("shadowExpire") == str(1894672800 // 86400)
    _mod(sess, "alice", shadow_expire="10", now=lambda: 0)
    assert _u(sess, "alice").get("shadowExpire") == "10"


def test_shadow_fields(sess):
    _mod(sess, "bob", shadow_max=30, shadow_min=2, shadow_warning=7, shadow_inactive=5)
    e = _u(sess, "bob")
    assert [e.get(a) for a in ("shadowMax", "shadowMin", "shadowWarning", "shadowInactive")] == [
        "30", "2", "7", "5"]


def test_lock_unlock(sess):
    _mod(sess, "alice", lock=True)
    assert _u(sess, "alice").get("userPassword") == "{SSHA}!secretsecret"
    _mod(sess, "alice", lock=True)  # already locked: unchanged
    assert _u(sess, "alice").get("userPassword") == "{SSHA}!secretsecret"
    _mod(sess, "alice", unlock=True)
    assert _u(sess, "alice").get("userPassword") == "{SSHA}secretsecret"
    sess.modify(ALICE, [("replace", "userPassword", ["plain"])])
    with pytest.raises(ModelError, match="SCHEME"):
        _mod(sess, "alice", lock=True)


def test_samba_flags_and_password_policy(sess):
    sess.modify(ALICE, [("replace", "sambaAcctFlags", ["[UX         ]"])])
    _mod(sess, "alice", must_change=1, now=lambda: 1234)
    e = _u(sess, "alice")
    assert (e.get("sambaAcctFlags"), e.get("sambaPwdLastSet"), e.get("sambaPwdMustChange")) == (
        "[U          ]", "0", "0")
    _mod(sess, "alice", must_change=0, can_change=0, now=lambda: 1234)
    e = _u(sess, "alice")
    assert (e.get("sambaPwdLastSet"), e.get("sambaPwdMustChange"), e.get("sambaPwdCanChange")) == (
        "1234", "2147483647", "2147483647")
    _mod(sess, "alice", disable=True)
    assert _u(sess, "alice").get("sambaAcctFlags") == "[UD         ]"
    _mod(sess, "alice", enable=True)
    assert _u(sess, "alice").get("sambaAcctFlags") == "[U          ]"
    _mod(sess, "alice", acct_flags="[UW]")
    assert _u(sess, "alice").get("sambaAcctFlags") == "[UW]"


def test_samba_paths(sess):
    _mod(sess, "alice", home_drive="H", home_path="share", profile_path="prof")
    e = _u(sess, "alice")
    assert (e.get("sambaHomeDrive"), e.get("sambaHomePath"), e.get("sambaProfilePath")) == (
        "H:", "share", "prof")
    _mod(sess, "alice", home_path="", logon_script="")  # "" deletes (absent: no-op)
    e = _u(sess, "alice")
    assert e.get("sambaHomePath") is None and e.get("sambaHomeDrive") == "H:"


# ------------------------------------------------------------------ mail

def test_mail_actions(sess):
    _mod(sess, "alice", mail="+new@example.com")
    assert _u(sess, "alice").values("mail") == (
        "alice@example.com", "a@example.com", "new@example.com")
    _mod(sess, "alice", mail="-a@example.com")
    assert _u(sess, "alice").values("mail") == ("alice@example.com", "new@example.com")
    _mod(sess, "alice", mail="-")
    assert _u(sess, "alice").values("mail") == ()


def test_mail_forwarding(sess):
    _mod(sess, "alice", mail_to="fw1@x.org")
    _mod(sess, "alice", mail_to="+fw2@x.org")
    e = _u(sess, "alice")
    assert e.values("mailRoutingAddress") == ("fw1@x.org,fw2@x.org",)
    assert e.has_object_class("inetLocalMailRecipient")
    _mod(sess, "alice", mail_local="+loc@x")
    assert _u(sess, "alice").values("mailLocalAddress") == ("loc@x",)


# --------------------------------------------------------------------- -Z

def test_custom_attributes(sess):
    _mod(sess, "alice", attrs=["title=Dr,title=Prof", "+mail=x@example.com", "-mail=a@example.com"])
    e = _u(sess, "alice")
    assert e.values("title") == ("Dr", "Prof")
    assert e.values("mail") == ("alice@example.com", "x@example.com")
    _mod(sess, "alice", attrs=["-title"])
    assert _u(sess, "alice").values("title") == ()
    with pytest.raises(ValueError):
        _mod(sess, "alice", attrs=["novalue"])


# ----------------------------------------------------------------- groups

def test_groups_replace(sess):
    _mod(sess, "bob", groups="Domain Admins")
    assert "bob" not in _g(sess, "staff").values("memberUid")
    assert "bob" in _g(sess, "Domain Admins").values("memberUid")


def test_groups_add_and_remove(sess, caplog):
    _mod(sess, "bob", groups="+512")
    assert set(_g(sess, "Domain Admins").values("memberUid")) == {"alice", "bob"}
    assert "bob" in _g(sess, "staff").values("memberUid")
    _mod(sess, "alice", groups="-staff,nogroup")
    assert _g(sess, "staff").values("memberUid") == ("bob",)
    assert "group nogroup doesn't exist" in caplog.text


def test_unknown_group_changes_nothing(sess):
    with pytest.raises(ModelError, match="group nogroup doesn't exist"):
        _mod(sess, "bob", groups="staff,nogroup", shell="/bin/zsh")
    assert _u(sess, "bob").get("loginShell") is None


# ----------------------------------------------------------- rename/move

def test_rename_updates_dn_and_groups(sess):
    dn = _mod(sess, "alice", new_name="alicia")
    assert dn == f"uid=alicia,{USERS}"
    assert _u(sess, "alice") is None
    e = _u(sess, "alicia")
    assert e.get("cn") == "Alice"  # not the old login: kept
    assert _g(sess, "staff").values("memberUid") == ("bob", "alicia")
    assert _g(sess, "Domain Admins").values("memberUid") == ("alicia",)


def test_rename_default_names_follow(sess):
    accounts.add_user(Directory(sess, CONFIG), accounts.UserAddOptions(name="carol", groups=["staff"]))
    _mod(sess, "carol", new_name="caro")
    e = _u(sess, "caro")
    assert (e.get("cn"), e.get("sn"), e.get("givenName")) == ("caro", "caro", "caro")
    assert "caro" in _g(sess, "staff").values("memberUid")


def test_rename_with_new_surname(sess):
    accounts.add_user(Directory(sess, CONFIG), accounts.UserAddOptions(name="carol"))
    _mod(sess, "carol", new_name="caro", surname="Smith")
    e = _u(sess, "caro")
    assert (e.get("sn"), e.get("givenName")) == ("Smith", "caro")


def test_rename_errors(sess):
    with pytest.raises(ModelError, match="already exists"):
        _mod(sess, "alice", new_name="bob")
    with pytest.raises(ValueError):
        _mod(sess, "alice", new_name="bad,name")


def test_move_to_new_ou_needs_confirmation(sess):
    with pytest.raises(ModelError, match="nothing was changed"):
        _mod(sess, "alice", ou="admin", shell="/bin/zsh")
    assert _u(sess, "alice").get("loginShell") is None
    asked = []
    dn = _mod(sess, "alice", ou="admin", new_name="alicia",
              confirm=lambda dns: asked.append(dns) or True)
    assert asked == [[f"ou=admin,{USERS}"]]
    assert dn == f"uid=alicia,ou=admin,{USERS}"
    assert _u(sess, "alicia").dn == dn


def test_move_computer_and_noop_move(sess):
    sess.add("ou=branch,ou=Computers,dc=example,dc=com",
             {"objectClass": ["organizationalUnit"], "ou": "branch"})
    assert _mod(sess, "ws01$", ou="branch") == "uid=ws01$,ou=branch,ou=Computers,dc=example,dc=com"
    assert _mod(sess, "bob", ou="") == f"uid=bob,{USERS}"  # already there


def test_empty_plan_writes_nothing(sess):
    plan = usermod.plan_user_mod(Directory(sess, CONFIG), "bob", UserModOptions())
    assert plan.empty
