# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""accounts.py: creating users and computers (smbldap-useradd logic)."""
import dataclasses
import os
import stat

import pytest

from conftest import CONFIG, DOMAIN_SID, make_session
from smbldap_tools import accounts, samba
from smbldap_tools.accounts import UserAddOptions, add_user
from smbldap_tools.models import Directory, ModelError

USERS = "ou=Users,dc=example,dc=com"
GROUPS = "ou=Groups,dc=example,dc=com"


def add_mapped_groups(sess):
    """Domain Users (513) and Domain Computers (515), mapped to Samba."""
    for name, gid in (("Domain Users", 513), ("Domain Computers", 515)):
        sess.add(f"cn={name},{GROUPS}", {
            "objectClass": ["posixGroup", "sambaGroupMapping"], "cn": name,
            "gidNumber": str(gid), "sambaSID": f"{DOMAIN_SID}-{gid}", "sambaGroupType": "2"})


@pytest.fixture
def sess():
    s = make_session()
    add_mapped_groups(s)
    return s


def _dir(sess, **cfg):
    return Directory(sess, dataclasses.replace(CONFIG, **cfg))


def _add(sess, name="carol", cfg=None, **kw):
    d = _dir(sess, **(cfg or {}))
    callbacks = kw.pop("_callbacks", {})
    kw.setdefault("kind", "user")
    return add_user(d, UserAddOptions(name=accounts.normalize_name(name, kw["kind"]), **kw),
                    **callbacks)


def _entry(sess, name):
    return Directory(sess, CONFIG).user(name)


# --------------------------------------------------------------- helpers

@pytest.mark.parametrize("name, kind, expected", [
    ("carol", "user", "carol"),
    ("j.doe-2", "user", "j.doe-2"),
    ("ws02", "workstation", "ws02$"),
    ("ws02$", "workstation-samba", "ws02$"),
    ("dom", "trust", "dom$"),
])
def test_normalize_name(name, kind, expected):
    assert accounts.normalize_name(name, kind) == expected


@pytest.mark.parametrize("name", ["a,b", "-x", "", "a$b", "bob'", " x", "a+b", "x;y"])
def test_normalize_name_rejects(name):
    with pytest.raises(ValueError):
        accounts.normalize_name(name)


def test_small_helpers():
    assert accounts.split_list("-") == []
    assert accounts.split_list(None) == []
    assert accounts.split_list("a, b,,c") == ["a", "b", "c"]
    assert accounts.parse_attr_pairs(["title=Dr,room:12", "x=a=b"]) == [
        ("title", "Dr"), ("room", "12"), ("x", "a=b")]
    with pytest.raises(ValueError):
        accounts.parse_attr_pairs(["novalue"])
    assert accounts.ou_path("ou=admin,ou=all") == ["all", "admin"]
    assert accounts.ou_path("admin, all") == ["all", "admin"]
    assert accounts.ou_path(None) == []
    assert accounts.subst_user("/home/%U/%U", "bob") == "/home/bob/bob"
    assert [accounts.cfg_flag(v) for v in ("", "0", "1", "yes", None)] == [
        False, False, True, True, False]


# ---------------------------------------------------------- plain users

def test_plain_user(sess):
    result = _add(sess)
    assert result.dn == f"uid=carol,{USERS}"
    assert (result.uid, result.gid, result.home) == (1003, 513, "/home/carol")
    e = _entry(sess, "carol")
    assert set(e.values("objectClass")) == {
        "top", "person", "organizationalPerson", "posixAccount", "shadowAccount",
        "inetOrgPerson"}
    assert (e.get("cn"), e.get("sn"), e.get("givenName")) == ("carol", "carol", "carol")
    assert (e.get("loginShell"), e.get("gecos")) == ("/bin/bash", "System User")
    assert e.get("sambaSID") is None
    # defaultUserGid group: no memberUid added
    assert "carol" not in Directory(sess, CONFIG).group("Domain Users").values("memberUid")


def test_names_and_overrides(sess):
    _add(sess, given_name="Carol", surname="Smith", gecos="C. Smith", shell="/bin/zsh",
         home="/srv//home/carol")
    e = _entry(sess, "carol")
    assert (e.get("cn"), e.get("sn"), e.get("givenName")) == ("Carol Smith", "Smith", "Carol")
    assert e.get("gecos") == "C. Smith"
    assert e.get("homeDirectory") == "/srv/home/carol"
    _add(sess, name="dave", gecos="Dave D.")
    assert _entry(sess, "dave").get("cn") == "Dave D."


def test_no_shadow_account_when_disabled(sess):
    _add(sess, cfg={"shadowAccount": "0"})
    assert not _entry(sess, "carol").has_object_class("shadowAccount")


def test_existing_user(sess):
    with pytest.raises(ModelError, match="already exists"):
        _add(sess, name="alice")


def test_explicit_uid_checks(sess, monkeypatch):
    with pytest.raises(ModelError, match="already used by uid=alice"):
        _add(sess, uid=1000)
    monkeypatch.setattr(accounts, "local_uid_exists", lambda uid: uid == 4001)
    with pytest.raises(ModelError, match="system account"):
        _add(sess, uid=4001)
    assert _add(sess, uid=1000, non_unique=True).uid == 1000


def test_primary_group_by_name_adds_membership(sess):
    result = _add(sess, group="staff")
    assert result.gid == 1000
    assert "carol" in Directory(sess, CONFIG).group("staff").values("memberUid")


def test_unknown_primary_group(sess):
    with pytest.raises(ModelError, match="unknown group nogroup"):
        _add(sess, group="nogroup")
    with pytest.raises(ModelError, match="unknown group 7777"):
        _add(sess, group="7777")


def test_supplementary_groups(sess):
    _add(sess, groups=["staff", "512"])
    d = Directory(sess, CONFIG)
    assert "carol" in d.group("staff").values("memberUid")
    assert "carol" in d.group("Domain Admins").values("memberUid")


def test_unknown_supplementary_group_creates_nothing(sess):
    with pytest.raises(ModelError, match="group nogroup doesn't exist"):
        _add(sess, groups=["staff", "nogroup"])
    d = _dir(sess)
    assert d.user("carol") is None
    assert d._id_pool("uidNumber").get("uidNumber") == "1003"  # pool untouched


def test_mail_attributes(sess):
    _add(sess, cfg={"mailDomain": "example.com"}, mail=["carol", "c@example.org"],
         mail_local=["carol@local"], mail_to=["fw1@x.org", "fw2@x.org"])
    e = _entry(sess, "carol")
    assert e.values("mail") == ("carol@example.com", "c@example.org")
    assert e.values("mailLocalAddress") == ("carol@local",)
    assert e.values("mailRoutingAddress") == ("fw1@x.org,fw2@x.org",)  # single-valued
    assert e.has_object_class("inetLocalMailRecipient")


def test_custom_attributes_merge(sess):
    _add(sess, attrs=[("description", "Hello"), ("title", "Dr"), ("objectclass", "extensibleObject")])
    e = _entry(sess, "carol")
    assert (e.get("description"), e.get("title")) == ("Hello", "Dr")
    assert e.has_object_class("extensibleObject") and e.has_object_class("posixAccount")


def test_aix_user(sess):
    _add(sess, aix=True)
    e = _entry(sess, "carol")
    assert e.has_object_class("aixAuxAccount") and not e.has_object_class("inetOrgPerson")
    assert e.get("givenName") is None
    assert e.get("passwordChar") == "!"


# ---------------------------------------------------------- Samba users

def test_samba_user(sess):
    _add(sess, samba=True, home_drive="H", home_path="%U", profile_path="", logon_script=None,
         cfg={"userScript": "logon-%U.bat"})
    e = _entry(sess, "carol")
    assert e.has_object_class("sambaSamAccount")
    assert e.get("sambaSID") == f"{DOMAIN_SID}-3006"            # 2*1003 + 1000
    assert e.get("sambaPrimaryGroupSID") == f"{DOMAIN_SID}-513"
    assert e.get("sambaAcctFlags") == "[UX]"
    assert (e.get("sambaPwdCanChange"), e.get("sambaPwdMustChange")) == ("0", "2147483647")
    assert e.get("sambaNTPassword") == samba.NO_LM_HASH
    assert e.get("sambaHomeDrive") == "H:"
    assert e.get("sambaHomePath") == "carol"
    assert e.get("sambaProfilePath") is None                    # empty: not set
    assert e.get("sambaLogonScript") == "logon-carol.bat"      # from config
    assert e.get("displayName") == "carol"


def test_samba_password_policy_options(sess):
    _add(sess, samba=True, can_change=0, must_change=1)
    e = _entry(sess, "carol")
    assert (e.get("sambaPwdCanChange"), e.get("sambaPwdMustChange")) == ("2147483647", "0")
    assert e.get("sambaAcctFlags") == "[U]"
    _add(sess, name="dave", samba=True, must_change=1, acct_flags="[UD]")
    assert _entry(sess, "dave").get("sambaAcctFlags") == "[UD]"


def test_samba_needs_mapped_primary_group(sess):
    with pytest.raises(ModelError, match="not mapped to a Samba SID"):
        _add(sess, samba=True, group="staff")
    assert _dir(sess).user("carol") is None


def test_samba_sid_clash(sess):
    # uid 1000 -> RID 3000, which alice already has
    with pytest.raises(ModelError, match="already used by uid=alice"):
        _add(sess, samba=True, uid=1000, non_unique=True)
    assert _dir(sess).user("carol") is None


def test_with_smbpasswd(sess):
    calls = []
    _add(sess, samba=True, cfg={"with_smbpasswd": "1", "userSmbHome": "home-%U"},
         _callbacks={"smbpasswd": calls.append})
    assert calls == ["carol"]
    e = _entry(sess, "carol")
    assert not e.has_object_class("sambaSamAccount")  # smbpasswd adds it
    assert e.get("sambaHomePath") == "home-carol"


# ---------------------------------------------------------------- OUs

def test_missing_ous_need_confirmation(sess):
    asked = []
    with pytest.raises(ModelError, match="does not exist; nothing was created"):
        _add(sess, ou="ou=admin,ou=all",
             _callbacks={"confirm_ous": lambda dns: asked.append(dns) or False})
    assert asked == [[f"ou=all,{USERS}", f"ou=admin,ou=all,{USERS}"]]
    assert _dir(sess).user("carol") is None

    result = _add(sess, ou="ou=admin,ou=all", _callbacks={"confirm_ous": lambda dns: True})
    assert result.dn == f"uid=carol,ou=admin,ou=all,{USERS}"
    assert result.created_ous == [f"ou=all,{USERS}", f"ou=admin,ou=all,{USERS}"]


def test_existing_ou_needs_no_confirmation(sess):
    sess.add(f"ou=Staff,{USERS}", {"objectClass": ["organizationalUnit"], "ou": "Staff"})
    result = _add(sess, ou="Staff")  # default confirm_ous refuses
    assert result.dn == f"uid=carol,ou=Staff,{USERS}"
    assert result.created_ous == []


# ------------------------------------------------------------- machines

def test_posix_workstation(sess):
    result = _add(sess, name="ws02", kind="workstation", groups=["staff"])
    assert result.dn == "uid=ws02$,ou=Computers,dc=example,dc=com"
    e = _entry(sess, "ws02$")
    assert set(e.values("objectClass")) == {"top", "account", "posixAccount"}
    assert (e.get("gidNumber"), e.get("homeDirectory"), e.get("loginShell")) == (
        "515", "/nonexistent", "/bin/false")
    assert "ws02$" not in Directory(sess, CONFIG).group("staff").values("memberUid")


def test_posix_workstation_needs_no_mapping():
    s = make_session()  # no Domain Computers group at all
    assert _add(s, name="ws02", kind="workstation").gid == 515


def test_samba_workstation(sess):
    _add(sess, name="ws02", kind="workstation-samba", _callbacks={"now": lambda: 1234.5})
    e = _entry(sess, "ws02$")
    assert e.get("sambaAcctFlags") == "[W          ]"
    assert e.get("sambaSID") == f"{DOMAIN_SID}-3006"
    assert e.get("sambaPrimaryGroupSID") == f"{DOMAIN_SID}-515"
    assert e.get("sambaPwdLastSet") == "1234"
    assert e.get("sambaDomainName") == "DOMSMB"
    assert e.get("displayName") == "ws02$"


def test_trust_account(sess):
    _add(sess, name="otherdom", kind="trust", trust_password="password")
    e = _entry(sess, "otherdom$")
    assert e.get("sambaAcctFlags") == "[I          ]"
    assert e.get("sambaNTPassword") == "8846F7EAEE8FB117AD06BDD830B7586C"
    assert e.get("sambaLMPassword") == samba.NO_LM_HASH  # lanmanPassword off


# ------------------------------------------------------------ home dirs

def _owner(path):
    st = os.lstat(path)
    return st.st_uid, st.st_gid


def test_create_home_from_skeleton(tmp_path):
    skel = tmp_path / "skel"
    (skel / ".config").mkdir(parents=True)
    (skel / ".profile").write_text("x")
    (skel / ".link").symlink_to(".profile")
    home = tmp_path / "home" / "carol"
    home.parent.mkdir()
    me = (os.getuid(), os.getgid())
    accounts.create_home(str(home), str(skel), *me, 0o750)
    assert (home / ".profile").read_text() == "x"
    assert (home / ".link").is_symlink()
    assert stat.S_IMODE(home.stat().st_mode) == 0o750
    assert all(_owner(p) == me for p in [home, home / ".config", home / ".link"])


def test_create_home_without_skeleton(tmp_path, caplog):
    home = tmp_path / "carol"
    accounts.create_home(str(home), str(tmp_path / "noskel"), os.getuid(), os.getgid(), 0o700)
    assert home.is_dir() and list(home.iterdir()) == []
    assert "does not exist" in caplog.text


def test_create_home_existing_only_warns(tmp_path, caplog):
    accounts.create_home(str(tmp_path), None, os.getuid(), os.getgid(), 0o700)
    assert "already exists" in caplog.text
