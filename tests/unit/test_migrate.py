# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""smbldap migrate ... (the Perl doc/migration_scripts) against the mock directory."""
import pytest

from conftest import CONFIG, DOMAIN_SID, NL, SUFFIX, invalidated
from smbldap_tools import migrate
from smbldap_tools.cli import main
from smbldap_tools.models import Directory
from test_accounts import add_mapped_groups

CR = chr(13)
USERS = f"ou=Users,{SUFFIX}"
NT = "8846F7EAEE8FB117AD06BDD830B7586C"
LM = "E52CAC67419A9A224A3B108F3FA6CB6D"


@pytest.fixture
def ldap(mock_ldap):
    add_mapped_groups(mock_ldap)
    return mock_ldap


def run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def write(tmp_path, name, *lines):
    path = tmp_path / name
    path.write_text(NL.join(lines) + NL)
    return str(path)


def entry(sess, dn):
    found = sess.search(dn, "(objectClass=*)", scope="base", missing_ok=True)
    return found[0] if found else None


def user(sess, name):
    return Directory(sess, CONFIG).user(name)


def group(sess, name):
    return Directory(sess, CONFIG).group(name)


# ----------------------------------------------------------- unix-accounts

def test_passwd_and_shadow(ldap, tmp_path, capsys):
    passwd = write(tmp_path, "passwd",
                   "# comment", "+nisuser::::::", "",
                   "carol:x:1500:100:Carol Smith,Room 1,,:/home/carol:/bin/zsh",
                   "bob:x:1001:513::/home/bob2:/bin/sh")
    shadow = write(tmp_path, "shadow", "carol:$6$salt$hash:19000:0:99999:7:::",
                   "other:*:19000::::::")
    rc, out, err = run(capsys, "migrate", "unix-accounts", "-P", passwd, "-S", shadow)
    assert (rc, out, err) == (0, "", "")
    carol = entry(ldap, f"uid=carol,{USERS}")
    assert set(carol.values("objectClass")) == {"posixAccount", "inetOrgPerson", "shadowAccount"}
    assert carol.get("cn") == "Carol Smith" and carol.get("sn") == "Smith"
    assert carol.get("gecos") == "Carol Smith,Room 1,,"
    assert carol.get("userPassword") == "{crypt}$6$salt$hash"   # "x" in passwd is skipped
    assert (carol.get("uidNumber"), carol.get("loginShell")) == ("1500", "/bin/zsh")
    assert carol.get("shadowMin") == "0"          # Perl dropped "0" values
    assert carol.get("shadowMax") == "99999" and carol.get("shadowExpire") is None
    bob = user(ldap, "bob")
    assert bob.get("homeDirectory") == "/home/bob2" and bob.get("loginShell") == "/bin/sh"
    assert bob.get("userPassword") == "{SSHA}!locked"   # untouched
    assert bob.get("shadowMax") == "90"                 # nothing is removed
    assert entry(ldap, f"uid=other,{USERS}") is None
    assert invalidated(ldap) == [(["bob", "carol"], [], False)]


def test_shadow_only_creates_account_entries(ldap, tmp_path, capsys):
    shadow = write(tmp_path, "shadow", "dave:!:19000:0:99999:7:::")
    assert run(capsys, "migrate", "unix-accounts", "-S", shadow)[0] == 0
    dave = entry(ldap, f"uid=dave,{USERS}")
    assert set(dave.values("objectClass")) == {"account", "shadowAccount"}
    assert dave.get("userPassword") == "{crypt}!"


def test_master_passwd(ldap, tmp_path, capsys):
    master = write(tmp_path, "master.passwd",
                   "erin:$1$abc$def:1501:100::0:0:Erin E:/home/erin:/bin/sh")
    assert run(capsys, "migrate", "unix-accounts", "-M", master)[0] == 0
    erin = entry(ldap, f"uid=erin,{USERS}")
    assert erin.has_object_class("shadowAccount") and erin.has_object_class("posixAccount")
    assert erin.get("userPassword") == "{crypt}$1$abc$def"
    assert erin.get("cn") == "Erin E"


def test_samba_mapping_and_sid_conflict(ldap, tmp_path, capsys, caplog):
    passwd = write(tmp_path, "passwd", "carol:x:1500:100::/home/carol:/bin/sh",
                   "zed:x:1000:100::/home/zed:/bin/sh")
    assert run(capsys, "migrate", "unix-accounts", "-a", "-P", passwd)[0] == 0
    carol = entry(ldap, f"uid=carol,{USERS}")
    assert carol.has_object_class("sambaSamAccount")
    assert carol.get("sambaSID") == f"{DOMAIN_SID}-4000"     # 2 * 1500 + 1000
    zed = entry(ldap, f"uid=zed,{USERS}")
    assert not zed.has_object_class("sambaSamAccount")      # alice owns -3000
    assert "already used by uid=alice" in caplog.text


def test_dry_run_prints_ldif_and_writes_nothing(ldap, tmp_path, capsys):
    passwd = write(tmp_path, "passwd", "carol:x:1500:100::/home/carol:/bin/sh")
    rc, out, _ = run(capsys, "migrate", "unix-accounts", "-n", "-v", "-a", "-P", passwd)
    assert rc == 0
    assert out.splitlines()[0] == f"dn: uid=carol,{USERS}"
    assert "objectClass: sambaSamAccount" in out and f"sambaSID: {DOMAIN_SID}-4000" in out
    assert entry(ldap, f"uid=carol,{USERS}") is None
    assert ldap.calls == [False] and invalidated(ldap) == []


def test_delete_class_recreates_entry(ldap, tmp_path, capsys):
    ldap.add(f"uid=frank,{USERS}", {"objectClass": ["account"], "uid": "frank",
                                    "description": "from pdbedit"})
    passwd = write(tmp_path, "passwd", "frank:x:1502:100:Frank F:/home/frank:/bin/sh")
    assert run(capsys, "migrate", "unix-accounts", "-d", "account", "-P", passwd)[0] == 0
    frank = entry(ldap, f"uid=frank,{USERS}")
    assert set(frank.values("objectClass")) == {"posixAccount", "inetOrgPerson"}
    assert frank.get("description") == "from pdbedit"


def test_bad_lines_are_reported_and_skipped(ldap, tmp_path, capsys, caplog):
    passwd = write(tmp_path, "passwd", "broken:x:1", "carol:x:1500:100::/home/carol:/bin/sh")
    assert run(capsys, "migrate", "unix-accounts", "-P", passwd)[0] == 1
    assert "broken: not a passwd line" in caplog.text
    assert entry(ldap, f"uid=carol,{USERS}") is not None


@pytest.mark.parametrize("argv, message", [
    (["migrate", "unix-accounts"], "-P, -S or -M"),
    (["migrate", "unix-accounts", "-M", "a", "-P", "b"], "cannot be combined"),
    (["migrate", "unix-groups"], "-G"),
])
def test_unix_usage_errors(ldap, capsys, argv, message):
    rc, _, err = run(capsys, *argv)
    assert rc == 2 and message in err and ldap.calls == []


# ------------------------------------------------------------- unix-groups

def test_groups(ldap, tmp_path, capsys):
    groups = write(tmp_path, "group", "devs:x:2000:carol,dave,carol", "staff:x:1000:",
                   "empty:x:2001:")
    assert run(capsys, "migrate", "unix-groups", "-G", groups)[0] == 0
    devs = group(ldap, "devs")
    assert devs.get("gidNumber") == "2000" and devs.values("memberUid") == ("carol", "dave")
    assert devs.get("userPassword") is None
    assert group(ldap, "staff").values("memberUid") == ("alice", "bob")   # kept
    assert group(ldap, "empty") is not None
    assert invalidated(ldap) == [(["carol", "dave"], ["devs", "empty", "staff"], False)]


def test_groups_samba_mapping(ldap, tmp_path, capsys):
    groups = write(tmp_path, "group", "devs:x:2000:carol")
    assert run(capsys, "migrate", "unix-groups", "-a", "-G", groups)[0] == 0
    devs = group(ldap, "devs")
    assert devs.has_object_class("sambaGroupMapping")
    assert devs.get("sambaSID") == f"{DOMAIN_SID}-5001"      # 2 * 2000 + 1001
    assert devs.get("sambaGroupType") == "2"


# --------------------------------------------------------- pwdump-accounts

PWDUMP = [
    f"Administrator:500:{LM}:{NT}:::",
    f"carol:1105:{LM}:{NT}:J" + chr(233) + "r" + chr(244) + "me Tournier::",
    f"alice:1106:{LM}:{NT}:::",
    f"ws02$:1107:{LM}:{NT}:::",
    f"ws01$:1108:{LM}:{NT}:::",
    "nopw:1109:NO PASSWORD*********************:NO PASSWORD*********************:::",
]


def test_pwdump_accounts(ldap, tmp_path, capsys, caplog):
    dump = write(tmp_path, "pwdump", *PWDUMP)
    rc, out, err = run(capsys, "migrate", "pwdump-accounts", "-A", "-s /bin/zsh", dump)
    assert rc == 0, err
    assert "Administrator seems to be a special Win account (rid=500)" in err
    assert "smbldap user add -a -s /bin/zsh carol" in err
    assert "processed: all=6 user=4 machine=2" in err
    assert "created: all=3 user=2 machine=1" in err
    assert "updated: all=2 user=1 machine=1" in err
    assert "special users skipped: 1" in err
    carol = user(ldap, "carol")
    assert carol.get("sambaNTPassword") == NT and carol.get("sambaLMPassword") == "X" * 32
    assert carol.get("gecos") == "Jerome Tournier" and carol.get("loginShell") == "/bin/zsh"
    assert user(ldap, "alice").get("sambaNTPassword") == NT
    ws02 = user(ldap, "ws02$")   # user add -w: a POSIX-only computer account, as in Perl
    assert ws02.has_object_class("posixAccount") and ws02.get("sambaNTPassword") is None
    assert user(ldap, "ws01$").get("sambaNTPassword") == NT
    assert user(ldap, "nopw").get("sambaNTPassword") == "X" * 32   # from user add
    assert "nopw: no NT hash in the dump" in caplog.text


def test_pwdump_lanman_and_existing_posix_account(ldap, tmp_path, capsys, caplog, monkeypatch):
    from smbldap_tools.cli import common
    load = common.load

    def with_lanman(args, require_bind=True):
        cfg = load(args, require_bind)
        cfg.values.lanmanPassword = "1"
        return cfg
    monkeypatch.setattr(common, "load", with_lanman)
    dump = write(tmp_path, "pwdump", f"alice:1106:{LM}:{NT}:::", f"bob:1107:{LM}:{NT}:::")
    assert run(capsys, "migrate", "pwdump-accounts", dump)[0] == 1
    assert user(ldap, "alice").get("sambaLMPassword") == LM
    assert "exists without sambaSamAccount" in caplog.text


def test_pwdump_no_create_no_update(ldap, tmp_path, capsys):
    dump = write(tmp_path, "pwdump", *PWDUMP[1:3])
    rc, out, _ = run(capsys, "migrate", "pwdump-accounts", "-C", "-U", dump)
    assert rc == 0
    assert out.splitlines() == PWDUMP[1:3]
    assert user(ldap, "carol") is None
    assert user(ldap, "alice").get("sambaNTPassword") == NT   # unchanged mock value


def test_pwdump_people_or_computers_only(ldap, tmp_path, capsys):
    dump = write(tmp_path, "pwdump", *PWDUMP[3:4], *PWDUMP[1:2])
    _, _, err = run(capsys, "migrate", "pwdump-accounts", "-a", "-C", dump)
    assert "ignoring ws02$" in err
    _, _, err = run(capsys, "migrate", "pwdump-accounts", "-w", "-C", dump)
    assert "ignoring carol" in err


# ----------------------------------------------------------- pwdump-groups

def net_group(name, *member_lines):
    return CR + NL.join([f"Group name     {name}", "Comment        some text", "",
                         "Members", "", "-" * 79, *member_lines,
                         "The command completed successfully.", ""]).replace(NL, CR + NL)


def test_parse_group_dumps():
    text = net_group("Domain Admins", "Administrator            bob", "*Print Operators") + \
        net_group("Empty")
    dumps = migrate.parse_group_dumps(text)
    assert [(g.name, g.comment, g.members) for g in dumps] == [
        ("Domain Admins", "some text", ["Administrator", "bob", "*Print Operators"]),
        ("Empty", "some text", [])]


def test_pwdump_groups(ldap, tmp_path, capsys, caplog):
    dump = tmp_path / "groups.txt"
    dump.write_text(net_group("Domain Admins", "bob   carol", "*staff    *nosuch") +
                    net_group("Print Operators", "dave"))
    rc, out, err = run(capsys, "migrate", "pwdump-groups", "-r", str(dump))
    assert rc == 0, err
    assert group(ldap, "Domain Admins").values("memberUid") == ("alice", "bob", "carol")
    assert group(ldap, "Print Operators").values("memberUid") == ("dave",)
    assert "Group Domain Admins now has 3 member(s)" in err
    assert "nested group not added: nosuch" in caplog.text


def test_pwdump_groups_nested_without_r(ldap, tmp_path, capsys, caplog):
    dump = tmp_path / "groups.txt"
    dump.write_text(net_group("staff", "*Domain Admins", "carol"))
    assert run(capsys, "migrate", "pwdump-groups", str(dump))[0] == 0
    assert group(ldap, "staff").values("memberUid") == ("alice", "bob", "carol")
    assert "nested group not added: Domain Admins" in caplog.text


def test_pwdump_groups_no_create(ldap, tmp_path, capsys):
    dump = tmp_path / "groups.txt"
    dump.write_text(net_group("New Group", "a  b  c  d  e  f"))
    rc, out, _ = run(capsys, "migrate", "pwdump-groups", "-C", str(dump))
    assert rc == 0
    assert out.splitlines() == ["not created:", "Group name New Group", "Members",
                                "a b c d e", "f"]
    assert group(ldap, "New Group") is None


def test_ascii_gecos():
    assert migrate.ascii_gecos("J" + chr(233) + "r" + chr(244) + "me " + chr(199) + "a") == \
        "Jerome Ca"


def test_empty_user_name_is_a_warning_not_a_crash(ldap, tmp_path, capsys, caplog):
    passwd = write(tmp_path, "passwd", ":x:1500:100::/home/x:/bin/sh",
                   "carol:x:1500:100::/home/carol:/bin/sh")
    rc, _, _ = run(capsys, "migrate", "unix-accounts", "-P", passwd)
    assert rc == 1
    assert "empty user name" in caplog.text
    assert entry(ldap, f"uid=carol,{USERS}") is not None


def test_pwdump_nested_commands_keep_the_config_option(ldap, tmp_path, capsys, conf,
                                                        monkeypatch):
    # `smbldap -c FILE migrate pwdump-...` spawns `user add` / `group add` via
    # main(); those calls must get the same -c, like user add -P does.
    import smbldap_tools.cli as cli_pkg
    real_main = cli_pkg.main
    seen = []

    def spy(argv):
        seen.append(list(argv))
        return real_main(argv)
    monkeypatch.setattr(cli_pkg, "main", spy)

    dump = write(tmp_path, "pwdump", f"carol:1105:{LM}:{NT}:::")
    rc, _, err = run(capsys, "-c", str(conf), "migrate", "pwdump-accounts", dump)
    assert rc == 0, err
    assert seen == [["-c", str(conf), "user", "add", "-a", "carol"]]
    assert f"smbldap -c {conf} user add -a carol" in err

    dump2 = tmp_path / "groups.txt"
    dump2.write_text(net_group("New Group", "bob"))
    seen.clear()
    rc, _, err = run(capsys, "-c", str(conf), "migrate", "pwdump-groups", str(dump2))
    assert rc == 0, err
    assert seen == [["-c", str(conf), "group", "add", "New Group"]]
    assert group(ldap, "New Group").values("memberUid") == ("bob",)
