# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""ldapSchema="ad" against a Samba AD DC (tests/integration/ad, standing in
for a Windows DC): the server checks the AD schema of what the tools write,
enforces its password rules (unicodePwd only over LDAPS), maintains member /
memberOf links itself, and accepts simple binds the way SSSD makes them."""
import pytest

from slapd_helpers import AD, AD_OU, AD_POOL, admin_session, can_bind, directory
from smbldap_tools.cli import common, main

pytestmark = pytest.mark.skipif(not AD, reason="needs the AD server "
                                "(make test-integration runs it)")

PW = "Test-Pass-1!"
PW2 = "Test-Pass-2!"


def run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def entry(dn, attrs=("*",)):
    with admin_session() as s:
        found = s.search(dn, "(objectClass=*)", scope="base", attrs=list(attrs),
                         missing_ok=True)
    return found[0] if found else None


def user(name):
    d = directory()
    try:
        return d.user(name)
    finally:
        d.session.close()


def set_password(capsys, monkeypatch, name, password=PW):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(password + chr(10)))
    return run(capsys, "passwd", "-p", name)


def test_populate_sets_the_counters(populated, capsys):
    pool = entry(AD_POOL, ["msSFU30MaxUidNumber", "msSFU30MaxGidNumber"])
    assert pool.get("msSFU30MaxUidNumber") == "1000"
    assert pool.get("msSFU30MaxGidNumber") == "1000"
    rc, out, _ = run(capsys, "populate", "--no-admin-password")
    assert rc == 0 and "already set" in out


def test_account_lifecycle(populated, capsys, monkeypatch, as_root):
    assert run(capsys, "group", "add", "devs")[0] == 0               # empty: fine in AD
    rc, _, err = run(capsys, "user", "add", "-G", "devs", "-N", "Dave", "-S", "Doe", "dave")
    assert rc == 0, err
    dave = user("dave")
    assert dave.dn == f"CN=dave,{AD_OU}"
    assert (dave.get("uidNumber"), dave.get("unixHomeDirectory")) == ("1000", "/home/dave")
    assert dave.get("userAccountControl") == "514"
    assert not dave.has_object_class("posixAccount")
    # AD computes memberOf from the group's member link
    assert entry(dave.dn, ["memberOf"]).values("memberOf") == (f"CN=devs,{AD_OU}",)

    rc, _, err = set_password(capsys, monkeypatch, "dave")
    assert rc == 0, err
    assert run(capsys, "user", "mod", "-J", "dave")[0] == 0
    assert can_bind("dave@example.com", PW)                         # what SSSD does
    assert can_bind(dave.dn, PW) and not can_bind(dave.dn, "wrong")

    # the user changes their own password (delete old + add new)
    monkeypatch.setattr(common, "is_root", lambda: False)
    monkeypatch.setattr(common, "current_login", lambda: "dave")
    answers = iter([PW, PW2, PW2])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    rc, _, err = run(capsys, "passwd")
    assert rc == 0, err
    assert can_bind("dave@example.com", PW2) and not can_bind("dave@example.com", PW)
    monkeypatch.setattr(common, "is_root", lambda: True)

    rc, _, err = run(capsys, "user", "mod", "-r", "david", "-e", "2031-01-01", "-B", "1",
                     "-s", "/bin/zsh", "dave")
    assert rc == 0, err
    david = user("david")
    assert david.dn == f"CN=david,{AD_OU}"                          # the CN was the login
    assert david.get("userPrincipalName") == "david@example.com"
    assert david.get("loginShell") == "/bin/zsh" and david.get("pwdLastSet") == "0"
    assert int(david.get("accountExpires")) > 0
    # AD rewrote the group's member link itself
    assert entry(f"CN=devs,{AD_OU}", ["member"]).values("member") == (david.dn,)

    assert run(capsys, "user", "del", "david")[0] == 0
    assert entry(f"CN=devs,{AD_OU}", ["member"]).values("member") == ()   # empty group stays
    assert run(capsys, "group", "del", "devs")[0] == 0


def test_full_name_cn_is_kept_on_rename(populated, capsys):
    with admin_session() as s:
        s.add(f"CN=Erin Example,{AD_OU}", {
            "objectClass": ["top", "person", "organizationalPerson", "user"],
            "sAMAccountName": "erin", "uidNumber": "4711", "gidNumber": "10000",
            "unixHomeDirectory": "/home/erin", "userAccountControl": "514"})
    rc, _, err = run(capsys, "user", "mod", "-r", "erinx", "erin")
    assert rc == 0, err
    assert user("erinx").dn == f"CN=Erin Example,{AD_OU}"


def test_groups_and_lists(populated, capsys):
    assert run(capsys, "user", "add", "gina")[0] == 0
    assert run(capsys, "group", "add", "-m", "gina", "-g", "4242", "team")[0] == 0
    team = entry(f"CN=team,{AD_OU}")
    assert team.get("sAMAccountName") == "team" and team.get("groupType") == "-2147483646"
    assert run(capsys, "group", "mod", "-x", "gina", "-n", "crew", "team")[0] == 0
    crew = entry(f"CN=crew,{AD_OU}")
    assert crew.get("sAMAccountName") == "crew" and crew.values("member") == ()
    rc, out, _ = run(capsys, "user", "list", "-l")
    assert rc == 0 and "gina" in out and "disabled" in out
    rc, out, _ = run(capsys, "group", "list")
    assert rc == 0 and "crew" in out and "4242" in out
    rc, out, _ = run(capsys, "user", "show", "gina")
    assert rc == 0 and "sAMAccountName: gina" in out


def test_unsupported_and_validate(populated, capsys):
    rc, _, err = run(capsys, "user", "add", "-a", "hal")
    assert rc == 2 and 'not supported with ldapSchema="ad"' in err
    assert user("hal") is None
    assert run(capsys, "config", "validate")[0] == 0
