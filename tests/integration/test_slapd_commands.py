# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Every command against a real OpenLDAP server (see conftest.py).

What these add over the unit tests: the server checks the schema of every
entry and modification we send, real binds verify the password hashes we
write, ACLs apply to the self-service commands, and the server's own
semantics replace the ldap3 mock's (atomic modifies, rename + move,
replacing an attribute with no values).
"""
import threading

import pytest

from slapd_helpers import (AD, CAFILE, DOMAIN_SID, SUFFIX, URI, can_bind, directory, memory_config,
                           write_config)
from smbldap_tools import passwords, samba
from smbldap_tools.cli import common, main
from smbldap_tools.ldap_client import LdapClient, LdapError
from smbldap_tools.models import Directory

pytestmark = pytest.mark.skipif(AD, reason="slapd tests (the AD server has test_ad.py)")

USERS = f"ou=Users,{SUFFIX}"
GROUPS = f"ou=Groups,{SUFFIX}"


def run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def user(name):
    d = directory()
    try:
        return d.user(name)
    finally:
        d.session.close()


def group(name):
    d = directory()
    try:
        return d.group(name)
    finally:
        d.session.close()


def members(name):
    """Member names of a group in either schema (memberUid or member DNs)."""
    return tuple(directory().member_names(group(name)))


# --------------------------------------------------------------- populate

def test_populate_creates_tree_and_rerun_is_harmless(populated, capsys):
    d = directory()
    try:
        assert d.user("root").get("sambaSID") == f"{DOMAIN_SID}-500"
        assert d.member_names(d.group("Domain Admins")) == ["root"]
        assert d.next_uid() == 1000
    finally:
        d.session.close()
    rc, out, _ = run(capsys, "populate", "--no-admin-password")
    assert rc == 0 and "adding new entry" not in out
    d = directory()
    try:
        assert d.next_uid() == 1001  # counter not reset by the second run
    finally:
        d.session.close()


def test_populate_export_import_round_trip(populated, tmp_path, capsys):
    from slapd_helpers import wipe
    ldif_file = tmp_path / "base.ldif"
    assert run(capsys, "populate", "-e", str(ldif_file))[0] == 0
    wipe()
    assert run(capsys, "populate", "-i", str(ldif_file), "--no-admin-password")[0] == 0
    assert user("nobody").get("sambaAcctFlags") == "[NUD        ]"


# ------------------------------------------------------------- user add

def test_user_add_samba_user_passes_schema(populated, capsys):
    rc, _, err = run(capsys, "user", "add", "-a", "-N", "Carol", "-S", "Smith",
                     "-G", "Domain Admins", "-M", "carol,c.smith@example.org",
                     "-O", "carol@local", "-T", "fw1@x.org,fw2@x.org",
                     "-Z", "description=Test user", "carol")
    assert (rc, err) == (0, "")
    e = user("carol")
    assert e.has_object_class("sambaSamAccount") and e.has_object_class("inetLocalMailRecipient")
    assert e.get("sambaSID") == f"{DOMAIN_SID}-1001"  # sambaNextRid 1000 = latest RID
    assert e.get("sambaHomePath") == chr(92) * 2 + "PDC" + chr(92) + "carol"
    assert e.values("mail") == ("carol@example.com", "c.smith@example.org")
    # misc.schema declares mailRoutingAddress SINGLE-VALUE: read from the server
    assert e.values("mailRoutingAddress") == ("fw1@x.org,fw2@x.org",)
    assert "carol" in members("Domain Admins")


def test_user_add_computer_accounts(populated, capsys, answers):
    assert run(capsys, "user", "add", "-w", "ws01")[0] == 0
    assert run(capsys, "user", "add", "-W", "ws02")[0] == 0
    answers("trustpw", "trustpw")
    assert run(capsys, "user", "add", "-i", "otherdom")[0] == 0
    assert user("ws02$").get("sambaAcctFlags") == "[W          ]"
    assert user("otherdom$").get("sambaNTPassword") == samba.nt_hash("trustpw")


def test_schema_violation_creates_nothing(populated, capsys):
    # the AIX schema is not loaded: the single add is rejected as a whole
    rc, _, err = run(capsys, "user", "add", "-b", "dave")
    assert rc == 1 and "LDAP error" in err
    assert user("dave") is None


# --------------------------------------------------------------- passwd

@pytest.mark.parametrize("scheme", [
    "SSHA", "SMD5", "SHA", "MD5",
    # the client hashes CRYPT itself: macOS has no libcrypt, so run this one
    # on Linux (make test-integration-in-container)
    pytest.param("CRYPT", marks=pytest.mark.skipif(not passwords.crypt_available(),
                                                   reason="no libcrypt on this platform")),
    "CLEARTEXT", "exop"])
def test_passwd_hashes_verify_with_real_bind(populated, tmp_path, monkeypatch, capsys,
                                             as_root, answers, scheme):
    write_config(tmp_path, monkeypatch, hash_encrypt=scheme)
    assert run(capsys, "user", "add", "-a", "carol")[0] == 0
    answers("S3cret pw", "S3cret pw")
    rc, out, err = run(capsys, "passwd", "carol")
    assert rc == 0, err
    dn = user("carol").dn
    assert can_bind(dn, "S3cret pw")
    assert not can_bind(dn, "wrong")
    assert user("carol").get("sambaNTPassword") == samba.nt_hash("S3cret pw")


def test_self_service_passwd_and_user_info(populated, monkeypatch, capsys, as_root, answers):
    answers("n")
    rc, _, err = run(capsys, "user", "add", "-a", "-o", "ou=staff", "carol")
    assert rc == 1 and "does not exist; nothing was created" in err
    answers("y")
    assert run(capsys, "user", "add", "-a", "-o", "ou=staff", "carol")[0] == 0
    answers("first-pw", "first-pw")
    assert run(capsys, "passwd", "carol")[0] == 0

    # now as carol herself: DN found by anonymous search (she lives in a sub-OU)
    monkeypatch.setattr(common, "is_root", lambda: False)
    monkeypatch.setattr(common, "current_login", lambda: "carol")
    answers("first-pw", "second-pw", "second-pw")
    rc, _, err = run(capsys, "passwd")
    assert rc == 0, err
    dn = f"uid=carol,ou=staff,{USERS}"
    assert can_bind(dn, "second-pw") and not can_bind(dn, "first-pw")

    answers("wrong")
    rc, _, err = run(capsys, "passwd")
    assert rc == 1 and "authentication failure" in err

    from smbldap_tools import userinfo
    monkeypatch.setattr(userinfo, "allowed_shells", lambda: ["/bin/bash", "/bin/zsh"])
    answers("second-pw")
    rc, out, err = run(capsys, "user", "info", "-w", "555-1234", "-s", "/bin/zsh")
    assert rc == 0, err
    e = user("carol")
    assert (e.get("telephoneNumber"), e.get("loginShell")) == ("555-1234", "/bin/zsh")

    # the ACL does not let carol change her uidNumber: only listed attributes
    with LdapClient(memory_config()).connect_as(dn, "second-pw") as s:
        with pytest.raises(LdapError, match="insufficientAccessRights"):
            s.modify(dn, [("replace", "uidNumber", ["0"])])


# ------------------------------------------------------------- user mod

def test_user_mod_rename_move_and_attributes(populated, capsys, as_root, answers):
    assert run(capsys, "user", "add", "-G", "Domain Admins", "-Z", "title=Dr", "dave")[0] == 0
    answers("y")
    rc, _, err = run(capsys, "user", "mod", "-r", "david", "--ou", "admins", "-a",
                     "-Z", "-title", "-e", "2031-06-30", "dave")
    assert rc == 0, err
    e = user("david")
    assert e.dn == f"uid=david,ou=admins,{USERS}"     # rename + move on a real server
    assert e.get("title") is None                      # replace with no values = delete
    assert e.has_object_class("sambaSamAccount") and e.get("sambaKickoffTime")
    assert (e.get("cn"), e.get("sn"), e.get("givenName")) == ("david", "david", "david")
    assert members("Domain Admins") == ("root", "david")


def test_user_mod_lock_unlock_and_groups(populated, capsys, as_root, answers):
    assert run(capsys, "user", "add", "-a", "erin")[0] == 0
    answers("pw-erin", "pw-erin")
    assert run(capsys, "passwd", "erin")[0] == 0
    dn = user("erin").dn
    assert run(capsys, "user", "mod", "-L", "-I", "erin")[0] == 0
    assert not can_bind(dn, "pw-erin")
    assert "D" in user("erin").get("sambaAcctFlags")
    assert run(capsys, "user", "mod", "-U", "-J", "-G", "+Domain Users", "erin")[0] == 0
    assert can_bind(dn, "pw-erin")
    assert "erin" in members("Domain Users")


# --------------------------------------------------------- user del/show

def test_user_show_list_and_del(populated, capsys):
    assert run(capsys, "user", "add", "-G", "Domain Admins", "frank")[0] == 0
    rc, out, _ = run(capsys, "user", "show", "frank")
    assert rc == 0 and out.startswith(f"dn: uid=frank,{USERS}")
    rc, out, _ = run(capsys, "user", "list", "-u")
    assert "frank" in out and "nobody" in out
    assert run(capsys, "user", "del", "frank")[0] == 0
    assert user("frank") is None
    assert members("Domain Admins") == ("root",)


# ---------------------------------------------------------------- groups

def test_group_commands(populated, capsys):
    rc, out, _ = run(capsys, "group", "add", "-a", "-t", "local", "-p", "-m", "root", "devs")
    assert rc == 0 and out.strip() == "1000"
    assert group("devs").get("sambaSID") == f"{DOMAIN_SID}-1001"  # next RID from the counter
    assert run(capsys, "user", "add", "gina")[0] == 0
    assert run(capsys, "group", "mod", "-m", "gina,root", "-n", "developers", "devs")[0] == 0
    g = group("developers")
    assert g.dn == f"cn=developers,{GROUPS}"
    assert g.get("displayName") == "developers"
    assert set(members("developers")) == {"gina", "root"}
    assert run(capsys, "group", "mod", "-x", "root", "developers")[0] == 0
    assert members("developers") == ("gina",)
    rc, out, _ = run(capsys, "group", "list", "-dtS", "dev*")
    assert "developers" in out and "local" in out
    assert run(capsys, "group", "del", "developers")[0] == 0
    assert group("developers") is None


# ------------------------------------------------------------- counters

def test_stale_swap_is_rejected_by_the_server(populated):
    d = directory()
    try:
        pool = d._id_pool("uidNumber")
        assert d.session.swap_value(pool.dn, "uidNumber", "1000", "1001") is True
        # another client still holding the old value loses, nothing changes
        assert d.session.swap_value(pool.dn, "uidNumber", "1000", "1001") is False
        assert d._id_pool("uidNumber").values("uidNumber") == ("1001",)
    finally:
        d.session.close()


def test_concurrent_uid_allocation_is_unique(populated):
    results, errors = [], []

    def worker():
        d = directory()
        try:
            for _ in range(10):
                results.append(d.next_uid())
        except Exception as exc:  # noqa: BLE001 - reported below
            errors.append(exc)
        finally:
            d.session.close()

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert sorted(results) == list(range(1000, 1040))


# ------------------------------------------------------- connections

def test_starttls_without_verification(populated, tmp_path, monkeypatch, capsys):
    write_config(tmp_path, monkeypatch, ldapTLS="1", verify="none")
    rc, out, _ = run(capsys, "user", "show", "root")
    assert rc == 0 and "uid: root" in out
    with LdapClient(memory_config(ldapTLS="1", verify="none")).connect_master() as s:
        assert s.conn.tls_started


@pytest.mark.skipif(not CAFILE, reason="TEST_LDAP_CAFILE not set")
def test_starttls_verified_with_ca(populated):
    # Verification needs a DNS name: ldap3 does not match IP addresses
    # against the certificate's IP subjectAltName entries.
    uri = URI.replace("127.0.0.1", "localhost")
    good = memory_config(uri=uri, ldapTLS="1", verify="require", cafile=CAFILE)
    with LdapClient(good).connect_master() as s:
        assert s.conn.tls_started
    other_ca = memory_config(uri=uri, ldapTLS="1", verify="require",
                             cafile="/etc/ssl/certs/ca-certificates.crt")
    with pytest.raises(LdapError):
        LdapClient(other_ca).connect_master()


def test_slave_failure_falls_back_to_master(populated, tmp_path, monkeypatch, capsys, caplog):
    write_config(tmp_path, monkeypatch, slaveLDAP="ldap://127.0.0.1:1/")
    rc, out, _ = run(capsys, "user", "show", "root")
    assert rc == 0 and "uid: root" in out
    assert "trying the master" in caplog.text


def test_wrong_admin_password_is_an_ldap_error(populated, tmp_path, monkeypatch, capsys):
    conf = write_config(tmp_path, monkeypatch)
    (conf.parent / "smbldap_bind.conf").write_text(
        'masterDN="cn=Manager,dc=example,dc=com"' + chr(10) + 'masterPw="nope"' + chr(10))
    rc, _, err = run(capsys, "user", "show", "root")
    assert rc == 1 and "LDAP error" in err


def test_directory_helper_sanity(populated):
    d = Directory(LdapClient(memory_config()).connect_master(), memory_config().values)
    try:
        assert d.rid_base() is None  # populate uses sambaNextRid by default
    finally:
        d.session.close()
