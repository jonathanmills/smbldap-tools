# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

import pytest

from smbldap_tools import samba
from smbldap_tools.samba import (NO_LM_HASH, group_rid, lm_hash, make_sid, nt_hash,
                                 password_hash_samba, split_sid, user_rid)

DOMAIN = "S-1-5-21-2252255531-4061614174-2474224977"


@pytest.mark.parametrize("data, digest", [
    (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
    (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
    (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
    (b"message digest", "d9130a8164549fe818874806e1c7014b"),
    (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
    (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536"),
])
def test_pure_md4_rfc1320_vectors(data, digest):
    assert samba._md4_pure(data).hex() == digest


def test_md4_falls_back_when_hashlib_lacks_it(monkeypatch):
    def no_md4(*a, **k):
        raise ValueError("unsupported hash type md4")
    monkeypatch.setattr(samba.hashlib, "new", no_md4)
    assert samba.md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"


def test_nt_hash_vectors():
    assert nt_hash("password") == "8846F7EAEE8FB117AD06BDD830B7586C"
    assert nt_hash("") == "31D6CFE0D16AE931B73C59D7E0C089C0"


def test_lm_hash_vectors():
    assert lm_hash("password") == "E52CAC67419A9A224A3B108F3FA6CB6D"
    assert lm_hash("PassWord") == lm_hash("password")  # case-insensitive
    assert lm_hash("") == "AAD3B435B51404EEAAD3B435B51404EE"


def test_lm_hash_absent_for_long_or_unencodable_passwords():
    assert lm_hash("a" * 14) != NO_LM_HASH
    assert lm_hash("a" * 15) == NO_LM_HASH  # no truncation (deliberate)
    assert lm_hash(chr(0x4E2D)) == NO_LM_HASH  # CJK char, not in cp850


def test_password_hash_samba_lanman_toggle():
    assert password_hash_samba("password") == (NO_LM_HASH, nt_hash("password"))
    assert password_hash_samba("password", lanman=True) == (
        "E52CAC67419A9A224A3B108F3FA6CB6D", "8846F7EAEE8FB117AD06BDD830B7586C")


def test_algorithmic_rids_match_legacy():
    assert user_rid(1000) == 3000          # 2*uid + 1000
    assert group_rid(1000) == 3001         # 2*gid + 1000 + 1
    assert user_rid(0) == 1000
    assert user_rid(5, rid_base=2000) == 2010
    with pytest.raises(ValueError):
        user_rid(-1)
    with pytest.raises(ValueError):
        group_rid(-1)


def test_sid_build_and_split():
    sid = make_sid(DOMAIN, user_rid(1000))
    assert sid == DOMAIN + "-3000"
    assert split_sid(sid) == (DOMAIN, 3000)
    for bad in ("S-1-5-21-1-2", "nonsense", DOMAIN + "-x", DOMAIN):
        with pytest.raises(ValueError):
            split_sid(bad)
    with pytest.raises(ValueError):
        make_sid("S-1-5-32", 544)
