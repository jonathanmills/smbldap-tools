# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Samba password hashes (NT/LM) and SID/RID arithmetic.

NT hash = MD4(UTF-16LE(password)). hashlib's md4 is often unavailable
(OpenSSL 3 legacy provider), so a pure-Python MD4 (RFC 1320) is the fallback.

LM hash = DES-encrypt "KGS!@#$%" with two 7-byte keys taken from the
uppercased, NUL-padded 14-byte password. Single DES is done with
TripleDES and the key repeated three times (K1=K2=K3 degenerates to DES).

Deviation from the Perl original (Crypt::SmbHash): passwords longer than
14 bytes are NOT truncated for the LM hash (a truncated hash would accept
any password sharing the first 14 characters). Like Windows, such passwords
get no LM hash, i.e. the disabled marker NO_LM_HASH.
"""
from __future__ import annotations

import hashlib
import re
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, modes

try:  # cryptography >= 43 moved TripleDES to the "decrepit" namespace
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # pragma: no cover - older cryptography
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

BS = chr(92)
D = BS + "d"

#: Value stored in sambaLMPassword when LM hashes are disabled (Samba: "no password").
NO_LM_HASH = "X" * 32
#: Default sambaAlgorithmicRidBase.
DEFAULT_RID_BASE = 1000

_LM_MAGIC = b"KGS!@#$%"
_M32 = 0xFFFFFFFF
_DOMAIN_SID_RE = re.compile("^S-1-5-21(-" + D + "+){3}$")


# --------------------------------------------------------------------- MD4

def _rotl(x: int, s: int) -> int:
    return ((x << s) | (x >> (32 - s))) & _M32


def _md4_pure(data: bytes) -> bytes:
    """MD4 per RFC 1320, pure Python."""
    msg = bytearray(data)
    bit_len = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)

    def f(x, y, z):
        return (x & y) | (~x & z)

    def g(x, y, z):
        return (x & y) | (x & z) | (y & z)

    def h(x, y, z):
        return x ^ y ^ z

    rounds = (
        (f, tuple(range(16)), (3, 7, 11, 19), 0),
        (g, (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13), 0x5A827999),
        (h, (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15), 0x6ED9EBA1),
    )

    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", bytes(msg[off:off + 64]))
        v = list(state)
        for fn, order, shifts, const in rounds:
            for i, k in enumerate(order):
                # Targets cycle a, d, c, b; the function takes the next three words.
                j = (-i) % 4
                t = v[j] + fn(v[(j + 1) % 4], v[(j + 2) % 4], v[(j + 3) % 4]) + x[k] + const
                v[j] = _rotl(t & _M32, shifts[i % 4])
        state = [(s + w) & _M32 for s, w in zip(state, v)]
    return struct.pack("<4I", *state)


def md4(data: bytes) -> bytes:
    try:
        return hashlib.new("md4", data).digest()
    except (ValueError, TypeError):
        return _md4_pure(data)


# ------------------------------------------------------------- NT/LM hashes

def nt_hash(password: str) -> str:
    """sambaNTPassword value: uppercase hex MD4 of the UTF-16LE password."""
    return md4(password.encode("utf-16-le")).hex().upper()


def _des_key(seven: bytes) -> bytes:
    """Spread 56 key bits over 8 bytes (7 bits each, low parity bit left 0)."""
    n = int.from_bytes(seven, "big")
    return bytes(((n >> (49 - 7 * i)) & 0x7F) << 1 for i in range(8))


def _des_encrypt(key8: bytes, block: bytes) -> bytes:
    enc = Cipher(TripleDES(key8 * 3), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def lm_hash(password: str) -> str:
    """sambaLMPassword value, or NO_LM_HASH if the password cannot have one
    (longer than 14 bytes, or not representable in the DOS codepage cp850)."""
    try:
        raw = password.upper().encode("cp850")
    except UnicodeEncodeError:
        return NO_LM_HASH
    if len(raw) > 14:
        return NO_LM_HASH
    raw = raw.ljust(14, bytes(1))
    digest = _des_encrypt(_des_key(raw[:7]), _LM_MAGIC) + _des_encrypt(_des_key(raw[7:]), _LM_MAGIC)
    return digest.hex().upper()


def password_hash_samba(password: str, lanman: bool = False) -> tuple[str, str]:
    """(sambaLMPassword, sambaNTPassword) like the Perl password_hash_samba():
    the LM hash is replaced by NO_LM_HASH unless lanman is enabled."""
    return (lm_hash(password) if lanman else NO_LM_HASH), nt_hash(password)


# ----------------------------------------------------------------- SID/RID

def user_rid(uid: int, rid_base: int = DEFAULT_RID_BASE) -> int:
    """Algorithmic RID for a user (legacy user_next_rid): 2*uid + base."""
    if uid < 0:
        raise ValueError(f"uid must be >= 0, got {uid}")
    return 2 * uid + rid_base


def group_rid(gid: int, rid_base: int = DEFAULT_RID_BASE) -> int:
    """Algorithmic RID for a group (legacy group_next_rid): 2*gid + base + 1."""
    if gid < 0:
        raise ValueError(f"gid must be >= 0, got {gid}")
    return 2 * gid + rid_base + 1


def make_sid(domain_sid: str, rid: int) -> str:
    if not _DOMAIN_SID_RE.match(domain_sid):
        raise ValueError(f"invalid domain SID: {domain_sid!r}")
    return f"{domain_sid}-{rid}"


def split_sid(sid: str) -> tuple[str, int]:
    """'S-1-5-21-a-b-c-rid' -> ('S-1-5-21-a-b-c', rid)."""
    domain, sep, rid = sid.rpartition("-")
    if not sep or not rid.isdigit() or not _DOMAIN_SID_RE.match(domain):
        raise ValueError(f"invalid account SID: {sid!r}")
    return domain, int(rid)
