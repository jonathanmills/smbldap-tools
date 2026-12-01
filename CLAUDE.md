# CLAUDE.md — smbldap-tools Python port

## What this project is

A from-scratch **Python 3 rewrite of the legacy Perl `smbldap-tools` package**
(IDEALX, ~2014, unmaintained) — a set of CLI tools that manage Samba/POSIX
users and groups stored in an LDAP directory (`useradd`-style commands,
`smbldap-populate`, `smbldap-passwd`, migration helpers).

**License:** GPL-2.0-or-later, inherited from the original. `COPYING` is the
verbatim GPLv2 text and must stay in the repo. Every source file carries a
copyright header crediting "IDEALX and contributors". Do not add any other
license.

**Hard rule: no Perl remnants in the final repo.** The original `.pl` files,
`configure.in`, `Makefile.in`, `smbldap-tools.spec`, `INFRA/`, `build/` are to
be deleted from the working tree (they remain in git history / upstream).
Exception: the *config file format* stays — existing
`/etc/smbldap-tools/smbldap.conf` files on real servers must keep working.
Only the parser is new code.

## Decisions already made (do not re-litigate)

1. **Language: Python 3.10+**, packaged with `pyproject.toml` (setuptools,
   `src/` layout), installable via `pip install -e ".[dev]"`.
2. **LDAP library: `ldap3`** (pure Python, mockable). All LDAP access goes
   through ONE wrapper module, `src/smbldap_tools/ldap_client.py`, so the
   backend could be swapped (e.g. to python-ldap) by changing one file.
   `cryptography` is a second dependency (for LM-hash single-DES via
   TripleDES with repeated key).
3. **CLI design: one primary command `smbldap` with subcommands**
   `user add|del|mod|show|list|info`, `group add|del|mod|show|list`,
   `populate`, `passwd`, `config validate|show`. Legacy script names
   (`smbldap-useradd`, `smbldap-groupmod`, ...) are installed as **shims**
   that only translate argv into the subcommand form — exactly one
   implementation of each operation. No interactive config editor; replaced
   by `smbldap config validate` / `config show`.
4. **Config compatibility:** the legacy shell-style `key="value"` format is
   parsed by new code (`config/parser.py`). `${var}` interpolation against
   config keys, legacy key renames (`password_hash` -> `hash_encrypt`,
   `password_crypt_salt_format` -> `crypt_salt_format`), DN fields
   auto-appending `suffix`, env-var overrides
   (`SMBLDAP_CONF`, `SMBLDAP_BIND_CONF`, `SMBLDAP_SMB_CONF`/`SMB_CONF_PATH`,
   `SMBLDAP_SAMBA_BINDIR`, plus credential env vars `SMBLDAP_MASTER_DN` etc.).
   Secrets live in `smbldap_bind.conf` and are redacted (`SecretStr`).
5. **Exit codes:** 2 = config errors, 1 = LDAP/operational errors, 0 = ok.

## Repo layout (current state)

    pyproject.toml          # name smbldap-tools v2.0.0, deps ldap3 + cryptography, entry points
    COPYING                 # verbatim GPLv2
    src/smbldap_tools/
        __init__.py         # __version__ = "2.0.0"
        config/
            paths.py        # config file resolution + env overrides  (DONE, tested)
            parser.py       # legacy conf parser (DONE, tested)
            schema.py       # SmbldapConfig dataclass, defaults, validation, interpolate()  (DONE)
            secrets.py      # bind credentials, redaction, 0600 warning  (DONE, tested)
            __init__.py     # load_config() public API  (DONE, tested)
        ldap_client.py      # ldap3 wrapper: master/slave conns, STARTTLS/ldaps, scope  (mock-tested, untested vs server)
        samba.py            # NT/LM hashes, SID/RID math  (TO WRITE — code below)
        cli/
            __init__.py     # argparse tree + main()  (TO WRITE)
            shims.py        # legacy-name entry points  (TO WRITE)
        models.py           # posixAccount/posixGroup/sambaSamAccount mapping, next uid/gid (TODO)
    tests/
        golden/             # copies of original smbldap.conf + smbldap_bind.conf (test DATA)
        unit/test_parser.py, test_schema.py, test_paths.py, test_secrets.py, test_golden.py
        unit/test_samba.py, test_cli.py  (TO WRITE)

## CRITICAL workflow convention — backslash mangling

**Code handed over in chat gets corrupted if it contains backslash escape
sequences** (`\n`, `\\`, `\d`, regex escapes). This already caused multiple
broken files. RULES for all future code in this project:

- In Python source and tests, **never write a literal backslash**. Build it:
  `BS = chr(92)`, `NL = chr(10)`, `TAB = chr(9)`. Regexes: `WS = BS + "s"`,
  `D = BS + "d"`, `DOLLAR = BS + "$"`.
- In tests, build multi-line strings with `NL.join(lines)`.
- Prefer complete-file replacements over diff snippets.
- Verify after pasting: `python -m py_compile <file>` then `pytest -q`.

## How to run tests

    source .venv/bin/activate
    pip install -e ".[dev]"
    pytest -q

Current status: **30 passed, 0 failed** (config layer complete: parser,
schema, paths, secrets, golden compat tests; ldap_client mocked tests).

Integration tests against a real slapd are planned but skipped unless
`TEST_LDAP_URI` is set.

## Code that is ready to paste next (next slice, verified design)

`src/smbldap_tools/samba.py` — NT hash = MD4(UTF-16LE(pw)) with pure-Python
MD4 fallback (hashlib often lacks md4); LM hash = DES over "KGS!@#$%" with
two 7-byte keys from uppercased 14-char password, DES via
`cryptography` TripleDES with key repeated 3x; RID = 2*uid + 1000;
sid = domain_sid + "-" + rid. Test vectors: nt_hash("password") =
8846F7EAEE8FB117AD06BDD830B7586C, lm_hash("password") =
E52CAC67419A9A224A3B108F3FA6CB6D, nt_hash("") = 31D6CFE0D16AE931B73C59D7E0C089C0.

`src/smbldap_tools/cli/__init__.py` and `cli/shims.py` — argparse tree as in
decision 3, with `main()` returning exit codes, config errors -> stderr +
exit 2, unimplemented ops print "not implemented yet" + exit 3.
`config validate` loads config and prints OK