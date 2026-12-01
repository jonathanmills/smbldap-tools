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

**Hard rule: no Perl remnants in the repo.** (Done: the `.pl` scripts,
`smbldap_tools.pl`, autoconf build, RPM spec, `INFRA`, `build/`, Perl
migration scripts, `FILES`/`INSTALL`/`TODO`/old `README` were removed; they
remain in git history / upstream.) Do not add Perl back. Exception: the
*config file format* stays -- existing `/etc/smbldap-tools/smbldap.conf`
files on real servers must keep working. Only the parser is new code.
Sample configs live in `examples/`. `doc/` keeps the Samba/slapd templates
and the old HTML/PDF manual (reference for legacy CLI options).
To read the Perl reference implementation, use git history, e.g.
`git show 30f08cb:smbldap_tools.pl` or `git show 30f08cb:smbldap-useradd.pl`
(30f08cb = last pure-Perl commit, upstream 0.9.11).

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
    README.md               # user-facing docs (status table, config, env vars)
    COPYING                 # verbatim GPLv2
    CONTRIBUTORS, ChangeLog # kept from the original (credits, history)
    examples/               # sample smbldap.conf + smbldap_bind.conf
    doc/                    # smb.conf/slapd templates, old manual (html/pdf)
    src/smbldap_tools/
        __init__.py         # __version__ = "2.0.0"
        config/
            paths.py        # config file resolution + env overrides  (DONE, tested)
            parser.py       # legacy conf parser (DONE, tested)
            schema.py       # SmbldapConfig dataclass, defaults, validation, interpolate()  (DONE)
            secrets.py      # bind credentials, redaction, 0600 warning  (DONE, tested)
            __init__.py     # load_config() public API  (DONE, tested)
        ldap_client.py      # ldap3 wrapper: master/slave conns, STARTTLS/ldaps, scope  (mock-tested, untested vs server)
        samba.py            # NT/LM hashes (pure-Python MD4 fallback), SID/RID math  (DONE, tested)
        cli/
            __init__.py     # argparse tree + main(); config validate/show implemented  (DONE, tested)
            shims.py        # legacy-name entry points  (DONE, tested)
        models.py           # posixAccount/posixGroup/sambaSamAccount mapping, next uid/gid (TODO)
    tests/
        golden/             # copies of original smbldap.conf + smbldap_bind.conf (test DATA)
        unit/test_parser.py, test_schema.py, test_paths.py, test_secrets.py, test_golden.py
        unit/test_ldap_client.py, test_samba.py, test_cli.py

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

Current status: **82 passed, 0 failed** (config layer, ldap_client with
mocked ldap3, samba hashes/RIDs, CLI tree + shims).

Integration tests against a real slapd are planned but skipped unless
`TEST_LDAP_URI` is set.

## Facts established from the Perl source (keep)

- RIDs (algorithmic, when the sambaDomain entry has sambaAlgorithmicRidBase,
  default 1000): user RID = 2*uid + base, group RID = 2*gid + base + 1.
  Otherwise RIDs come from sambaNextRid (which stores the *latest* RID, not
  the next one) -- that part belongs in models.py since it needs LDAP.
- sambaLMPassword is "X"*32 unless lanmanPassword is enabled (default off).
  Deliberate deviation: passwords > 14 bytes get no LM hash instead of the
  Crypt::SmbHash truncation.

## CLI conventions

- Exit codes: 0 ok, 1 LDAP error (`ldap_client.LdapError`), 2 config/usage
  error, 3 "not implemented yet".
- Handlers are registered in `cli.IMPLEMENTED[(group, action)]`; anything
  not registered prints "not implemented yet" and accepts any arguments, so
  legacy shim invocations never crash. Implemented commands reject unknown
  arguments.
- Global option `-c/--config FILE` overrides SMBLDAP_CONF.

## Next steps

1. models.py: entry mapping, next uid/gid/RID allocation (sambaUnixIdPool,
   sambaNextRid), then implement `user show/list` and `group show/list`
   (read-only, slave connection) before any write operations.
2. Integration tests against slapd, skipped unless TEST_LDAP_URI is set.
