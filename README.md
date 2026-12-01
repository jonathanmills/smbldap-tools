# smbldap-tools 2 (Python)

Command-line tools for managing Samba and POSIX users and groups stored in an
LDAP directory: the account, group, password and domain-population entries a
Samba + LDAP domain controller needs (`posixAccount`, `posixGroup`,
`sambaSamAccount`, `sambaDomain`, ...).

This is a from-scratch Python 3 rewrite of the original Perl
[smbldap-tools](https://github.com/fumiyas/smbldap-tools) by IDEALX and
contributors, which is no longer maintained. Existing configuration files
(`/etc/smbldap-tools/smbldap.conf` and `smbldap_bind.conf`) are read as-is.

## Status

**Work in progress. Not yet a drop-in replacement for the Perl tools.**

| Area | State |
|---|---|
| Reading legacy `smbldap.conf` / `smbldap_bind.conf` | done |
| `smbldap config validate`, `smbldap config show` | done |
| NT/LM password hashes, SID/RID calculation | done (library only) |
| LDAP connection (master/slave, STARTTLS, ldaps) | done, not yet tested against a server |
| `user`, `group`, `populate`, `passwd` commands | not implemented yet (exit code 3) |

## Installation

Requires Python 3.10 or later.

```bash
pip install .
```

Dependencies: [`ldap3`](https://pypi.org/project/ldap3/) and
[`cryptography`](https://pypi.org/project/cryptography/).

## Usage

Everything is one command, `smbldap`, with subcommands:

```text
smbldap [-c FILE] user  add|del|mod|show|list|info ...
smbldap [-c FILE] group add|del|mod|show|list ...
smbldap [-c FILE] populate ...
smbldap [-c FILE] passwd ...
smbldap [-c FILE] config validate|show
```

`smbldap COMMAND --help` describes each one.

### Legacy command names

The old script names are installed too. Each one only forwards its arguments
to the matching subcommand, so there is exactly one implementation of every
operation:

| Legacy command | Same as |
|---|---|
| `smbldap-useradd` / `-userdel` / `-usermod` | `smbldap user add` / `del` / `mod` |
| `smbldap-usershow` / `-userlist` / `-userinfo` | `smbldap user show` / `list` / `info` |
| `smbldap-groupadd` / `-groupdel` / `-groupmod` | `smbldap group add` / `del` / `mod` |
| `smbldap-groupshow` / `-grouplist` | `smbldap group show` / `list` |
| `smbldap-populate` | `smbldap populate` |
| `smbldap-passwd` | `smbldap passwd` |

`smbldap-config`, the old interactive configuration editor, is replaced by
`smbldap config validate` and `smbldap config show`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | LDAP or other operational error |
| 2 | configuration or command-line usage error |
| 3 | operation not implemented yet |

## Configuration

The configuration format is unchanged from the Perl version; see
[`examples/smbldap.conf`](examples/smbldap.conf) and
[`examples/smbldap_bind.conf`](examples/smbldap_bind.conf).

`smbldap.conf` is looked up in this order:

1. the file given with `-c/--config`
2. `$SMBLDAP_CONF`
3. `/etc/smbldap-tools/smbldap.conf`
4. `./smbldap.conf`

`smbldap_bind.conf` (the bind DNs and passwords) is read from the same
directory unless `$SMBLDAP_BIND_CONF` says otherwise. Keep it mode `0600`; a
warning is printed if it is readable by group or others. Passwords are never
printed: `smbldap config show` shows them as `<redacted>`.

Environment variables:

| Variable | Purpose |
|---|---|
| `SMBLDAP_CONF` | path to `smbldap.conf` |
| `SMBLDAP_BIND_CONF` | path to `smbldap_bind.conf` |
| `SMBLDAP_MASTER_DN`, `SMBLDAP_MASTER_PW` | master bind credentials (instead of the bind file) |
| `SMBLDAP_SLAVE_DN`, `SMBLDAP_SLAVE_PW` | slave bind credentials (default: the master ones) |
| `SMBLDAP_SMB_CONF` or `SMB_CONF_PATH` | path to Samba's `smb.conf` (default `/etc/samba/smb.conf`) |
| `SMBLDAP_SAMBA_BINDIR` | directory of the Samba binaries (default `/usr/bin`) |

Differences from the Perl parser:

- The file is parsed, never evaluated as Perl code.
- `password_hash` and `password_crypt_salt_format` are still accepted, with a
  warning, as the old names of `hash_encrypt` and `crypt_salt_format`.
- `${name}` references to other keys are expanded; circular references are an
  error.

Upgrading from 0.9.6 or older: if you rely on the old algorithmic RID
allocation, your `sambaDomain` entry needs a `sambaAlgorithmicRidBase`
attribute (usually `1000`), exactly as with the Perl 0.9.7+ releases.

## Development

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

`CLAUDE.md` holds the design decisions and coding conventions for this port.

## License

GPL-2.0-or-later, inherited from the original smbldap-tools; see
[`COPYING`](COPYING). Original authors and contributors are listed in
[`CONTRIBUTORS`](CONTRIBUTORS), and the history of the Perl releases is in
[`ChangeLog`](ChangeLog).
