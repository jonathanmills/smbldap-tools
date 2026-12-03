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

**All commands of the Perl tools are implemented, including the migration
scripts. They are tested against an in-memory LDAP server and, in
integration tests, against OpenLDAP 2.6 with the Samba schema. As with any
tool that writes to your directory, try it on a test directory first.**

| Area | State |
|---|---|
| Reading legacy `smbldap.conf` / `smbldap_bind.conf` | done |
| `smbldap config validate`, `smbldap config show` | done |
| NT/LM password hashes, SID/RID calculation | done (library only) |
| uid/gid/RID allocation (`sambaUnixIdPool`, `sambaNextRid`) | done (library only) |
| LDAP connection (master/slave with fallback, STARTTLS, ldaps) | done; plain LDAP and STARTTLS tested against OpenLDAP, ldaps not yet |
| `user show`, `user list`, `group show`, `group list` | done |
| `group add`, `group del`, `group mod` | done |
| `user add`, `user del`, `user mod`, `user info`, `passwd`, `populate` | done |
| `migrate` (passwd/shadow/group files, pwdump, `net group` dumps) | done |
| Settings from `smb.conf` / `net getlocalsid` when `smbldap.conf` leaves them empty | done |
| Man pages, bash completion | done |
| RFC 2307bis groups (`groupOfNames` + member DNs; memberOf/refint overlays) | done (`ldapSchema="rfc2307bis"`) |
| Active Directory (Unix attributes for SSSD with `ldap_schema = ad`) | done (`ldapSchema="ad"`), tested against a Samba AD DC |

## Installation

Requires Python 3.10 or later.

```bash
pip install .
```

### Building packages

```bash
make rpm-in-container                               # Rocky/RHEL 9 RPM + SRPM
make rpm-in-container IMAGE=docker.io/rockylinux/rockylinux:10
make rpm-in-container IMAGE=registry.fedoraproject.org/fedora:latest
make deb-in-container                               # Ubuntu 24.04 .deb
make deb-in-container IMAGE=docker.io/library/debian:12
```

These build inside a container of the target distribution with podman or
docker (Podman Desktop on macOS works) and leave the packages in
`dist/<image>/`. On a Fedora/EL or Debian/Ubuntu machine with the build
dependencies installed, `make srpm`, `make rpm` and `make deb` build
natively; `make dist` makes the source tarball. Set `PACKAGER="Name
<email>"` for the package changelog entry. The version comes only from
`src/smbldap_tools/__init__.py`.

Verified targets (built, unit tests passing in the package build, installed
and run in a clean container):

| Distribution | Python | ldap3 / cryptography from |
|---|---|---|
| RHEL/Rocky/Alma/Oracle 9 | python3.12 (AppStream) | ldap3 + pyasn1 bundled in the RPM; python3.12-cryptography (AppStream) |
| RHEL/Rocky/Alma/Oracle 10 | 3.12 | EPEL 10 (python3-ldap3); BaseOS |
| Fedora 45 | 3.15 | Fedora |
| Debian 12 / 13 | 3.11 / 3.13 | Debian |
| Ubuntu 24.04 | 3.12 | Ubuntu |

Notes:

- EL9's system Python is 3.9, so the EL9 RPM is built for EL9's
  `python3.12`. ldap3 and pyasn1 are not packaged for it, so their upstream
  wheels (pure Python, LGPL-3.0-or-later and BSD-2-Clause) are bundled
  (`Provides: bundled(...)`) in a private directory that is only used when
  no system copy is installed. The SRPM always carries the two wheels.
- On EL10, enable EPEL before installing the RPM (`python3-ldap3`).
- Building on EL needs the CRB repository (pyproject-rpm-macros, pytest);
  the container build enables it.
- `/etc/smbldap-tools/smbldap.conf` and `smbldap_bind.conf` (mode 0600) are
  installed as configuration files that upgrades do not overwrite. The
  packages are named `smbldap-tools` and version 2.0.0, so they upgrade the
  Perl `smbldap-tools` 0.9.x packages of these distributions in place
  (not yet tested).

Dependencies: [`ldap3`](https://pypi.org/project/ldap3/) and
[`cryptography`](https://pypi.org/project/cryptography/).

## Usage

Everything is one command, `smbldap`, with subcommands:

```text
smbldap [-c FILE] user  add|del|mod|show|list|info ...
smbldap [-c FILE] group add|del|mod|show|list ...
smbldap [-c FILE] populate ...
smbldap [-c FILE] passwd ...
smbldap [-c FILE] migrate unix-accounts|unix-groups|pwdump-accounts|pwdump-groups ...
smbldap [-c FILE] config validate|show
```

`smbldap COMMAND --help` describes each one. The packages also install
man pages (`man smbldap`, `man smbldap-user-add`, and the legacy names such
as `man smbldap-useradd`) and bash completion for `smbldap` and every
legacy command (subcommands, options, user and group names).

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
| `smbldap-migrate-unix-accounts` / `-unix-groups` | `smbldap migrate unix-accounts` / `unix-groups` |
| `smbldap-migrate-pwdump-accounts` / `-pwdump-groups` | `smbldap migrate pwdump-accounts` / `pwdump-groups` |

`smbldap-config`, the old interactive configuration editor, is replaced by
`smbldap config validate` and `smbldap config show`.

Output of `show` and `list` follows the old scripts, with these differences:

- `user show` prints `userPassword`, `sambaNTPassword`, `sambaLMPassword` and
  `sambaPasswordHistory` as `<redacted>`; add `--show-secrets` to see them.
- `list` output is sorted by uid/gid number.
- `group list TEMPLATE` matches the group name (`cn`) as well as
  `displayName` (the old script only checked `displayName`).
- `user list -e` prints shadowMax and shadowMin under the right headings
  (the old script swapped them).
- The old non-root mode of `smbldap-userlist`/`-grouplist` (bind as yourself
  and see only your own entry) is not supported; the commands use the
  credentials from `smbldap_bind.conf`.
- Values in LDAP search filters are escaped, so a name containing `*`, `(`
  or `)` is matched literally. `list` templates still accept `*` wildcards.

The group commands keep the old options. Differences:

- Errors exit with 1 (or 2 for bad options) instead of 6, 7 or 8.
- Everything is checked before anything is written. For example,
  `smbldap-groupadd -r RID` used to create the group and only then notice
  that the SID was taken; now nothing is created. `group mod` also refuses
  a SID that belongs to another entry (the old script did not check).
- `group add` creates the group, including its Samba mapping, in a single
  LDAP operation.
- `group mod -t TYPE` on its own changes the type of an already mapped group
  (the old script silently ignored `-t` without `-a`/`-r`/`-s`); on an
  unmapped group it is an error. `group add -t` without `-a`/`-r`/`-s` is
  a usage error.
- `group mod -x` refuses to remove a user from their Samba primary group
  (`sambaPrimaryGroupSID`). The old script meant to do this, but the check
  never triggered.
- `group mod -n` keeps the group in its current OU and also renames
  `displayName` if it was equal to the old name.
- `group del` warns if the group is still some user's primary group.

`user del` (`smbldap-userdel`, options `-r` and `-R`) differences:

- Root is only required with `-r`/`-R` (deleting files); deleting the LDAP
  entry itself is governed by the bind credentials, as for every other
  command.
- The home-directory safety check works on the normalised path and also
  refuses a directory that another account uses as its home. It runs
  before anything is deleted, so a refusal leaves the user untouched.
- `-r` deletes in Python and does not follow a symlinked home directory;
  `-R` still runs `rm -ri`.
- Both the passwd and the group nscd caches are flushed.

`user add` (`smbldap-useradd`) accepts all the old short and long options.
Differences:

- Everything is checked before anything is written (existing name, uid,
  primary and `-G` groups, Samba group mapping, SID clashes), and the
  account is created with a single LDAP add. The old script created a bare
  account and then modified it several times, so a late error, such as an
  unknown `-G` group, left a half-made account.
- The `-i` password and the "create this OU?" question are asked before
  anything is written. Declining the OU exits with code 1 (the old script
  exited 0).
- `-m` requires root. Home directories made without a skeleton are now
  owned by the new user (the old script left them owned by root).
- User names may contain letters, digits, `_`, `.`, inner spaces and
  hyphens, and a trailing `$` for computers. The old check meant the same
  but accidentally allowed most punctuation.
- `-w` (POSIX-only computer account) no longer requires the computer
  group to be mapped to a Samba SID. Samba computer accounts get the
  primary group SID of their actual group instead of a hard-coded `-515`.
- New Samba users get the standard "no password" hash markers (32 `X`)
  instead of `XXX`.
- `%U` is replaced everywhere in `userHome` and the Samba path settings,
  not only at its first occurrence.
- `-n` is accepted and ignored, as before.

`passwd` (`smbldap-passwd`, options `-s`, `-u`, `-B`, `-p`) differences:

- `hash_encrypt` must be one of CLEARTEXT, CRYPT, MD5, SMD5, SHA, SSHA or
  exop (any case); anything else is a config error at startup instead of a
  failure halfway through. CRYPT uses the system's libcrypt, so every
  `crypt_salt_format` the system supports works (`$1$`, `$5$`, `$6$`...).
- With `with_slappasswd=1` the password is given to slappasswd on stdin,
  not on its command line (where other users could see it in `ps`).
- `-B` and `defaultMaxPasswordAge` only remove the `X` ("password never
  expires") flag from `sambaAcctFlags`; the old script replaced the whole
  value with `[U]`, which also re-enabled disabled (`D`) accounts.
- The Samba and Unix parts are written in one LDAP modify.
- `shadowLastChange`/`shadowMax` are only set on accounts that have the
  `shadowAccount` object class (the old script failed on the others).
- `-s` on an account without Samba attributes is an error message instead
  of "Internal error"; `-s` and `-u` together are a usage error.
- Empty new passwords are refused. A normal user giving `-p` gets an error
  (it was silently ignored).
- As before, a normal user can change only their own password. Their DN is
  looked up with an anonymous search (as `smbldap-userinfo` did), so
  accounts in sub-OUs work; if anonymous search is refused,
  `uid=<login>,<usersdn>` is used. They do not need to be able to read
  `smbldap_bind.conf`.

`user mod` (`smbldap-usermod`) accepts all the old short and long options.
Differences:

- All checks run first (user, uid, groups and their Samba mapping, `-G`
  groups, SIDs, new name, dates, OUs); then the attributes are changed in
  one LDAP modify, followed by the move/rename and the group updates. The
  old script wrote option by option, so a late error left a partly
  modified account.
- Samba-only options on an account without Samba attributes are an error
  (the old script printed "not a samba user" and carried on). `-e` still
  sets only the shadow expiry on such accounts.
- An invalid date is a usage error (exit 2) instead of a message followed
  by the other changes.
- Values starting with `-` work after `-G`, `-M`, `-O`, `-T` and `-Z`
  (`-G -staff`, `-Z -title`), as before. A lone `-` now clears the list
  (`-M -`); in the old script it removed nothing.
- `-a` keeps `cn` and copies it to `displayName`; the old script rebuilt
  `cn` from givenName and surname, which could replace "Bob" with "B".
  `cn` is still rebuilt when `-N` or `-S` is given.
- `-I`, `-J` and `-H` no longer reset `sambaPwdLastSet`, and `-B 1` only
  removes the `X` flag from `sambaAcctFlags`.
- `-r` renames sn/givenName/cn/displayName only when they equal the old
  login and only if the attribute exists (the old script could add
  `givenName` to accounts whose schema does not allow it, and its
  givenName check never matched). `--ou` and `-r` can be combined.
- `-u` with algorithmic RIDs also moves `sambaSID`, now after checking
  that the new SID is free.
- Root is not required; the LDAP credentials decide, as for the other
  commands.

`populate` (`smbldap-populate`, options `-a -b -e -g -i -k -l -m -r -R -u`)
creates the same tree as before. Differences:

- Running it again never resets anything: existing entries are skipped.
  The old script overwrote the ID pool entry on every run, resetting the
  uid/gid counters (and, with the default pool in the sambaDomain entry,
  the RID counter). If the pool entry exists without the `sambaUnixIdPool`
  class, only the class and missing counters are added.
- New option `--no-admin-password` skips the final password prompt (for
  scripted setups); the old script always ran `smbldap-passwd`.
- The administrator gets the standard "no password" hash markers (32 `X`)
  until its password is set; the guest keeps Samba's `NO PASSWORD...`
  marker and is disabled, as before.
- `-e` (export) works without `smbldap_bind.conf` and never connects.
- LDIF import (`-i`) supports plain add records (base64 values, folded
  lines, comments); change records and `:<` URL values are rejected.

`user info` (`smbldap-userinfo`, options `-f -r -w -h -o -s -l -v`; note
`-h` is the home phone, help is `-?`) differences:

- Attributes are only written when they change. The old script rebuilt
  cn/sn/givenName from the gecos name on every run, so changing just a
  phone number on an account with the default gecos "System User" renamed
  the person to "System User".
- A normal user may only pick a shell listed in `/etc/shells` (as `chsh`);
  root may set any absolute path. Invalid shells are errors (the old script
  silently kept the old shell or used `/bin/sh`).
- Text after the fourth comma of gecos is kept in "other" (it was
  dropped), and the list (`-l`) shows it.
- Exit code 2 for a comma in a field (it was 6).

### Migration (`smbldap migrate`)

Ports of the old `doc/migration_scripts`, with the same options:

```bash
# passwd + shadow (or -M FreeBSD master.passwd, or -S shadow alone);
# -a adds sambaSamAccount, -n -v shows the LDIF without writing
smbldap migrate unix-accounts -P /etc/passwd -S /etc/shadow
smbldap migrate unix-groups -a -G /etc/group
# Windows: pwdump output and `net group NAME` output (files or stdin)
smbldap migrate pwdump-accounts -A "-m" pwdump.txt
smbldap migrate pwdump-groups -r < domain-admins.txt
```

Every line becomes a new entry or updates the existing one (attributes are
added or replaced, never removed); filter system accounts out of the files
first. Problems with single lines are warnings and the exit code is 1.
Differences from the old scripts:

- `x` in the passwd password field is skipped (the old script stored
  `{crypt}x`), and shadow fields that are `0` are imported (they were
  dropped).
- `-a` takes the sambaSID from the domain's RID settings, like `user add`
  (the scripts always used 2 * uid + 1000 and 2 * gid + 1001), and skips
  entries whose SID is already used instead of writing an invalid entry.
- `pwdump-accounts`: hashes that are not 32 hex digits (`NO PASSWORD***`)
  are not imported; the LM hash only with `lanmanPassword="1"`, otherwise
  `sambaLMPassword` is the disabled marker; `%U` in `userSmbHome` is
  replaced; gecos and the home path are only set on people, not computers;
  an existing account without `sambaSamAccount` is reported (add it with
  `user mod -a`) instead of failing in `useradd`.
- `pwdump-groups`: `-C`, `-U` and `-r` work (the old script ignored them),
  several groups can be in one input, Windows line ends are handled, and
  member names are separated by two or more blanks (as `net group` pads
  them), so nested groups like `*Domain Admins` stay whole.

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

`ldapSchema` selects how the directory stores accounts and groups, named
like SSSD's `ldap_schema`. There is a complete example configuration for
each mode (installed under `/usr/share/doc/smbldap-tools/`):

| `ldapSchema` | Groups | Example |
|---|---|---|
| `rfc2307` (default) | `posixGroup`, members in `memberUid` | [`examples/smbldap-rfc2307.conf.example`](examples/smbldap-rfc2307.conf.example) |
| `rfc2307bis` | `groupOfNames` + `posixGroup` (auxiliary), `member` DNs | [`examples/smbldap-rfc2307bis.conf.example`](examples/smbldap-rfc2307bis.conf.example) |
| `ad` | Active Directory `group` objects, `member` DNs | [`examples/smbldap-ad.conf.example`](examples/smbldap-ad.conf.example) |

2.1.0 called this key `groupSchema`; that name is still accepted, with a
warning.

### Active Directory (`ldapSchema="ad"`)

For Linux hosts whose SSSD reads Unix accounts from AD over plain LDAP
(`id_provider = ldap`, `ldap_schema = ad`, `ldap_id_mapping = False`).
smbldap-tools then manages AD users and groups and their RFC 2307
attributes:

- Users are AD `user` objects: login `sAMAccountName` (plus
  `userPrincipalName` `<login>@<domain>` and `uid`), `uidNumber`,
  `gidNumber`, `loginShell`, `gecos`, and the Unix home in
  `unixHomeDirectory` (`homeDirectory` is the Windows home). Groups are
  global security `group` objects with `gidNumber` and `member` DNs; AD
  maintains `memberOf` and the links on renames and deletes, and groups may
  be empty.
- Passwords are set with `unicodePwd`, which AD only accepts over LDAPS or
  STARTTLS; `passwd` refuses an unencrypted connection. New users are
  created disabled, since AD needs a password first: `user add -P`
  asks for it and enables the account, otherwise `passwd` and then
  `user mod -J`.
- `user mod -I/-J` disable/enable the account (`userAccountControl`), `-e`
  sets `accountExpires`, `-B` forces a password change (`pwdLastSet`). `-r`
  changes the login; the entry's CN only follows if it was the login, so a
  full-name CN is kept.
- uid/gid numbers come from the IDMU counters (`msSFU30MaxUidNumber` /
  `msSFU30MaxGidNumber`) on the NIS domain object given as
  `sambaUnixIdPooldn`; `smbldap populate` creates them once if missing
  (above the highest number in use) and does nothing else in AD.
- A normal user (`passwd`, `user info`) binds as `<login>@<domain>`; AD's
  default permissions may not let users change their own Unix attributes.
- Not available, refused with exit code 2: the Samba options (`-a`,
  `-A`..`-H`, group mapping), shadow and lock options, computer accounts
  (computers join the domain themselves), and `smbldap migrate`.

The integration tests run against a Samba AD DC standing in for Windows.
[`tools/ad_probe.py`](tools/ad_probe.py) collects what matters about a real
AD (schema, IDMU counters, how POSIX data is stored; optional write tests in
a test OU) into a redacted report.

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

Values are read exactly as the Perl version read them: a quoted value is
everything between the first and the last quote on the line, taken
literally (no backslash escapes), so UNC paths such as
`userSmbHome="\\PDC-SRV\%U"` and passwords containing backslashes work
unchanged. Unquoted values end at a ` # comment`. Lines starting with `#`
or `;` are comments.

Differences from the Perl parser:

- The file is parsed, never evaluated as Perl code.
- A quote that is never closed is an error.
- `password_hash` and `password_crypt_salt_format` are still accepted, with a
  warning, as the old names of `hash_encrypt` and `crypt_salt_format`.
- `${name}` references to other keys are expanded; circular references are an
  error, and an unknown name is left as it is (Perl replaced it by the bare
  name). `$name` without braces is not expanded, as before.
- `sambaUnixIdPooldn` defaults to the `sambaDomainName=<sambaDomain>,<suffix>`
  entry, as before.
- As before, settings that are missing or empty in `smbldap.conf` are taken
  from the `[global]` section of Samba's `smb.conf`: `sambaDomain`
  (`workgroup`), `suffix` (`ldap suffix`), `usersdn`, `groupsdn`,
  `computersdn` and `idmapdn` (`ldap user|group|machine|idmap suffix`), and
  an empty `SID` from `net getlocalsid`. Unlike Perl, a missing `smb.conf`
  or a failing `net` is not fatal by itself (only commands that need the
  value complain), `${suffix}` in `smbldap.conf` sees a `suffix` taken from
  `smb.conf`, and `smbldap config show` marks the values that came from
  Samba. `include =` lines in `smb.conf` are not followed (nor were they
  before).
- Name-service caches: after every change the affected entries are
  invalidated in SSSD (`sss_cache -u <user>` / `-g <group>`, including old
  and new names on renames and the groups whose membership changed;
  `sss_cache -E` after `populate` or a gid change) and in nscd (`nscd -i
  passwd` / `group`; the Perl tools only knew nscd). Each tool is used
  automatically when installed; `sss_cache=""` or `nscd=""` in
  `smbldap.conf` turns it off. Failures are ignored (both need root, and
  the caches expire on their own).
- With `verify="require"`, connect to the server by a DNS name that is in
  its certificate: the LDAP library (ldap3) does not match IP addresses
  against a certificate's IP subjectAltName entries.
- RFC 2307bis directories (new; the Perl tools only knew RFC 2307): with
  `ldapSchema="rfc2307bis"` groups are created as `groupOfNames` +
  `posixGroup` and membership is kept as `member` DNs everywhere (`group
  add -m`, `group mod -m/-x`, `user add -G`, `user mod -G/-r/--ou`, `user
  del`, `populate`, `migrate`). `memberUid` is only written too with
  `groupMemberUid="1"`, but always removed together with the member.
  `memberOf` is never written (the memberOf overlay computes it), and group
  updates are safe when the refint overlay has already rewritten member
  DNs. Groups cannot be empty (OpenLDAP's `groupOfNames` requires a
  member): `group add` needs `-m`, and removing a group's last member
  (including by `user del` or `user mod -G`) is refused before anything is
  changed. `populate` gives every well-known group an initial member (the
  guest account for Domain Guests, the administrator for the others) and
  prints them. Users that exist only in `/etc/passwd` cannot be members.
- `group add -m USERS` (new): initial members, in either schema.
- Old-style server settings still work: a bare host name in
  `masterLDAP`/`slaveLDAP` with `masterPort`/`slavePort`, and `ldapSSL="1"`
  for ldaps. If the slave server cannot be reached, the master is used, as
  before.

Upgrading from 0.9.6 or older: if you rely on the old algorithmic RID
allocation, your `sambaDomain` entry needs a `sambaAlgorithmicRidBase`
attribute (usually `1000`), exactly as with the Perl 0.9.7+ releases.

## Development

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
make test               # unit tests, no LDAP server needed
make docs PYTHON=.venv/bin/python   # after CLI changes: regenerate doc/man, doc/completion
```

### Integration tests against a real OpenLDAP server

```bash
make test-integration
```

This needs podman or docker (Podman Desktop on macOS works; its podman
machine must be running). It builds a small image
(`tests/integration/Containerfile`: OpenLDAP 2.6 from Ubuntu 24.04 plus the
Samba schema), starts it on `127.0.0.1:3890`, runs `tests/integration`
against it and removes the container again. The tests run the real
commands and check what only a real server can: schema validity of every
entry written, password hashes (by binding with them), ACLs for the
self-service commands, STARTTLS with certificate verification, and atomic
counter updates under concurrency. The suite runs twice: against an RFC
2307 server, and against an RFC 2307bis one (posixGroup auxiliary, the
memberof and refint overlays loaded); `GROUP_SCHEMAS=rfc2307bis` picks one.

On macOS there is no libcrypt, so the CRYPT password tests are skipped
there (in the unit tests too). To run them all, use

```bash
make test-integration-in-container   # RUNNER_IMAGE=... (default python:3.12-slim)
```

which runs pytest in a Linux container sharing the slapd container's
network. The package builds run the unit tests on Linux as well.

Settings: `CONTAINER_ENGINE=docker`, `LDAP_TEST_PORT=...`,
`PYTHON=/path/to/venv/python`, and extra pytest arguments after `--` when
calling `tests/integration/run-tests.sh` directly.

Without a container: start a server with
`tests/integration/run-slapd.sh WORKDIR --background` (needs slapd and a
`samba.schema`; see the script), then run
`TEST_LDAP_URI=ldap://127.0.0.1:389 pytest tests/integration`.
The integration tests are skipped when `TEST_LDAP_URI` is not set, so a
plain `pytest` runs only the unit tests. They delete everything below
`dc=example,dc=com`: never point them at a real directory.

`CLAUDE.md` holds the design decisions and coding conventions for this port.

## License

GPL-2.0-or-later, inherited from the original smbldap-tools; see
[`COPYING`](COPYING). Original authors and contributors are listed in
[`CONTRIBUTORS`](CONTRIBUTORS), and the history of the Perl releases is in
[`ChangeLog`](ChangeLog).

## Support

smbldap-tools 2 is a from-scratch Python 3 rewrite of the unmaintained
Perl tools, built so existing Samba and LDAP setups can keep their
configuration and move forward.

If it saves you time or keeps your directory running, you can support
testing, packaging and maintenance through
[PayPal](https://paypal.me/JonathanMills1979). Thank you!
