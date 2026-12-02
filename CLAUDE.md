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

    pyproject.toml          # name smbldap-tools, version from __version__, deps ldap3 + cryptography
    README.md               # user-facing docs (status table, config, env vars)
    COPYING                 # verbatim GPLv2
    CONTRIBUTORS, ChangeLog # kept from the original (credits, history)
    examples/               # sample smbldap.conf + smbldap_bind.conf
    doc/                    # smb.conf/slapd templates, old manual (html/pdf)
    src/smbldap_tools/
        __init__.py         # __version__ (the ONLY place the version is set)
        config/
            paths.py        # config file resolution + env overrides  (DONE, tested)
            parser.py       # legacy conf parser (DONE, tested)
            schema.py       # SmbldapConfig dataclass, defaults, validation, interpolate()  (DONE)
            secrets.py      # bind credentials, redaction, 0600 warning  (DONE, tested)
            smbconf.py      # smb.conf [global] fallback + net getlocalsid  (DONE, tested)
            __init__.py     # load_config() public API  (DONE, tested)
        ldap_client.py      # ldap3 wrapper: Session (paged search, atomic swap), Entry, URI parsing,
                            #   slave->master fallback, STARTTLS/ldaps  (mock-tested, untested vs server)
        samba.py            # NT/LM hashes (pure-Python MD4 fallback), SID/RID math  (DONE, tested)
        cli/
            __init__.py     # argparse tree + main(); config validate/show  (DONE, tested)
            common.py       # exit codes, load(), connect() (tests monkeypatch connect)
            read.py         # user/group show/list, legacy output formats  (DONE, tested)
            write.py        # group add/del/mod, user add/del/mod  (DONE, tested)
            passwd.py       # passwd (root and self-service modes)  (DONE, tested)
            populate.py     # populate (built-in tree, LDIF import/export)  (DONE, tested)
            userinfo.py     # user info (chfn/chsh-like, root and self-service)  (DONE, tested)
            shims.py        # legacy-name entry points  (DONE, tested)
            migrate.py      # migrate unix-accounts|unix-groups|pwdump-accounts|pwdump-groups  (DONE, tested)
            docs.py         # man pages + bash completion generated from the argparse tree  (DONE, tested)
        models.py           # Directory: lookups, escaping, uid/gid/RID allocation, group mutations  (DONE, tested)
        accounts.py         # user/computer creation (useradd logic), home dir creation  (DONE, tested)
        passwords.py        # userPassword hashes (libcrypt via ctypes), password-change plan  (DONE, tested)
        usermod.py          # plan_user_mod (all checks) + apply_user_mod (writes)  (DONE, tested)
        populate.py         # build_entries / apply_entries (smbldap-populate)  (DONE, tested)
        ldif.py             # minimal LDIF parse/dump (add records)  (DONE, tested)
        caches.py           # SSSD (sss_cache) + nscd invalidation  (DONE, tested)
        userinfo.py         # gecos fields, update plan, -l formatting  (DONE, tested)
        migrate.py          # Draft entries, passwd/shadow/group/pwdump/net-group parsing  (DONE, tested)
    tests/
        golden/             # copies of original smbldap.conf + smbldap_bind.conf (test DATA)
        unit/test_parser.py, test_schema.py, test_paths.py, test_secrets.py, test_golden.py
        unit/conftest.py    # mock Samba domain via ldap3 MOCK_SYNC + config-file fixtures
        unit/test_ldap_client.py, test_samba.py, test_cli.py, test_models.py, test_cli_read.py,
        unit/test_models_groups.py, test_cli_write.py, test_cli_userdel.py,
        unit/test_accounts.py, test_cli_useradd.py, test_passwords.py, test_cli_passwd.py,
        unit/test_usermod.py, test_cli_usermod.py, test_populate.py, test_userinfo.py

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
    make test                 # = pytest -q tests/unit
    make test-integration     # slapd in a podman/docker container
    make test-integration-in-container   # pytest in a Linux container too (macOS)

Current status: **462 unit tests passed**; integration: **27 (RFC 2307) +
33 (RFC 2307bis) + 5 (AD, Samba AD DC) passed**
against OpenLDAP 2.6 (both a local slapd and the container via
`make test-integration`, run with podman inside the cloud sandbox and on a
Mac). macOS has no libcrypt: there the CRYPT tests skip themselves
(passwords.crypt_available(); 4 unit, 1 integration), and
`make test-integration-in-container` runs pytest in RUNNER_IMAGE
(python:3.12-slim) with --network container:<slapd> to cover them. Plain
`pytest` runs both directories; the integration tests skip themselves
unless TEST_LDAP_URI is set.

Integration test layout (tests/integration/):
- run-slapd.sh: writes slapd.conf (core/cosine/nis/inetorgperson/misc +
  Samba schema, mdb for dc=example,dc=com, rootdn cn=Manager / "secret",
  self-service ACLs, self-signed cert with SAN localhost/127.0.0.1) and
  starts slapd; used by the Containerfile and for local runs.
- Containerfile: ubuntu:24.04 + slapd; samba.schema extracted from the
  samba .deb at build time (not vendored: Samba is GPLv3).
- run-tests.sh: build, run on 127.0.0.1:$LDAP_TEST_PORT (3890), copy the
  cert out (TEST_LDAP_CAFILE), pytest, always remove the container.
- slapd_helpers.py holds helpers; conftest.py only hooks/fixtures. Do NOT
  `from conftest import` in integration tests: tests/unit has its own
  conftest.py and the name is ambiguous.
- Each test wipes everything under the suffix and runs populate.
- Cloud-sandbox podman quirks (not needed on a Mac/normal Linux): this VM
  has hybrid cgroups, so /etc/containers/containers.conf needs
  runtime = "runc", cgroup_manager = "cgroupfs", network_backend =
  "netavark", and builds need BUILDAH_ISOLATION=chroot.
- Findings so far: ldap3 cannot verify certificates by IP SAN (use a DNS
  name with verify=require); everything else matched the mock-based tests.
- make test-integration[-in-container] runs once per GROUP_SCHEMAS
  (rfc2307, rfc2307bis). run-slapd.sh LDAP_GROUP_SCHEMA=rfc2307bis makes
  posixGroup AUXILIARY (sed over nis.schema) and loads memberof + refint;
  tests read TEST_LDAP_GROUP_SCHEMA (slapd_helpers.BIS); 2307bis-only tests
  live in test_slapd_rfc2307bis.py. Assert membership schema-neutrally
  with Directory.member_names().

## Releases

- Version scheme: PEP 440 in __version__ (2.0.0rc1, 2.0.0); packages use
  Makefile PKG_VERSION = rc -> ~rc (2.0.0~rc1 sorts before 2.0.0 in RPM
  and dpkg). Pre-releases use the rc form only.
- Procedure: bump __version__ + ChangeLog entry in a PR; after merge, build
  all targets with make rpm-in-container / deb-in-container from that
  commit, write SHA256SUMS, tag vX on master and create the GitHub release
  (prerelease for rc) with the tarball, SRPMs, RPMs and DEBs attached.
  Debian/Ubuntu .debs share one file name, so release assets get a
  distro suffix (e.g. ..._debian12_all.deb).
- Released: 2.0.0rc1 (first release of the Python port, GitHub pre-release);
  2.0.0 (first final release; adds smb.conf fallback, migrate, man pages
  and completion over rc1); 2.1.0 (RFC 2307bis groups, group add -m);
  2.2.0 (ldapSchema with Active Directory mode, per-mode example configs).

## Packaging facts (verified; keep)

- Python floor stays 3.10 (user decision, 2026-12). EL9's system python3 is
  3.9, so the EL9 RPM uses python3_pkgversion 3.12. EL9 has no python3.12
  ldap3/pyasn1: their wheels are Source1/Source2 and are unzipped into
  smbldap_tools/_vendor (appended to sys.path in __init__.py, so system
  copies win). %pyproject_buildrequires -R there (runtime deps not BRs),
  and __requires_exclude drops the generated python3.12dist(ldap3) dep.
- pyproject.toml must build with setuptools 61-84+: EL9/Ubuntu 24.04/
  Debian 12 ship 66-68 (no PEP 639 `license = "..."`), while setuptools
  >= 77 deprecates the table form (error after 2027-02-18). So there is no
  `license` key; COPYING is picked up automatically, and the spec/debian
  copyright carry the SPDX license. cryptography floor is 3.4 (Debian 12
  has 38; samba.py handles the pre-`decrepit` TripleDES location).
- Dynamic build requirements on EL come in rounds (setuptools then asks
  for wheel): build-in-container.sh loops rpmbuild -br / dnf builddep.
- EL images ship curl-minimal: install /usr/bin/curl, never "curl".
- os-release: Rocky/Alma/Oracle have ID_LIKE containing "fedora"; test ID.
- Sandbox-only (cloud session): containers need --network host
  (CONTAINER_RUN_ARGS), the proxy CA, and repos rewritten to
  dl.rockylinux.org / dl.fedoraproject.org / https deb.debian.org (allowed
  hosts of the "smbldap-tools" cloud environment); done with local wrapper
  images, never in the repo's scripts.

## Facts established from the Perl source (keep)

- Config values: Perl read_parameter takes a quoted value from the first
  to the LAST quote, literally (no escapes): UNC paths like
  "<bs><bs>PDC-SRV<bs>%U" depend on it. Only ${name} is interpolated.
  Lines starting with # or ; are comments. (The first parser version
  processed backslash escapes; that broke UNC paths and was fixed.)
- sambaDomaindn = "sambaDomainName=<sambaDomain>,<suffix>" (a property on
  SmbldapConfig); sambaUnixIdPooldn defaults to it.
- Perl get_parameter: empty/missing sambaDomain, suffix, usersdn, groupsdn,
  computersdn, idmapdn come from smb.conf [global] (workgroup, ldap suffix,
  ldap user|group|machine|idmap suffix); empty SID from `net getlocalsid`
  (Perl died if that failed; we don't). config/smbconf.fill_from_samba runs
  in load_config BEFORE interpolation; Config.sources records origins for
  `config show`. Samba ignores case/whitespace in names and eats the
  indentation of continuation lines. Unit tests: conftest.no_samba (autouse)
  disables both lookups; test_smbconf.py's `samba` fixture restores them.

- RIDs (algorithmic, when the sambaDomain entry has sambaAlgorithmicRidBase,
  default 1000): user RID = 2*uid + base, group RID = 2*gid + base + 1.
  Otherwise RIDs come from sambaNextRid (which stores the *latest* RID, not
  the next one) -- that part belongs in models.py since it needs LDAP.
- sambaLMPassword is "X"*32 unless lanmanPassword is enabled (default off).
  Deliberate deviation: passwords > 14 bytes get no LM hash instead of the
  Crypt::SmbHash truncation.

- ID counters: uidNumber/gidNumber live in the sambaUnixIdPool entry
  (sambaUnixIdPooldn, base scope); the value IS the next id. sambaNextRid
  (sambaDomain entry) is the LATEST rid. Candidates already in use are
  skipped (uid_is_free / gid_is_free / rid_is_free). We advance counters
  with an atomic delete-old+add-new modify and retry on conflict (Perl did
  a racy replace).
- Legacy server config: bare host + masterPort/slavePort + ldapSSL; reads
  fall back from slave to master (with slave creds) when they differ.
- Perl interpolated names into filters unescaped; we always escape
  (models.escape_filter), allowing "*" only for list templates.
- ldap3 MOCK_SYNC quirks: a failed delete+add modify is NOT atomic in the
  mock (it applies the add) -- test swap conflicts with a fake session;
  modify_dn with both a new RDN and new_superior ignores the new RDN --
  hence Session.move() and Session.rename() are separate steps.

- Write commands: validate everything first, then write as few operations
  as possible (group add = one LDAP add; group mod = one modify + optional
  rename). Per-member problems in group mod are warnings, as in Perl.
- After a successful change, call common.invalidate_caches(cfg,
  Invalidation().add_users(...).add_groups(...)) with every user/group the
  command touched (old and new names on renames, groups whose memberUid
  changed); Invalidation(everything=True) for populate and gid changes.
  caches.py turns it into `sss_cache -u/-g/-E` (key sss_cache) and
  `nscd -i passwd|group` (key nscd); each runs if installed, "" disables.
  Tests: mock_ldap records Invalidations; conftest.invalidated(sess).
- Local NSS checks (models.local_gid_exists / local_user_exists) mirror
  Perl's getgrgid/getpwnam; tests stub them (conftest no_local_accounts).
- Filesystem side effects (home dirs) happen after the LDAP change and in
  the CLI layer; their failures are reported as "X was deleted, but ..."
  (exit 1). Tests patch write.os.geteuid for root-only paths.
- Legacy key userHomePrefix (0.8.4 and older) is mapped to userHome in
  SmbldapConfig.from_dict when userHome is not set.
- accounts.add_user takes callbacks for interactive/external steps
  (confirm_ous, smbpasswd, now) so it stays testable; anything the user
  types (e.g. -i password) is read in the CLI before add_user is called.
- user add -P calls main(["passwd", (-B), (-p), user]) after creating the
  account (Perl exec'd smbldap-passwd the same way).
- Non-root commands: load(args, require_bind=False) gives cfg.bind None;
  find the user's DN with common.own_dn (anonymous search, fallback
  uid=<user>,<usersdn>) and bind via common.connect_as. Root check: common.is_root();
  tests patch it and common.current_login.
- Python 3.13 has no crypt module: passwords.crypt() calls libcrypt via
  ctypes; "*0"/"*1" results mean a rejected salt. macOS has no libcrypt
  (CRYPT is a Linux-only feature; tests skip via crypt_available()).
- Piping the tree into a container from macOS: use
  COPYFILE_DISABLE=1 tar --no-xattrs, or GNU tar warns about
  LIBARCHIVE.xattr headers (and ._ AppleDouble files appear).

## CLI conventions

- Exit codes: 0 ok, 1 LDAP error (`ldap_client.LdapError`), 2 config/usage
  error, 3 "not implemented yet".
- Handlers are registered in `cli.IMPLEMENTED[(group, action)]`; anything
  not registered prints "not implemented yet" and accepts any arguments, so
  legacy shim invocations never crash. Implemented commands reject unknown
  arguments.
- Global option `-c/--config FILE` overrides SMBLDAP_CONF.
- Adding a command: write add_<x>_args(parser) + cmd_<x>(args) and register
  it in a COMMANDS dict (see cli/read.py); handlers get LDAP via
  common.connect(cfg, write=...) and wrap it in models.Directory.
- List-valued options whose value may start with "-" are listed in
  cli.LIST_OPTIONS; main() glues such values to the option before parsing.
- Warnings go through logging (stderr "smbldap: WARNING: ..."); in tests
  assert them with caplog, not capsys.
- Options whose value may start with "-" in ONE command only (migrate
  pwdump-accounts -A/-W "-m -x"; user add -W is a flag) go in
  cli.COMMAND_LIST_OPTIONS, not LIST_OPTIONS.
- migrate: per-line problems are warnings (exit 1 at the end); pwdump
  creates accounts via main(["user", "add", ...]) and groups via
  main(["group", "add", ...]) like Perl exec'd the scripts. -a follows the
  domain's RID mode (populate's domain uses sambaNextRid).
- Test helpers must not be named setup()/teardown() at module level:
  pytest 7 (EL9/10, Debian 12, Ubuntu 24.04) runs them as nose-style hooks.
- Legacy names live in cli.shims.LEGACY_NAMES (used by docs/completion).
- ldapSchema = rfc2307 | rfc2307bis | ad (SSSD's ldap_schema names; was
  groupSchema in 2.1.0, kept as a LEGACY_RENAMES alias). Each mode is a
  models.Profile (PROFILES): login/RDN/home attributes, user/group
  filters, group classes, ID counter class+attributes, member_dns,
  groups_need_members. Directory.ad / not_in_ad() (raises
  UnsupportedError -> exit 2) guard AD-only differences; read names via
  d.login_name()/d.group_name(), never entry.get("uid"/"cn") directly.
  Only request attributes the server's schema has (ldap3 rejects unknown
  names client-side; the mock does not) -- see Directory._group_attrs.
  AD specifics: unicodePwd (quoted UTF-16LE, admin replace / self
  delete+add, needs LDAPS/STARTTLS: common.encrypted), users created
  disabled (514), -I/-J = userAccountControl, -e = accountExpires
  (FILETIME), -B = pwdLastSet; -r renames the DN only if CN == login
  (plan.rename_dn); own_dn = implicit UPN; populate only sets the IDMU
  counters. Built WITHOUT the user's ad_probe.py report (user decision):
  Windows-only surprises become 2.2.x patches. tools/ad_probe.py collects
  that report. Integration: tests/integration/ad = Samba AD DC
  (--privileged, provisioned at start), LDAP_GROUP_SCHEMA=ad, tests in
  test_ad.py; slapd_helpers.wipe() empties OU=smbldap-test in AD.
  examples/smbldap-<mode>.conf.example: one complete smbldap.conf per mode;
  test_golden.test_schema_mode_examples_load checks all three load.
- RFC 2307bis (ldapSchema="rfc2307bis", groupMemberUid="0"|"1"): ALL
  membership goes through models.Directory (member_filter,
  groups_with_member, member_names, is_member, member_changes,
  update_group_members, resolve_members). Never write memberUid/member
  directly elsewhere. member_changes refuses to empty a groupOfNames
  group (user decision: no placeholder members). update_group_members
  re-reads the group and retries on rc 16/20 (refint may have changed it);
  OpenLDAP's permissive-modify control only forgives adds, not deletes of
  missing values. user mod plans group_ops ("add"/"remove"/"move") and
  computes values at write time (new DN only exists after move/rename).
  Verified on slapd 2.6: refint rewrites member DNs on rename/move and
  removes them on delete, but silently leaves a group's LAST member DN
  dangling -- hence the pre-check in delete_user.
- Every subcommand accepts -?/--help; -h too unless the command uses -h
  itself (user show -h = human-readable, as in smbldap-usershow).
- Output deviations from Perl are listed in README.md; keep that list current.

## Next steps

1. Possible next items: upgrade test from the distributions' Perl
   smbldap-tools 0.9.x packages; zsh completion; CI that runs
   the container builds and integration tests; integration tests against
   389-ds or a RHEL-family slapd; ldaps:// (port 636).
2. Remaining backlog items below.

## Backlog (requested by the user; not started)

- ~~SSSD as a first-class cache layer~~ -- DONE: caches.py, config key
  sss_cache (default /usr/sbin/sss_cache, automatic when installed, ""
  disables), targeted -u/-g invalidation, -E for populate/gid changes.
- ~~Trivial native packaging~~ -- DONE: `make srpm/rpm/deb/dist`,
  `make rpm-in-container` / `deb-in-container [IMAGE=...]`
  (packaging/build-in-container.sh). Spec template
  packaging/rpm/smbldap-tools.spec.in, Debian files in packaging/debian/
  (copied to debian/ by make; changelog generated). Verified in containers:
  Rocky 9 + 10, Fedora 45, Debian 12 + 13, Ubuntu 24.04 (build, %check /
  pybuild unit tests, clean install, smoke run).
  - ~~smb.conf fallback for settings~~ -- DONE (config/smbconf.py).
  - ~~Porting the migration scripts~~ -- DONE (`smbldap migrate ...`,
    shims smbldap-migrate-*; Perl shipped them only as %doc).
  - ~~Man pages and shell completion~~ -- DONE: cli/docs.py generates
    doc/man/*.8 (smbldap.8, one page per subcommand, .so aliases for the
    legacy names) and doc/completion/smbldap (bash); output is COMMITTED
    and test_docs.py fails when stale -> run `make docs` after any CLI
    change. Packages install them (RPM %files, debian .manpages/.install;
    completion symlinks for every smbldap-* binary).
