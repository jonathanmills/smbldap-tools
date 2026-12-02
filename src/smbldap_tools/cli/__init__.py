# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""The `smbldap` command: one argparse tree, one implementation per operation.

Exit codes: 0 ok, 1 LDAP/operational error, 2 config or usage error,
3 operation not implemented yet.
"""
from __future__ import annotations

import argparse
import logging
import sys
from dataclasses import fields

from .. import __version__
from ..config import ConfigError, ConfigParseError
from ..ldap_client import LdapError
from ..models import ModelError, UnsupportedError
from ..passwords import PasswordError
from . import migrate, passwd, populate, read, userinfo, write
from .common import (EXIT_CONFIG, EXIT_INTERRUPTED, EXIT_LDAP, EXIT_NOT_IMPLEMENTED,  # noqa: F401
                     EXIT_OK, PROG, load)


# (group, action, help). group None = top-level command.
COMMANDS: tuple[tuple[str | None, str, str], ...] = (
    ("user", "add", "create a user (or computer) account"),
    ("user", "del", "delete a user account"),
    ("user", "mod", "modify a user account"),
    ("user", "show", "show a user entry"),
    ("user", "list", "list users"),
    ("user", "info", "let a user change their own gecos/shell/phone"),
    ("group", "add", "create a group"),
    ("group", "del", "delete a group"),
    ("group", "mod", "modify a group or its members"),
    ("group", "show", "show a group entry"),
    ("group", "list", "list groups"),
    (None, "populate", "populate the directory with the base Samba/POSIX entries"),
    (None, "passwd", "change a user's Unix and/or Samba password"),
    ("migrate", "unix-accounts", "import users from passwd/shadow/master.passwd files"),
    ("migrate", "unix-groups", "import groups from a group file"),
    ("migrate", "pwdump-accounts", "import Windows accounts from pwdump output"),
    ("migrate", "pwdump-groups", "import Windows groups from `net group` output"),
    ("config", "validate", "load the configuration and report problems"),
    ("config", "show", "print the effective configuration (secrets redacted)"),
)

GROUP_HELP = {
    "user": "manage user and computer accounts",
    "group": "manage groups",
    "migrate": "import accounts and groups from Unix files or Windows dumps",
    "config": "check or display the configuration",
}


# --------------------------------------------------------- config commands

def cmd_config_validate(args: argparse.Namespace) -> int:
    cfg = load(args)
    print(f"{cfg.paths.main_conf}: OK")
    return EXIT_OK


def _quote(value: str) -> str:
    """Render a value in the legacy double-quoted form. Quoted values are
    literal up to the last quote on the line, so no escaping is needed."""
    return '"' + value + '"'


def cmd_config_show(args: argparse.Namespace) -> int:
    cfg = load(args)
    out = [f"# main config: {cfg.paths.main_conf}"]
    for f in fields(cfg.values):
        if f.name != "extra":
            if f.name in cfg.sources:
                out.append(f"# {f.name}: from {cfg.sources[f.name]}")
            out.append(f"{f.name}={_quote(getattr(cfg.values, f.name))}")
    if cfg.values.extra:
        out.append("# unknown keys (ignored)")
        out.extend(f"{k}={_quote(v)}" for k, v in sorted(cfg.values.extra.items()))
    out.append(f"# bind config: {cfg.paths.bind_conf}")
    out.append(f"masterDN={_quote(cfg.bind.master_dn)}")
    out.append(f"masterPw={_quote(str(cfg.bind.master_pw))}")
    out.append(f"slaveDN={_quote(cfg.bind.slave_dn)}")
    out.append(f"slavePw={_quote(str(cfg.bind.slave_pw))}")
    print(chr(10).join(out))
    return EXIT_OK


def _no_args(p: argparse.ArgumentParser) -> None:
    pass


#: Commands implemented in the read/write/passwd modules: key -> (adder, handler).
_MODULE_COMMANDS = {**read.COMMANDS, **write.COMMANDS, **passwd.COMMANDS,
                    **populate.COMMANDS, **userinfo.COMMANDS, **migrate.COMMANDS}

#: (group, action) -> handler. Tests may add entries.
IMPLEMENTED = {
    ("config", "validate"): cmd_config_validate,
    ("config", "show"): cmd_config_show,
    **{key: handler for key, (_, handler) in _MODULE_COMMANDS.items()},
}

#: (group, action) -> function adding that command's arguments.
ARGUMENTS = {
    ("config", "validate"): _no_args,
    ("config", "show"): _no_args,
    **{key: adder for key, (adder, _) in _MODULE_COMMANDS.items()},
}


def _not_implemented(name: str):
    def handler(args: argparse.Namespace) -> int:
        print(f"{PROG}: '{name}' is not implemented yet", file=sys.stderr)
        return EXIT_NOT_IMPLEMENTED
    return handler


# ------------------------------------------------------------------ parser

def _add_help(p: argparse.ArgumentParser) -> None:
    """-?/--help everywhere (the legacy scripts used -?); -h too unless the
    command uses -h for something else (user show: human-readable)."""
    opts = ["-?", "--help"]
    if "-h" not in p._option_string_actions:
        opts.insert(0, "-h")
    p.add_argument(*opts, action="help", help="show this help message and exit")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG, description="Manage Samba/POSIX users and groups stored in LDAP.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-c", "--config", metavar="FILE",
                        help="path to smbldap.conf (overrides SMBLDAP_CONF)")
    top = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)

    groups: dict[str, argparse._SubParsersAction] = {}
    for group, action, help_text in COMMANDS:
        if group is None:
            sub = top.add_parser(action, help=help_text, description=help_text, add_help=False)
            name = action
        else:
            if group not in groups:
                gp = top.add_parser(group, help=GROUP_HELP[group], description=GROUP_HELP[group])
                groups[group] = gp.add_subparsers(dest="action", metavar="ACTION", required=True)
            sub = groups[group].add_parser(action, help=help_text, description=help_text,
                                           add_help=False)
            name = f"{group} {action}"
        handler = IMPLEMENTED.get((group, action))
        if handler is not None:
            ARGUMENTS.get((group, action), _no_args)(sub)
        _add_help(sub)
        sub.set_defaults(func=handler or _not_implemented(name), implemented=handler is not None)
    return parser


#: Options whose value may legitimately start with "-" (user mod -G -staff,
#: -Z -title, -M -addr: remove from a list), as Perl's Getopt allowed.
LIST_OPTIONS = {"-G", "--group", "-M", "--mail", "--mailAddresses", "-O", "--mailLocalAddress",
                "-T", "--mailToAddress", "-Z", "--attr"}

#: The same for one command only: (group, action) -> options.
COMMAND_LIST_OPTIONS = {
    ("migrate", "pwdump-accounts"): {"-A", "-W"},   # -A "-m -x": options for user add
}


def _command_of(argv: list[str]) -> tuple[str, ...]:
    """The first two words that are not global options (-c FILE)."""
    words: list[str] = []
    i = 0
    while i < len(argv) and len(words) < 2:
        if argv[i] in ("-c", "--config"):
            i += 2
            continue
        if not argv[i].startswith("-"):
            words.append(argv[i])
        i += 1
    return tuple(words)


def _attach_dash_values(argv: list[str]) -> list[str]:
    """'-G', '-staff' -> '-G-staff' (and '--group=-staff'), so argparse does
    not take the value for an option."""
    options = LIST_OPTIONS | COMMAND_LIST_OPTIONS.get(_command_of(argv), set())
    out: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        nxt = argv[i + 1] if i + 1 < len(argv) else ""
        if arg in options and nxt.startswith("-") and nxt not in ("-", "--"):
            out.append(f"{arg}={nxt}" if arg.startswith("--") else arg + nxt)
            i += 2
            continue
        out.append(arg)
        i += 1
    return out


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format=f"{PROG}: %(levelname)s: %(message)s")
    parser = build_parser()
    argv = _attach_dash_values(list(sys.argv[1:] if argv is None else argv))
    try:
        args, extra = parser.parse_known_args(argv)
        if extra and args.implemented:
            parser.error("unrecognized arguments: " + " ".join(extra))
    except SystemExit as exc:  # --help/--version (0) or usage error (2)
        return exc.code if isinstance(exc.code, int) else EXIT_CONFIG

    try:
        return args.func(args)
    except (KeyboardInterrupt, EOFError):
        # Ctrl-C or Ctrl-D (getpass raises EOFError) at an interactive prompt:
        # no traceback, shell convention 130
        print(f"\n{PROG}: aborted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except (ConfigError, ConfigParseError) as exc:
        print(f"{PROG}: config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except LdapError as exc:
        print(f"{PROG}: LDAP error: {exc}", file=sys.stderr)
        return EXIT_LDAP
    except UnsupportedError as exc:
        print(f"{PROG}: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except (ModelError, PasswordError) as exc:
        print(f"{PROG}: {exc}", file=sys.stderr)
        return EXIT_LDAP
