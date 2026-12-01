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
import os
import sys
from dataclasses import fields

from .. import __version__
from ..config import Config, ConfigError, ConfigParseError, load_config
from ..ldap_client import LdapError

EXIT_OK = 0
EXIT_LDAP = 1
EXIT_CONFIG = 2
EXIT_NOT_IMPLEMENTED = 3

BS = chr(92)

PROG = "smbldap"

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
    ("config", "validate", "load the configuration and report problems"),
    ("config", "show", "print the effective configuration (secrets redacted)"),
)

GROUP_HELP = {
    "user": "manage user and computer accounts",
    "group": "manage groups",
    "config": "check or display the configuration",
}


# ----------------------------------------------------------------- handlers

def _load(args: argparse.Namespace) -> Config:
    env = dict(os.environ)
    if args.config:
        env["SMBLDAP_CONF"] = args.config
    return load_config(env)


def cmd_config_validate(args: argparse.Namespace) -> int:
    cfg = _load(args)
    print(f"{cfg.paths.main_conf}: OK")
    return EXIT_OK


def _quote(value: str) -> str:
    """Render a value in the legacy double-quoted form the parser reads back."""
    for ch in (BS, '"', "$"):
        value = value.replace(ch, BS + ch)
    return '"' + value + '"'


def cmd_config_show(args: argparse.Namespace) -> int:
    cfg = _load(args)
    out = [f"# main config: {cfg.paths.main_conf}"]
    for f in fields(cfg.values):
        if f.name != "extra":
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


IMPLEMENTED = {
    ("config", "validate"): cmd_config_validate,
    ("config", "show"): cmd_config_show,
}


def _not_implemented(name: str):
    def handler(args: argparse.Namespace) -> int:
        print(f"{PROG}: '{name}' is not implemented yet", file=sys.stderr)
        return EXIT_NOT_IMPLEMENTED
    return handler


# ------------------------------------------------------------------ parser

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
            sub = top.add_parser(action, help=help_text, description=help_text)
            name = action
        else:
            if group not in groups:
                gp = top.add_parser(group, help=GROUP_HELP[group], description=GROUP_HELP[group])
                groups[group] = gp.add_subparsers(dest="action", metavar="ACTION", required=True)
            sub = groups[group].add_parser(action, help=help_text, description=help_text)
            name = f"{group} {action}"
        handler = IMPLEMENTED.get((group, action))
        sub.set_defaults(func=handler or _not_implemented(name), implemented=handler is not None)
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format=f"{PROG}: %(levelname)s: %(message)s")
    parser = build_parser()
    try:
        args, extra = parser.parse_known_args(argv)
        if extra and args.implemented:
            parser.error("unrecognized arguments: " + " ".join(extra))
    except SystemExit as exc:  # --help/--version (0) or usage error (2)
        return exc.code if isinstance(exc.code, int) else EXIT_CONFIG

    try:
        return args.func(args)
    except (ConfigError, ConfigParseError) as exc:
        print(f"{PROG}: config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except (OSError, UnicodeDecodeError) as exc:
        print(f"{PROG}: cannot read configuration: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except LdapError as exc:
        print(f"{PROG}: LDAP error: {exc}", file=sys.stderr)
        return EXIT_LDAP
