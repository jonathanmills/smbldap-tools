# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Public config API: load_config() -> Config (values + redacted bind credentials)."""
from __future__ import annotations

import os
from dataclasses import dataclass

from .parser import ConfigParseError, parse_file
from .paths import ConfigPaths, resolve_paths
from .schema import ConfigError, SmbldapConfig
from .secrets import BindCredentials, load_bind_credentials

__all__ = ["Config", "ConfigError", "ConfigParseError", "ConfigPaths",
           "SmbldapConfig", "BindCredentials", "load_config", "resolve_paths"]


@dataclass(frozen=True)
class Config:
    values: SmbldapConfig
    bind: BindCredentials
    paths: ConfigPaths


def load_config(env: dict | None = None, paths: ConfigPaths | None = None) -> Config:
    env = os.environ if env is None else env
    paths = paths or resolve_paths(env)
    if not paths.main_conf.is_file():
        if paths.main_conf in paths.searched:
            where = "searched: " + ", ".join(str(p) for p in paths.searched)
        else:
            where = f"no such file: {paths.main_conf}"
        raise ConfigError(
            f"configuration file not found; {where} (set SMBLDAP_CONF to override)"
        )
    values = SmbldapConfig.from_dict(parse_file(paths.main_conf))
    bind = load_bind_credentials(paths, env)
    return Config(values, bind, paths)