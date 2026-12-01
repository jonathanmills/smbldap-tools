# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Invalidate name-service caches after a change: SSSD and nscd.

Clients resolve users and groups through a cache: SSSD on current
systems, nscd on older ones (the Perl tools only knew nscd). After a
change the affected entries are invalidated so `id`, `getent` and logins
see it at once instead of after the cache timeout.

- SSSD (config key sss_cache, default /usr/sbin/sss_cache): targeted,
  `sss_cache -u <user>` / `-g <group>` for exactly the entries a command
  touched; `-E` (everything) for populate, gid changes, or more than
  MAX_TARGETED entries.
- nscd (config key nscd, default /usr/sbin/nscd): nscd can only flush a
  whole database, so `nscd -i passwd` and/or `nscd -i group`.

Each tool runs automatically when its binary is installed; setting the
key to "" disables it. Failures are ignored: sss_cache needs root and
reports an error for names that are not cached, and the caches expire on
their own anyway.
"""
from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

#: Above this many users + groups, flush everything instead.
MAX_TARGETED = 25


@dataclass
class Invalidation:
    """What a command changed."""
    users: set[str] = field(default_factory=set)
    groups: set[str] = field(default_factory=set)
    everything: bool = False

    def add_users(self, *names: str | None) -> "Invalidation":
        self.users.update(n for n in names if n)
        return self

    def add_groups(self, *names: str | None) -> "Invalidation":
        self.groups.update(n for n in names if n)
        return self

    @property
    def empty(self) -> bool:
        return not (self.users or self.groups or self.everything)


def _usable(path: str | None) -> bool:
    return bool(path) and os.access(path, os.X_OK)


def commands(cfg, inv: Invalidation) -> list[list[str]]:
    """The cache commands to run for `inv` (pure; for tests and -v output)."""
    argv: list[list[str]] = []
    if inv.empty:
        return argv
    if _usable(cfg.nscd):
        if inv.everything or inv.users:
            argv.append([cfg.nscd, "-i", "passwd"])
        if inv.everything or inv.groups:
            argv.append([cfg.nscd, "-i", "group"])
    if _usable(cfg.sss_cache):
        if inv.everything or len(inv.users) + len(inv.groups) > MAX_TARGETED:
            argv.append([cfg.sss_cache, "-E"])
        else:
            argv += [[cfg.sss_cache, "-u", u] for u in sorted(inv.users)]
            argv += [[cfg.sss_cache, "-g", g] for g in sorted(inv.groups)]
    return argv


def invalidate(cfg, inv: Invalidation) -> None:
    for argv in commands(cfg, inv):
        try:
            proc = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                  text=True, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            log.debug("cache invalidation %s failed: %s", argv, exc)
            continue
        if proc.returncode != 0:
            log.debug("cache invalidation %s exited %d: %s", argv, proc.returncode,
                      (proc.stderr or "").strip())
