# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""caches.py (SSSD and nscd invalidation) and what each command invalidates."""
import dataclasses

import pytest

from conftest import CONFIG, NL, invalidated
from smbldap_tools import caches
from smbldap_tools.caches import Invalidation, commands
from smbldap_tools.cli import common, main
from smbldap_tools.config.schema import SmbldapConfig


@pytest.fixture
def tools(tmp_path):
    """Fake nscd and sss_cache that log their arguments."""
    log = tmp_path / "calls"
    paths = {}
    for name in ("nscd", "sss_cache"):
        script = tmp_path / name
        script.write_text("#!/bin/sh" + NL + f'echo "{name} $*" >> {log}' + NL)
        script.chmod(0o755)
        paths[name] = str(script)
    cfg = dataclasses.replace(CONFIG, **paths)
    cfg.log = log
    return cfg


def test_defaults_and_disable_keys():
    cfg = SmbldapConfig.from_dict({"suffix": "dc=x"})
    assert (cfg.nscd, cfg.sss_cache) == ("/usr/sbin/nscd", "/usr/sbin/sss_cache")
    cfg = SmbldapConfig.from_dict({"suffix": "dc=x", "sss_cache": "", "nscd": ""})
    assert commands(cfg, Invalidation(everything=True)) == []


def test_targeted_commands(tools):
    inv = Invalidation().add_users("bob", "alice", None).add_groups("staff")
    assert commands(tools, inv) == [
        [tools.nscd, "-i", "passwd"], [tools.nscd, "-i", "group"],
        [tools.sss_cache, "-u", "alice"], [tools.sss_cache, "-u", "bob"],
        [tools.sss_cache, "-g", "staff"]]
    # nscd only flushes the database that changed
    assert commands(tools, Invalidation().add_users("bob"))[0] == [tools.nscd, "-i", "passwd"]
    assert commands(tools, Invalidation()) == []


def test_everything_or_too_many_flushes_all(tools):
    assert commands(tools, Invalidation(everything=True))[-1] == [tools.sss_cache, "-E"]
    many = Invalidation().add_users(*(f"u{i}" for i in range(caches.MAX_TARGETED + 1)))
    assert commands(tools, many)[-1] == [tools.sss_cache, "-E"]
    assert len(commands(tools, many)) == 2  # nscd passwd + sss_cache -E


def test_missing_binaries_are_skipped(tools, tmp_path):
    cfg = dataclasses.replace(tools, sss_cache=str(tmp_path / "missing"), nscd="")
    assert commands(cfg, Invalidation(everything=True)) == []


def test_invalidate_runs_tools_and_ignores_failures(tools, tmp_path, caplog):
    caches.invalidate(tools, Invalidation().add_users("bob").add_groups("staff"))
    assert tools.log.read_text().splitlines() == [
        "nscd -i passwd", "nscd -i group", "sss_cache -u bob", "sss_cache -g staff"]
    failing = tmp_path / "failing"
    failing.write_text("#!/bin/sh" + NL + "echo 'No cache object matched' >&2; exit 2" + NL)
    failing.chmod(0o755)
    with caplog.at_level("DEBUG"):
        caches.invalidate(dataclasses.replace(tools, sss_cache=str(failing), nscd=""),
                          Invalidation().add_users("ghost"))  # no exception
    assert "No cache object matched" in caplog.text


# ------------------------------------------------ what each command invalidates

def test_rename_invalidates_old_and_new_names_and_groups(mock_ldap, capsys):
    assert main(["user", "mod", "-r", "alicia", "alice"]) == 0
    assert invalidated(mock_ldap) == [(["alice", "alicia"], ["Domain Admins", "staff"], False)]


def test_group_membership_and_gid_changes(mock_ldap, capsys):
    assert main(["group", "mod", "-m", "bob", "-n", "admins", "Domain Admins"]) == 0
    assert invalidated(mock_ldap) == [(["bob"], ["Domain Admins", "admins"], False)]
    mock_ldap.caches.clear()
    assert main(["group", "mod", "-g", "1500", "staff"]) == 0
    assert invalidated(mock_ldap)[0][2] is True  # primary-group users: flush all


def test_user_add_invalidates_changed_groups(mock_ldap, capsys):
    assert main(["user", "add", "-G", "staff", "carol"]) == 0
    assert invalidated(mock_ldap) == [(["carol"], ["staff"], False)]


def test_end_to_end_with_real_invalidate(mock_ldap, conf, tmp_path, monkeypatch, capsys):
    # undo the recording stub: run the real function with fake tools
    monkeypatch.setattr(common, "invalidate_caches",
                        lambda cfg, inv: caches.invalidate(cfg.values, inv))
    log = tmp_path / "calls"
    tool = tmp_path / "sss_cache"
    tool.write_text("#!/bin/sh" + NL + f'echo "$*" >> {log}' + NL)
    tool.chmod(0o755)
    with conf.open("a") as f:
        f.write(f'sss_cache="{tool}"' + NL + 'nscd=""' + NL)
    assert main(["user", "del", "bob"]) == 0
    assert log.read_text().splitlines() == ["-u bob", "-g staff"]
