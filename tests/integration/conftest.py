# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""Pytest hooks and fixtures for the slapd integration tests; the helpers
live in slapd_helpers.py (a unique module name: tests/unit has its own
conftest.py, and "from conftest import ..." would be ambiguous)."""
import time
from pathlib import Path

import pytest

from slapd_helpers import URI, memory_config, wipe, write_config
from smbldap_tools import accounts, models, usermod
from smbldap_tools.cli import common, main
from smbldap_tools.ldap_client import LdapClient, LdapError


def pytest_collection_modifyitems(config, items):
    if URI:
        return
    skip = pytest.mark.skip(reason="TEST_LDAP_URI not set (run `make test-integration`)")
    here = Path(__file__).parent
    for item in items:
        if here in Path(item.fspath).parents:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def server():
    """Wait (up to 30 s) until the server accepts the admin bind."""
    if not URI:
        pytest.skip("TEST_LDAP_URI not set")
    deadline = time.time() + 30
    while True:
        try:
            with LdapClient(memory_config()).connect_master():
                return URI
        except LdapError:
            if time.time() > deadline:
                raise
            time.sleep(1)


@pytest.fixture
def conf(server, tmp_path, monkeypatch):
    return write_config(tmp_path, monkeypatch)


@pytest.fixture
def populated(conf, capsys):
    """An empty directory, then `smbldap populate` (no password prompt)."""
    wipe()
    assert main(["populate", "--no-admin-password"]) == 0
    capsys.readouterr()
    return conf


@pytest.fixture(autouse=True)
def no_local_accounts(monkeypatch):
    """Results must not depend on the machine's own passwd/group files."""
    monkeypatch.setattr(models, "local_user_exists", lambda name: False)
    monkeypatch.setattr(models, "local_gid_exists", lambda gid: False)
    monkeypatch.setattr(accounts, "local_uid_exists", lambda uid: False)
    monkeypatch.setattr(usermod, "local_uid_exists", lambda uid: False)


@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(common, "is_root", lambda: True)
    monkeypatch.setattr(common, "current_login", lambda: "root")


@pytest.fixture
def answers(monkeypatch):
    """answers("a", "b") makes getpass() and input() return these in order."""
    from smbldap_tools.cli import passwd, userinfo, write

    def setup(*values):
        it = iter(values)
        for module in (passwd, userinfo, write):
            monkeypatch.setattr(module.getpass, "getpass", lambda prompt="": next(it))
        monkeypatch.setattr("builtins.input", lambda prompt="": next(it))
    return setup
