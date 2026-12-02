# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

"""cli/docs.py: the committed man pages and bash completion match the CLI."""
from pathlib import Path

import pytest

from smbldap_tools.cli import COMMANDS
from smbldap_tools.cli.docs import bash_completion, man_pages, roff
from smbldap_tools.cli.shims import LEGACY_NAMES

BS = chr(92)
DOC = Path(__file__).resolve().parents[2] / "doc"


@pytest.mark.skipif(not (DOC / "man").is_dir(), reason="doc/ not in this tree")
def test_committed_docs_are_up_to_date():
    pages = man_pages()
    committed = {p.name: p.read_text() for p in (DOC / "man").glob("*.8")}
    assert committed == pages, "run `make docs` and commit doc/man"
    assert (DOC / "completion" / "smbldap").read_text() == bash_completion(), \
        "run `make docs` and commit doc/completion"


def test_a_page_for_every_command_and_legacy_name():
    pages = man_pages()
    assert "smbldap.8" in pages
    for group, action, _ in COMMANDS:
        name = "smbldap-" + "-".join(w for w in (group, action) if w) + ".8"
        assert pages[name].startswith(".TH ")
    for legacy in LEGACY_NAMES:
        assert legacy + ".8" in pages
    assert pages["smbldap-useradd.8"] == ".so man8/smbldap-user-add.8" + chr(10)
    assert pages["smbldap-passwd.8"].startswith(".TH ")   # same name: the page itself


def test_options_are_documented():
    page = man_pages()["smbldap-migrate-pwdump-accounts.8"]
    assert BS + "fB" + BS + "-A" + BS + "fR " + BS + "fIOPTS" + BS + "fR" in page
    assert "process only people, ignore computers" in page


def test_roff_escaping():
    assert roff(BS + BS + "pdc" + BS + "%U") == BS + "e" + BS + "epdc" + BS + "e%U"
    assert roff(".hidden" + chr(10) + "'quoted") == \
        BS + "&.hidden" + chr(10) + BS + "&'quoted"


def test_completion_covers_commands_and_legacy_names():
    script = bash_completion()
    assert '_smbldap_actions_migrate="unix-accounts unix-groups pwdump-accounts pwdump-groups"' \
        in script
    assert '_smbldap_args_user_add="user"' in script
    assert '_smbldap_args_group_mod="group"' in script
    assert '_smbldap_args_migrate_pwdump_accounts="file"' in script
    for legacy in LEGACY_NAMES:
        assert f" {legacy}" + chr(10) in script
    assert BS not in script
