# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

from pathlib import Path
from smbldap_tools.config.paths import resolve_paths


def test_env_override_wins(tmp_path, monkeypatch):
    conf = tmp_path / "custom.conf"
    conf.write_text('suffix="dc=t,dc=com"')
    paths = resolve_paths({"SMBLDAP_CONF": str(conf), "SMBLDAP_BIND_CONF": str(tmp_path / "b.conf")})
    assert paths.main_conf == conf
    assert paths.bind_conf == tmp_path / "b.conf"


def test_defaults_and_search_list():
    paths = resolve_paths({})
    assert paths.searched[0] == Path("/etc/smbldap-tools/smbldap.conf")
    assert paths.bind_conf.name == "smbldap_bind.conf"
    assert str(paths.smb_conf) == "/etc/samba/smb.conf"