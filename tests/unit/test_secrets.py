# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

import pytest

from pathlib import Path

from smbldap_tools.config import load_config
from smbldap_tools.config.paths import ConfigPaths
from smbldap_tools.config.schema import ConfigError
from smbldap_tools.config.secrets import SecretStr, load_bind_credentials

NL = chr(10)


def _paths(tmp_path):
    (tmp_path / 'smbldap.conf').write_text('suffix="dc=example,dc=com"' + NL)
    bind = ('masterDN="cn=Manager,dc=example,dc=com"' + NL
            + 'masterPw="s3cret"' + NL)
    (tmp_path / 'smbldap_bind.conf').write_text(bind)
    return ConfigPaths(tmp_path / 'smbldap.conf', tmp_path / 'smbldap_bind.conf',
                       Path('/etc/samba/smb.conf'), Path('/usr/bin'),
                       (tmp_path / 'smbldap.conf',))


def test_bind_conf_loaded_and_redacted(tmp_path):
    creds = load_bind_credentials(_paths(tmp_path), {})
    assert creds.master_dn == 'cn=Manager,dc=example,dc=com'
    assert 's3cret' not in repr(creds)
    assert str(creds.master_pw) == '<redacted>'


def test_secretstr_redacts_everywhere_but_reveal():
    s = SecretStr('hunter2')
    assert repr(s) == '<redacted>'
    assert str(s) == '<redacted>'
    assert f'{s}' == '<redacted>'
    assert '{}'.format(s) == '<redacted>'
    assert '%s' % s == '<redacted>'
    assert s.reveal() == 'hunter2'
    assert type(s.reveal()) is str


def test_env_credentials_take_precedence(tmp_path):
    creds = load_bind_credentials(_paths(tmp_path), {'SMBLDAP_MASTER_DN': 'cn=Env',
                                                     'SMBLDAP_MASTER_PW': 'pw'})
    assert creds.master_dn == 'cn=Env'


def test_missing_everything_is_fatal(tmp_path):
    p = ConfigPaths(tmp_path / 'smbldap.conf', tmp_path / 'nope.conf',
                    Path('/etc/samba/smb.conf'), Path('/usr/bin'), ())
    with pytest.raises(ConfigError):
        load_bind_credentials(p, {})


def test_load_config_end_to_end(tmp_path):
    paths = _paths(tmp_path)
    cfg = load_config(env={'SMBLDAP_CONF': str(paths.main_conf)}, paths=paths)
    assert cfg.values.suffix == 'dc=example,dc=com'