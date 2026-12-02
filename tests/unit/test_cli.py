# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

from importlib.metadata import entry_points

import pytest

from smbldap_tools import __version__, cli
from smbldap_tools.cli import COMMANDS, main, shims
from smbldap_tools.config.parser import parse_text

NL = chr(10)
BS = chr(92)


def test_version(capsys):
    assert main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_no_command_is_usage_error(capsys):
    assert main([]) == 2
    assert "usage:" in capsys.readouterr().err


def test_help_exits_zero(capsys):
    assert main(["user", "add", "--help"]) == 0
    assert "smbldap user add" in capsys.readouterr().out


def test_config_validate_ok(conf, capsys):
    assert main(["config", "validate"]) == 0
    assert capsys.readouterr().out.strip() == f"{conf}: OK"


def test_config_option_overrides_env(conf, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SMBLDAP_CONF", str(tmp_path / "nope.conf"))
    assert main(["--config", str(conf), "config", "validate"]) == 0
    assert "OK" in capsys.readouterr().out


def test_config_validate_missing_file(conf, tmp_path, capsys):
    missing = tmp_path / "nope.conf"
    assert main(["-c", str(missing), "config", "validate"]) == 2
    err = capsys.readouterr().err
    assert "config error" in err and str(missing) in err


def test_config_validate_bad_value(conf, capsys):
    conf.write_text('suffix="dc=example,dc=com"' + NL + 'SID="S-1-2-3"' + NL)
    assert main(["config", "validate"]) == 2
    assert "invalid SID" in capsys.readouterr().err


def test_config_validate_parse_error(conf, capsys):
    conf.write_text("this is not a config line" + NL)
    assert main(["config", "validate"]) == 2
    assert "expected key" in capsys.readouterr().err


def test_config_show_redacts_and_round_trips(conf, capsys):
    assert main(["config", "show"]) == 0
    out = capsys.readouterr().out
    assert "t0pS3cret" not in out
    assert 'masterPw="<redacted>"' in out
    reparsed = parse_text(out)
    assert reparsed["suffix"] == "dc=example,dc=com"
    assert reparsed["usersdn"] == "ou=Users,dc=example,dc=com"
    assert reparsed["groupsdn"] == "ou=Groups,dc=example,dc=com"
    assert reparsed["userGecos"] == 'Quote " and dollar $x'
    assert reparsed["masterDN"] == "cn=Manager,dc=example,dc=com"


def test_implemented_commands_reject_unknown_args(conf, capsys):
    assert main(["config", "validate", "--bogus"]) == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_every_command_is_implemented():
    assert {(g, a) for g, a, _ in COMMANDS} == set(cli.IMPLEMENTED)


def test_not_implemented_handler_exits_3(monkeypatch, capsys):
    # the mechanism stays for future commands
    monkeypatch.delitem(cli.IMPLEMENTED, ("user", "info"))
    assert main(["user", "info", "-x", "anything"]) == 3
    assert "'user info' is not implemented yet" in capsys.readouterr().err


def test_ldap_errors_exit_1(monkeypatch, capsys):
    def boom(args):
        raise cli.LdapError("server down")
    monkeypatch.setitem(cli.IMPLEMENTED, ("user", "list"), boom)
    assert main(["user", "list"]) == 1
    assert "LDAP error: server down" in capsys.readouterr().err


SHIMS = {
    "useradd": ["user", "add"], "userdel": ["user", "del"], "usermod": ["user", "mod"],
    "usershow": ["user", "show"], "userlist": ["user", "list"], "userinfo": ["user", "info"],
    "groupadd": ["group", "add"], "groupdel": ["group", "del"], "groupmod": ["group", "mod"],
    "groupshow": ["group", "show"], "grouplist": ["group", "list"],
    "populate": ["populate"], "passwd": ["passwd"],
    "migrate-unix-accounts": ["migrate", "unix-accounts"],
    "migrate-unix-groups": ["migrate", "unix-groups"],
    "migrate-pwdump-accounts": ["migrate", "pwdump-accounts"],
    "migrate-pwdump-groups": ["migrate", "pwdump-groups"],
}


@pytest.mark.parametrize("name, prefix", SHIMS.items())
def test_shims_only_translate_argv(name, prefix, monkeypatch):
    seen = []
    monkeypatch.setattr(shims, "main", lambda argv: seen.append(argv) or 0)
    monkeypatch.setattr("sys.argv", ["smbldap-" + name, "-a", "bob"])
    assert getattr(shims, name.replace("-", "_"))() == 0
    assert seen == [prefix + ["-a", "bob"]]


def test_every_console_script_resolves():
    eps = [ep for ep in entry_points(group="console_scripts")
           if ep.value.startswith("smbldap_tools.")]
    names = {ep.name for ep in eps}
    assert names == {"smbldap"} | {"smbldap-" + n for n in SHIMS}
    for ep in eps:
        assert callable(ep.load())
