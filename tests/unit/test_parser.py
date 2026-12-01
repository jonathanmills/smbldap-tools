# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

import pytest

from smbldap_tools.config.parser import ConfigParseError, parse_text

NL = chr(10)   # newline, written without a backslash escape
BS = chr(92)   # backslash, written without a backslash escape


def L(*lines):
    return NL.join(lines) + NL


def test_double_quoted_and_comment():
    cfg = parse_text(L('SID="S-1-5-21-1-2-3-4"  # domain SID'))
    assert cfg == {"SID": "S-1-5-21-1-2-3-4"}


def test_double_quoted_values_are_literal_like_perl():
    # userSmbHome="<bs><bs>PDC-SRV<bs>%U" must keep every backslash (UNC path)
    unc = BS + BS + "PDC-SRV" + BS + "%U"
    cfg = parse_text(L('userSmbHome="' + unc + '"', 'pw="se' + BS + 'cret"'))
    assert cfg == {"userSmbHome": unc, "pw": "se" + BS + "cret"}


def test_quoted_value_runs_to_last_quote():
    cfg = parse_text(L('a="x"y"', 'b="has # hash"  # comment', "c='it's'"))
    assert cfg == {"a": 'x"y', "b": "has # hash", "c": "it's"}


def test_semicolon_comment_and_unterminated_quote():
    assert parse_text(L("; old-style comment", 'a="1"')) == {"a": "1"}
    with pytest.raises(ConfigParseError, match="unterminated quote"):
        parse_text(L('a="oops'))


def test_single_quotes_are_literal():
    line = "a='x" + BS + BS + "ny'"
    assert parse_text(L(line))["a"] == "x" + BS + BS + "ny"


def test_unquoted_value_and_hash_in_value_kept():
    cfg = parse_text(L("scope=sub # tree", "lanman=0#x"))
    assert cfg == {"scope": "sub", "lanman": "0#x"}


def test_full_line_comment_and_blank_ignored():
    assert parse_text(L("# c", "", "   ")) == {}


def test_malformed_line_reports_line_number():
    with pytest.raises(ConfigParseError) as ei:
        parse_text(L('ok="1"', "not an assignment"))
    assert ei.value.line_no == 2


def test_duplicate_key_last_wins(caplog):
    with caplog.at_level("WARNING"):
        assert parse_text(L('a="1"', 'a="2"'))["a"] == "2"