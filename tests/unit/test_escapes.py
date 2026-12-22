"""qna-style %XX escapes: Web Reports' answer text, and the opt-in inverse."""

from __future__ import annotations

import pytest

from bigfix_remote_session_relevance import (
    ResultError,
    SessionRelevanceResult,
    escape_answer,
    escape_result,
    unescape_answer,
)
from bigfix_remote_session_relevance.escapes import escape_controls

# (as Web Reports sends it, decoded) -- observed live on 11.0.7 (issue #5).
PAIRS = [
    ("a%25b", "a%b"),
    ("a%2541", "a%41"),
    ("a%09b", "a\tb"),
    ("x%0ay", "x\ny"),
    ("a%0db", "a\rb"),
    ("a%00b", "a\x00b"),
    ("a%01b", "a\x01b"),
    ("a%1fb", "a\x1fb"),
    ("a%7fb", "a\x7fb"),
    ('a b,c;"d" café €', 'a b,c;"d" café €'),
    ("", ""),
]


@pytest.mark.parametrize(("escaped", "decoded"), PAIRS)
def test_unescape(escaped: str, decoded: str) -> None:
    assert unescape_answer(escaped) == decoded


@pytest.mark.parametrize(("escaped", "decoded"), PAIRS)
def test_escape_is_web_reports_form(escaped: str, decoded: str) -> None:
    assert escape_answer(decoded) == escaped


def test_unescape_accepts_uppercase_hex() -> None:
    assert unescape_answer("A%7FB%0A") == "A\x7fB\n"


def test_unescape_leaves_bare_percent() -> None:
    assert unescape_answer("100% %z1 %4") == "100% %z1 %4"
    assert unescape_answer("end%") == "end%"
    assert unescape_answer("%") == "%"


def test_escape_set_is_percent_and_controls_only() -> None:
    escaped = {chr(c) for c in range(0x100) if escape_answer(chr(c)) != chr(c)}
    assert escaped == {"%", *map(chr, range(0x20)), "\x7f"}


def test_round_trip_every_low_character() -> None:
    text = "".join(chr(c) for c in range(0x100))
    assert unescape_answer(escape_answer(text)) == text


def test_escape_result_escapes_every_string_leaf() -> None:
    result = SessionRelevanceResult.from_values(
        "q",
        [["a%b", 1, True], ["x\ny", 2, False]],
        type="( string, integer, boolean )",
        plural=True,
    )
    out = escape_result(result)
    assert out.answers == (("a%25b", 1, True), ("x%0ay", 2, False))
    assert out.answer_strings == ("a%25b, 1, True", "x%0ay, 2, False")
    assert out.type == result.type
    assert out.plural is True


def test_escape_result_escapes_dict_values() -> None:
    # Explorer `keys` output: names are the caller's, values are answer text.
    result = SessionRelevanceResult.from_values("q", [{"name": "a\tb", "n": 1}], type=None)
    assert escape_result(result).answers == ({"name": "a%09b", "n": 1},)


def test_escape_result_leaves_errors_alone() -> None:
    failed = SessionRelevanceResult.failure(
        "q", ResultError(kind="session_relevance", message="User-defined error: a%b c")
    )
    assert escape_result(failed) is failed


def test_escape_result_without_anything_to_escape_is_the_same_result() -> None:
    result = SessionRelevanceResult.from_values("q", [["café", 1]], type="( string, integer )")
    assert escape_result(result) is result


@pytest.mark.parametrize("text", ["a\u00a0b", "a\u2028b", "a\x85b", "a\x80b", "€"])
def test_non_ascii_unprintable_is_never_escaped(text: str) -> None:
    # Only ASCII controls are escaped; a printable-text shortcut must not
    # widen that to every non-printable character.
    assert escape_answer(text) == text
    assert unescape_answer(text) == text


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("\x1b[31mred\x1b[0m", "%1b[31mred%1b[0m"),
        ("one\ntwo", "one%0atwo"),
        ("over\rwrite", "over%0dwrite"),
        ("bell\x07 del\x7f", "bell%07 del%7f"),
        ("csi\x9b31m nel\x85", "csi%9b31m nel%85"),  # C1 controls
        ("a\tb", "a\tb"),  # tab moves the cursor right, nothing more
        ("50% of %SystemRoot%", "50% of %SystemRoot%"),  # "%" stays readable
        ("café ✓ \xa0", "café ✓ \xa0"),  # NBSP is not printable, but harmless
    ],
)
def test_escape_controls_for_display(text: str, shown: str) -> None:
    assert escape_controls(text) == shown


def test_escape_controls_can_keep_newlines() -> None:
    assert escape_controls("a\nb\x1b", keep_newlines=True) == "a\nb%1b"


# -- characterization (issue #73) -----------------------------------------------
# Pins today's behavior before this code moves upstream (bigfix-content-common).


def test_unescape_decodes_one_character_per_escape_not_utf8() -> None:
    # Each %xx is chr(byte): a UTF-8 sequence is not joined. (bigfix-remote-
    # client-relevance agrees; the runner's urllib.parse.unquote would give "é".)
    assert unescape_answer("x%c3%a9") == "x\u00c3\u00a9"
    assert unescape_answer("%ff%80") == "\u00ff\u0080"


def test_unescape_without_percent_is_the_same_object() -> None:
    text = "no escapes here"
    assert unescape_answer(text) is text


def test_escape_answer_fast_path_is_the_same_object() -> None:
    text = "printable, no percent"
    assert escape_answer(text) is text


def test_escape_answer_is_lowercase_hex() -> None:
    assert escape_answer("\x1b\x7f") == "%1b%7f"


def test_escape_controls_set_is_c0_but_tab_del_and_c1() -> None:
    shown = {chr(c) for c in range(0x100) if escape_controls(chr(c)) != chr(c)}
    assert shown == {*map(chr, range(0x20)), *map(chr, range(0x7F, 0xA0))} - {"\t"}
    assert escape_controls("\x9b") == "%9b"


def test_escape_controls_leaves_percent_and_tab() -> None:
    assert escape_controls("%SystemRoot%\t\x00") == "%SystemRoot%\t%00"


def test_escape_controls_keep_newlines_still_escapes_cr() -> None:
    assert escape_controls("a\r\nb", keep_newlines=True) == "a%0d\nb"


def test_escape_controls_printable_is_the_same_object() -> None:
    text = "café €"
    assert escape_controls(text) is text


def test_escape_controls_leaves_unprintable_above_latin1() -> None:
    # Pinned, not endorsed: line/paragraph separators and bidi overrides are
    # not printable but are shown as is, since only C0, DEL and C1 are escaped.
    assert escape_controls("a\u2028b\u202ec\u2029") == "a\u2028b\u202ec\u2029"
