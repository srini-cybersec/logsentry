"""Tests for Sigma-style selection matching and condition evaluation."""

from __future__ import annotations

import pytest

from logsentry.rules.matcher import (
    ConditionError,
    ConditionEvaluator,
    match_selection,
)
from tests.conftest import make_event


def ev(**fields):
    return make_event("2026-06-22T10:00:00Z", **fields)


def test_plain_equality_case_insensitive():
    assert match_selection(ev(user="Bob"), {"user": "bob"})
    assert not match_selection(ev(user="alice"), {"user": "bob"})


def test_list_value_is_or():
    assert match_selection(ev(event_id=4625), {"event_id": [4624, 4625]})


def test_contains_modifier():
    assert match_selection(ev(cmd="run -enc abc"), {"cmd|contains": "-enc"})


def test_startswith_endswith():
    assert match_selection(
        ev(process="C:/x/powershell.exe"), {"process|endswith": ".exe"}
    )
    assert match_selection(ev(url="/admin/login"), {"url|startswith": "/admin"})


def test_regex_modifier():
    assert match_selection(ev(url="/x/shell.php"), {"url|re": r"shell\.(php|jsp)"})


def test_regex_invalid_is_false():
    assert not match_selection(ev(url="x"), {"url|re": "("})


def test_numeric_modifiers():
    assert match_selection(ev(port=8080), {"port|gt": 1024})
    assert not match_selection(ev(port=80), {"port|gt": 1024})
    assert match_selection(ev(port=80), {"port|lte": 80})


def test_glob_wildcards():
    assert match_selection(ev(image="c:/win/cmd.exe"), {"image": "*cmd.exe"})


def test_null_matches_absence():
    assert match_selection(ev(other="x"), {"user": None})
    assert not match_selection(ev(user="bob"), {"user": None})


def test_all_modifier_requires_every_value():
    assert match_selection(ev(cmd="a b c"), {"cmd|contains|all": ["a", "b"]})
    assert not match_selection(ev(cmd="a c"), {"cmd|contains|all": ["a", "b"]})


def test_not_modifier_negates():
    assert match_selection(ev(user="bob"), {"user|not": "alice"})


def test_cidr_modifier():
    assert match_selection(ev(src_ip="10.0.0.5"), {"src_ip|cidr": "10.0.0.0/8"})
    assert not match_selection(ev(src_ip="192.168.1.1"), {"src_ip|cidr": "10.0.0.0/8"})


def test_list_of_maps_is_or():
    selection = [{"event_id": 1}, {"event_id": 2}]
    assert match_selection(ev(event_id=2), selection)


def test_keyword_list_matches_raw():
    event = make_event("2026-06-22T10:00:00Z", message="contains mimikatz here")
    assert match_selection(event, ["mimikatz", "sekurlsa"])


def test_missing_field_is_false():
    assert not match_selection(ev(other="x"), {"user|contains": "bob"})


# --- condition evaluator ---------------------------------------------------


def test_condition_and_or_not():
    ce = ConditionEvaluator("selection and not filter")
    assert ce.evaluate({"selection": True, "filter": False})
    assert not ce.evaluate({"selection": True, "filter": True})


def test_condition_or():
    ce = ConditionEvaluator("a or b")
    assert ce.evaluate({"a": False, "b": True})


def test_condition_parentheses():
    ce = ConditionEvaluator("(a or b) and c")
    assert ce.evaluate({"a": True, "b": False, "c": True})
    assert not ce.evaluate({"a": True, "b": False, "c": False})


def test_condition_one_of_pattern():
    ce = ConditionEvaluator("1 of selection_*")
    assert ce.evaluate({"selection_a": False, "selection_b": True})
    assert not ce.evaluate({"selection_a": False, "selection_b": False})


def test_condition_all_of_pattern():
    ce = ConditionEvaluator("all of sel_*")
    assert ce.evaluate({"sel_a": True, "sel_b": True})
    assert not ce.evaluate({"sel_a": True, "sel_b": False})


def test_condition_n_of_them():
    ce = ConditionEvaluator("2 of them")
    assert ce.evaluate({"a": True, "b": True, "c": False})
    assert not ce.evaluate({"a": True, "b": False, "c": False})


def test_condition_default_single_selection():
    ce = ConditionEvaluator("selection")
    assert ce.evaluate({"selection": True})


def test_condition_trailing_tokens_raise():
    with pytest.raises(ConditionError):
        ConditionEvaluator("a b").evaluate({"a": True, "b": True})


def test_condition_unbalanced_paren_raises():
    with pytest.raises(ConditionError):
        ConditionEvaluator("(a or b").evaluate({"a": True, "b": True})
