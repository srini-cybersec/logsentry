"""Sigma-style detection matching.

Two responsibilities live here:

1. :func:`match_selection` - evaluate one Sigma *search identifier* (a map of
   ``field``/``field|modifier`` keys to expected values) against an event.
2. :class:`ConditionEvaluator` - parse and evaluate a Sigma *condition*
   expression (``selection and not filter``, ``1 of selection_*``, ...) over the
   boolean results of each selection.

The implementation intentionally covers the most common Sigma surface area
rather than the entire spec, and is written defensively so a malformed rule
degrades to "no match" instead of raising.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections.abc import Callable
from typing import Any

from ..models import Event

# Modifiers that operate on a single (value, expected) pair.
_STRING_MODS: dict[str, Callable[[str, str], bool]] = {
    "contains": lambda v, e: e.lower() in v.lower(),
    "startswith": lambda v, e: v.lower().startswith(e.lower()),
    "endswith": lambda v, e: v.lower().endswith(e.lower()),
    "equals": lambda v, e: v.lower() == e.lower(),
}

_NUMERIC_MODS: dict[str, Callable[[float, float], bool]] = {
    "gt": lambda v, e: v > e,
    "gte": lambda v, e: v >= e,
    "lt": lambda v, e: v < e,
    "lte": lambda v, e: v <= e,
}


def match_selection(event: Event, selection: Any) -> bool:
    """Evaluate a selection definition against an event.

    A selection may be:

    * a ``dict`` of field criteria - all criteria must hold (logical AND);
    * a ``list`` of dicts - any element may hold (logical OR);
    * a bare list of keywords - matched against the raw event text (OR).
    """

    if isinstance(selection, list):
        # List of maps -> OR; list of scalars -> keyword search over raw text.
        if all(isinstance(item, dict) for item in selection):
            return any(match_selection(event, item) for item in selection)
        return any(_keyword_in_raw(event, str(item)) for item in selection)

    if not isinstance(selection, dict):
        return _keyword_in_raw(event, str(selection))

    for raw_key, expected in selection.items():
        field, _, modifier = raw_key.partition("|")
        if not _match_field(event, field, modifier, expected):
            return False
    return True


def _keyword_in_raw(event: Event, needle: str) -> bool:
    return needle.lower() in event.raw.lower()


def _match_field(event: Event, field: str, modifier: str, expected: Any) -> bool:
    """Match a single field criterion, honouring the modifier chain."""

    actual = event.get(field)

    # Modifier handling that depends on presence/absence first.
    mods = modifier.split("|") if modifier else []
    negate = "not" in mods
    require_all = "all" in mods
    mods = [m for m in mods if m not in ("not", "all")]
    primary = mods[0] if mods else ""

    result = _match_value(actual, primary, expected, require_all)
    return (not result) if negate else result


def _match_value(actual: Any, modifier: str, expected: Any, require_all: bool) -> bool:
    # Explicit null/absence check.
    if expected is None:
        return actual in (None, "", [])

    if isinstance(expected, list):
        checks = [_match_scalar(actual, modifier, item) for item in expected]
        return all(checks) if require_all else any(checks)
    return _match_scalar(actual, modifier, expected)


def _match_scalar(actual: Any, modifier: str, expected: Any) -> bool:
    if actual is None:
        return False

    if modifier == "re":
        try:
            return re.search(str(expected), str(actual), re.IGNORECASE) is not None
        except re.error:
            return False

    if modifier == "cidr":
        return _match_cidr(actual, str(expected))

    if modifier in _NUMERIC_MODS:
        try:
            return _NUMERIC_MODS[modifier](float(actual), float(expected))
        except (TypeError, ValueError):
            return False

    actual_str = str(actual)
    expected_str = str(expected)

    if modifier in _STRING_MODS:
        return _STRING_MODS[modifier](actual_str, expected_str)

    # Default equality: support glob wildcards (* and ?), case-insensitive,
    # like Sigma's plain-value semantics.
    if "*" in expected_str or "?" in expected_str:
        return fnmatch.fnmatch(actual_str.lower(), expected_str.lower())
    return actual_str.lower() == expected_str.lower()


def _match_cidr(actual: Any, network: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(actual))
        net = ipaddress.ip_network(network, strict=False)
        return addr in net
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Condition expression parsing & evaluation
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\s*(\(|\)|\b(?:and|or|not|of|them|all|x)\b|[\w*?_]+)", re.I)


class ConditionError(Exception):
    """Raised when a condition expression cannot be parsed."""


class ConditionEvaluator:
    """Compile a Sigma condition once, evaluate it many times.

    Grammar (subset)::

        expr      := term (('and'|'or') term)*
        term      := 'not'? factor
        factor    := '(' expr ')' | quantifier | identifier
        quantifier:= ('1'|'all'|N) 'of' (pattern | 'them')

    ``identifier`` may contain ``*``/``?`` wildcards to reference grouped
    selections (e.g. ``selection_*``).
    """

    def __init__(self, expression: str):
        self.expression = expression or "selection"
        self._tokens = self._tokenize(self.expression)

    @staticmethod
    def _tokenize(expression: str) -> list[str]:
        tokens: list[str] = []
        pos = 0
        while pos < len(expression):
            match = _TOKEN_RE.match(expression, pos)
            if not match:
                if expression[pos].isspace():
                    pos += 1
                    continue
                raise ConditionError(f"unexpected char at {pos}: {expression[pos]!r}")
            tokens.append(match.group(1))
            pos = match.end()
        return tokens

    def evaluate(self, selection_results: dict[str, bool]) -> bool:
        parser = _Parser(self._tokens, selection_results)
        value = parser.parse_expr()
        if not parser.at_end():
            raise ConditionError(f"trailing tokens in condition: {self.expression!r}")
        return value


class _Parser:
    def __init__(self, tokens: list[str], results: dict[str, bool]):
        self.tokens = tokens
        self.results = results
        self.pos = 0

    def at_end(self) -> bool:
        return self.pos >= len(self.tokens)

    def _peek(self) -> str:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else ""

    def _next(self) -> str:
        token = self._peek()
        self.pos += 1
        return token

    def parse_expr(self) -> bool:
        value = self.parse_term()
        while self._peek().lower() in ("and", "or"):
            op = self._next().lower()
            right = self.parse_term()
            value = (value and right) if op == "and" else (value or right)
        return value

    def parse_term(self) -> bool:
        if self._peek().lower() == "not":
            self._next()
            return not self.parse_term()
        return self.parse_factor()

    def parse_factor(self) -> bool:
        token = self._peek()
        if token == "(":  # nosec B105 - parser token, not a secret
            self._next()
            value = self.parse_expr()
            if self._next() != ")":
                raise ConditionError("missing closing parenthesis")
            return value
        if token.lower() in ("1", "all", "x") or token.isdigit():
            # quantifier: N of <pattern>
            return self._parse_quantifier()
        return self._resolve_identifier(self._next())

    def _parse_quantifier(self) -> bool:
        count_token = self._next().lower()
        if self._peek().lower() != "of":
            # It was just a bare identifier that happened to be numeric.
            return self._resolve_identifier(count_token)
        self._next()  # consume 'of'
        pattern = self._next()
        matches = self._matching_selections(pattern)
        truth = [self.results.get(name, False) for name in matches]
        if count_token == "all":  # nosec B105 - parser token, not a secret
            return bool(truth) and all(truth)
        if count_token == "x":  # nosec B105 - parser token, not a secret
            return any(truth)
        required = int(count_token)
        return sum(1 for t in truth if t) >= required

    def _matching_selections(self, pattern: str) -> list[str]:
        if pattern.lower() == "them":
            return list(self.results.keys())
        if "*" in pattern or "?" in pattern:
            return [k for k in self.results if fnmatch.fnmatch(k, pattern)]
        return [pattern]

    def _resolve_identifier(self, name: str) -> bool:
        return bool(self.results.get(name, False))
