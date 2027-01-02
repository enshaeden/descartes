"""Bounded enrollment language shared by preview and reconciliation."""

import json
import re

from descartes.domain.exceptions import DomainValidationError

PROFILE_FIELDS = ("title", "team", "subteam", "start_date", "gitlab")
FIELDS = (*PROFILE_FIELDS, "department", "manager", "role", "email", "name", "user_id")
TOKEN = re.compile(r'\s*(\(|\)|!=|=|[a-zA-Z_]+|"(?:[^"\\]|\\.)*")')


def parse_rule(text: str, *, stored: bool = False) -> tuple:
    """Parse OR, AND and parenthesized comparisons without executing expressions."""
    # Earlier v4 releases accepted longer expressions. Only replay may use that limit.
    limit = 2048 if stored else 1000
    if len(text) > limit:
        raise DomainValidationError(f"Limit rules to {limit} characters.")
    text = text.strip()
    pos = 0

    def take(expected=None):
        nonlocal pos
        match = TOKEN.match(text, pos)
        if not match or (expected and match[1].upper() not in expected):
            raise DomainValidationError(f"Invalid rule at character {pos + 1}.")
        pos = match.end()
        return match[1]

    def expression(depth=0, level=0):
        if depth > 12:
            raise DomainValidationError("Too many nested conditions.")
        if level < 2:
            op = ("OR", "AND")[level]
            parts = [expression(depth, level + 1)]
            while (match := TOKEN.match(text, pos)) and match[1].upper() == op:
                take()
                parts.append(expression(depth, level + 1))
            return (op, parts) if len(parts) > 1 else parts[0]
        field = take()
        if field == "(":
            result = expression(depth + 1)
            take({")"})
            return result
        if field not in FIELDS:
            raise DomainValidationError(
                f"Unknown field at character {pos - len(field) + 1}."
            )
        op = take({"=", "!=", "CONTAINS"}).upper()
        try:
            value = json.loads(take())
            if not isinstance(value, str) or not value.strip():
                raise ValueError
            value.encode()
        except ValueError as exc:
            raise DomainValidationError(
                f"Expected quoted text near character {pos}."
            ) from exc
        return (op, field, value)

    tree = expression()
    if pos != len(text):
        raise DomainValidationError(f"Unexpected input at character {pos + 1}.")
    return tree


def evaluate_rule(tree, profile):
    op = tree[0]
    if op in {"AND", "OR"}:
        test = all if op == "AND" else any
        return test(evaluate_rule(child, profile) for child in tree[1])
    value = (profile.get(tree[1]) or "").casefold()
    target = tree[2].casefold()
    if not value:
        return False
    return {"=": value == target, "!=": value != target, "CONTAINS": target in value}[
        op
    ]
