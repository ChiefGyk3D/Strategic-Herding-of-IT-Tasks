"""Fail-closed validation for untrusted structured model output.

The module is deliberately independent of adapters.  It never logs or stores
the rejected input, and it does not attempt to repair a model reply.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Mapping
from typing import Any

_TYPE_NAMES = frozenset(
    {"any", "object", "array", "string", "integer", "number", "boolean", "null"}
)
_REASONS = frozenset(
    {
        "bidi_control",
        "closed_label",
        "control_character",
        "duplicate_key",
        "input_too_large",
        "input_type",
        "invalid_json",
        "link",
        "markup",
        "max_depth",
        "non_finite_number",
        "policy_type",
        "schema_required",
        "schema_type",
        "schema_unknown_key",
        "shell_construct",
        "text_encoding",
        "text_too_long",
        "text_type",
        "top_level",
    }
)
# Reasons that mean a configured size or depth limit was hit (exit code 7).
_LIMIT_REASONS = frozenset({"input_too_large", "max_depth"})
_COUNT_NAMES = frozenset({"bytes", "chars", "depth", "fields", "limit"})
_FENCE = re.compile(
    r"\A[ \t]*```(?:json)?[ \t]*\r?\n(?P<body>.*)\r?\n```[ \t]*\Z",
    re.DOTALL | re.IGNORECASE,
)
_SCHEME = re.compile(r"(?i)(?<![\w])(?:[a-z][a-z0-9+.-]*|hxxps?)\s*:\s*(?://)?")
_WWW = re.compile(r"(?i)(?<![\w])www\s*(?:\.|\[\.\])\s*[a-z0-9]")
_DOMAIN = re.compile(
    r"(?i)(?<![\w@])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\s*(?:\.|\[\.\])\s*(?:[a-z]{2,63})(?![\w])"
)
_EMAIL = re.compile(r"(?i)(?<![\w])[^\s@]+@(?:[^\s@]+\.)+[^\s@.]+")
_HTML = re.compile(r"</?[a-zA-Z][^>]*>|&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);")
_MARKDOWN = re.compile(
    r"(?m)(?:^\s{0,3}(?:#{1,6}\s|>\s|[-+*]\s|\d+[.)]\s)|"
    r"!?(?:\[[^\]\n]*\])\([^\n)]*\)|\*\*[^\n*]+\*\*|__[^\n_]+__|~~[^\n~]+~~)"
)
_PIPE_SHELL = re.compile(
    r"(?i)\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|fi|k)?sh\b|\|\s*(?:powershell|pwsh|cmd)(?:\.exe)?\b"
)
_BIDI = (
    frozenset(range(0x202A, 0x202F))
    | frozenset(range(0x2066, 0x206A))
    | {0x061C, 0x200E, 0x200F}
)


class _Fields(Mapping):
    """An insertion-ordered, immutable copy of schema fields."""

    __slots__ = ("_items",)

    def __init__(self, values):
        self._items = tuple(values.items())

    def __getitem__(self, name):
        for candidate, value in self._items:
            if candidate == name:
                return value
        raise KeyError(name)

    def __iter__(self):
        return (name for name, _value in self._items)

    def __len__(self):
        return len(self._items)


class ModelOutputRejected(ValueError):
    """A fixed, content-free model-output refusal."""

    def __init__(
        self,
        reason: str,
        *,
        counts: Mapping[str, int] | None = None,
        code: int | None = None,
    ):
        if reason not in _REASONS:
            raise ValueError("unknown rejection reason")
        if counts is not None and (
            not set(counts).issubset(_COUNT_NAMES)
            or any(type(value) is not int or value < 0 for value in counts.values())
        ):
            raise ValueError("invalid rejection counts")
        expected = 7 if reason in _LIMIT_REASONS else 3
        if code is not None and (type(code) is not int or code != expected):
            raise ValueError("invalid rejection code")
        self.reason = reason
        self.code = expected
        self.counts = dict(counts or {})
        super().__init__(reason)


class Schema:
    """A small closed schema for JSON values.

    Object schemas reject unknown keys unless ``allow_extra`` is explicit.
    """

    __slots__ = ("_allow_extra", "_fields", "_item", "_kind", "_required")

    def __init__(
        self,
        kind: str = "object",
        fields: Mapping[str, Schema] | None = None,
        required=(),
        item: Schema | None = None,
        allow_extra: bool = False,
    ):
        if type(allow_extra) is not bool:
            raise ValueError("allow_extra must be a bool")
        normalized_fields = _Fields(dict(fields or {}))
        normalized_required = frozenset(required)
        if kind not in _TYPE_NAMES:
            raise ValueError("unknown schema kind")
        if not normalized_required.issubset(normalized_fields):
            raise ValueError("required fields must be declared")
        self._kind = kind
        self._fields = normalized_fields
        self._required = normalized_required
        self._item = item
        self._allow_extra = allow_extra

    @property
    def kind(self):
        return self._kind

    @property
    def fields(self):
        return self._fields

    @property
    def required(self):
        return self._required

    @property
    def item(self):
        return self._item

    @property
    def allow_extra(self):
        return self._allow_extra

    @classmethod
    def any(cls):
        """Accept any value in a nested position.

        A top-level ``any`` is refused by ``parse_json_reply``: a reply boundary
        must declare its own top-level type.
        """
        return cls("any")

    @classmethod
    def object(
        cls,
        fields: Mapping[str, Schema] | None = None,
        *,
        required=(),
        allow_extra=False,
    ):
        return cls("object", fields or {}, frozenset(required), allow_extra=allow_extra)

    @classmethod
    def array(cls, item: Schema | None = None):
        return cls("array", item=item or cls.any())

    @classmethod
    def string(cls):
        return cls("string")

    @classmethod
    def integer(cls):
        return cls("integer")

    @classmethod
    def number(cls):
        return cls("number")

    @classmethod
    def boolean(cls):
        return cls("boolean")

    @classmethod
    def null(cls):
        return cls("null")

    def validate(self, value: Any) -> None:
        if self.kind == "any":
            return
        if not _matches_kind(value, self.kind):
            raise ModelOutputRejected("schema_type")
        if self.kind == "object":
            missing = self.required.difference(value)
            if missing:
                raise ModelOutputRejected(
                    "schema_required", counts={"fields": len(missing)}
                )
            unknown = set(value).difference(self.fields)
            if unknown and not self.allow_extra:
                raise ModelOutputRejected(
                    "schema_unknown_key", counts={"fields": len(unknown)}
                )
            for name, child in self.fields.items():
                if name in value:
                    child.validate(value[name])
        elif self.kind == "array" and self.item is not None:
            for child in value:
                self.item.validate(child)


def _matches_kind(value, kind):
    return {
        "object": lambda: isinstance(value, dict),
        "array": lambda: isinstance(value, list),
        "string": lambda: isinstance(value, str),
        "integer": lambda: type(value) is int,
        "number": lambda: type(value) in (int, float),
        "boolean": lambda: type(value) is bool,
        "null": lambda: value is None,
    }[kind]()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ModelOutputRejected("duplicate_key")
        result[key] = value
    return result


def _non_finite(_value):
    raise ModelOutputRejected("non_finite_number")


def _finite_float(text):
    # An overflowing literal such as 1e1000000 parses to inf without
    # touching parse_constant, so check every float result.
    value = float(text)
    if not math.isfinite(value):
        raise ModelOutputRejected("non_finite_number")
    return value


def _limit_depth(depth, limit):
    return ModelOutputRejected(
        "max_depth", counts={"depth": depth, "limit": limit}, code=7
    )


def _scan_depth(text, limit):
    """Bound bracket nesting outside strings before any parser recursion."""
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > limit:
                raise _limit_depth(depth, limit)
        elif character in "]}":
            depth = max(depth - 1, 0)


def _encodable(text):
    try:
        str.encode(text, "utf-8", "strict")
    except UnicodeEncodeError:
        raise ModelOutputRejected("text_encoding") from None


def _depth(value, limit):
    stack = [(value, 1)]
    deepest = 0
    while stack:
        current, depth = stack.pop()
        deepest = max(deepest, depth)
        if depth > limit:
            raise _limit_depth(depth, limit)
        if isinstance(current, str):
            _encodable(current)
        elif isinstance(current, dict):
            for key in current:
                _encodable(key)
            stack.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)
    return deepest


def parse_json_reply(text, *, schema, max_bytes, max_depth=20):
    """Parse one JSON reply, optionally removing exactly one outer fence."""
    if not isinstance(text, str):
        raise ModelOutputRejected("input_type")
    if (
        type(max_bytes) is not int
        or max_bytes < 1
        or type(max_depth) is not int
        or max_depth < 1
    ):
        raise ValueError("limits must be positive integers")
    _encodable(text)
    size = len(text.encode("utf-8"))
    if size > max_bytes:
        raise ModelOutputRejected("input_too_large", counts={"bytes": size}, code=7)
    if not isinstance(schema, Schema):
        raise TypeError("schema must be a Schema")
    if schema.kind == "any":
        raise ValueError("schema must declare a top-level type")

    candidates = (text,)
    match = _FENCE.fullmatch(text)
    if match:
        candidates += (match.group("body"),)
    value = None
    for candidate in candidates:
        _scan_depth(candidate, max_depth)
        try:
            value = json.loads(
                candidate,
                object_pairs_hook=_pairs,
                parse_constant=_non_finite,
                parse_float=_finite_float,
            )
            break
        except ModelOutputRejected:
            raise
        except RecursionError:
            raise _limit_depth(max_depth + 1, max_depth) from None
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
    else:
        raise ModelOutputRejected("invalid_json")

    _depth(value, max_depth)
    if not isinstance(value, dict) and schema.kind == "object":
        raise ModelOutputRejected("top_level")
    schema.validate(value)
    return value


def closed_label(value, allowed):
    """Return an exact member of a closed text set or reject it."""
    if not isinstance(value, str) or value not in tuple(allowed):
        raise ModelOutputRejected("closed_label")
    return value


def bounded_text(value, max_chars, allow_links=False, allow_markup=False):
    """Accept bounded plain text; reject dangerous constructs without cleaning."""
    if not isinstance(value, str):
        raise ModelOutputRejected("text_type")
    value = str.__str__(value)
    if type(allow_links) is not bool or type(allow_markup) is not bool:
        raise ModelOutputRejected("policy_type")
    if type(max_chars) is not int or max_chars < 0:
        raise ValueError("max_chars must be a non-negative integer")
    if len(value) > max_chars:
        raise ModelOutputRejected(
            "text_too_long", counts={"chars": len(value), "limit": max_chars}
        )
    _encodable(value)
    for character in value:
        point = ord(character)
        if point in _BIDI:
            raise ModelOutputRejected("bidi_control")
        if unicodedata.category(character) == "Cc":
            raise ModelOutputRejected("control_character")
    if "`" in value or "$(" in value or _PIPE_SHELL.search(value):
        raise ModelOutputRejected("shell_construct")
    if not allow_links and any(
        pattern.search(value) for pattern in (_SCHEME, _WWW, _DOMAIN, _EMAIL)
    ):
        raise ModelOutputRejected("link")
    if not allow_markup and (_HTML.search(value) or _MARKDOWN.search(value)):
        raise ModelOutputRejected("markup")
    return value


class RejectionCounter:
    """Count refusal reasons without retaining rejected values or exceptions."""

    def __init__(self):
        self._counts = Counter()

    def record(self, rejection):
        if not isinstance(rejection, ModelOutputRejected):
            raise TypeError("rejection must be ModelOutputRejected")
        self._counts[rejection.reason] += 1

    def counts(self):
        return dict(self._counts)

    def __repr__(self):
        return f"RejectionCounter({dict(self._counts)!r})"
