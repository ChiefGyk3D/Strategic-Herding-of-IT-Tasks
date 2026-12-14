"""Per-class tier policy for the approval gate: parse, validate and classify. Grants nothing."""

import hashlib
import posixpath
import re
import tomllib
from types import MappingProxyType

from . import gate_paths

MAX_POLICY_BYTES = 64 * 1024
MAX_ENTRIES = 256
MAX_TEXT = 256
MAX_AMOUNT = 10**12
CLASSES = ("spend", "model-tier", "guard-change", "secret-scope", "live-asset-write")
TIERS = ("A", "B")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,15}\Z")
# table -> (list key, request field). Spend has its own keys.
_LISTS = {
    "model-tier": ("models", "expensive", "model"),
    "guard-change": ("guard", "paths", "path"),
    "secret-scope": ("secrets", "scopes", "scope"),
    "live-asset-write": ("live_assets", "resources", "resource"),
}


class PolicyError(Exception):
    """A content-free policy refusal."""


class Policy:
    """Validated, deeply immutable policy. Build it only with parse_policy."""

    __slots__ = ("_rules", "digest", "policy_id", "tiers")

    def __init__(self, policy_id, digest, tiers, rules):
        frozen = {name: MappingProxyType(dict(rule)) for name, rule in rules.items()}
        for name, value in (
            ("policy_id", policy_id),
            ("digest", digest),
            ("tiers", MappingProxyType(dict(tiers))),
            ("_rules", MappingProxyType(frozen)),
        ):
            object.__setattr__(self, name, value)

    def __setattr__(self, name, value):
        raise AttributeError("policy is immutable")

    def __delattr__(self, name):
        raise AttributeError("policy is immutable")

    def tier_for(self, action_class):
        return self.tiers.get(action_class)

    def classify(self, action_class, fields, *, root, policy_path):
        """Return (gated, tier, target). Raise PolicyError when the request is unknown, ambiguous or unconfigured.

        Fails closed: a class the policy does not configure is refused, never treated as free.
        For guard-change, target is a gate_paths.Walk with the parent directory pinned open; the
        caller must close it and execute through it.
        """
        if type(action_class) is not str or action_class not in CLASSES:
            raise PolicyError("unknown-class")
        if type(fields) not in (dict, MappingProxyType):
            raise PolicyError("bad-request")
        rule = self._rules.get(action_class)
        if rule is None:
            raise PolicyError("class-unconfigured")
        tier = self.tiers[action_class]
        if action_class == "spend":
            if set(fields) != {"amount", "unit"}:
                raise PolicyError("bad-request")
            amount, unit = fields["amount"], fields["unit"]
            if (
                type(amount) is not int
                or not 0 <= amount <= MAX_AMOUNT
                or type(unit) is not str
            ):
                raise PolicyError("bad-request")
            if unit != rule["unit"]:
                raise PolicyError("unit-mismatch")
            return amount > rule["threshold"], tier, None
        _, _, field = _LISTS[action_class]
        if set(fields) != {field}:
            raise PolicyError("bad-request")
        value = fields[field]
        if (
            type(value) is not str
            or not value
            or len(value) > MAX_TEXT
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
        ):
            raise PolicyError("bad-request")
        if action_class == "guard-change":
            gated, target = _guard(rule["entries"], value, root, policy_path)
            return gated, tier, target
        return value in rule["entries"], tier, None


def _guard(entries, value, root, policy_path):
    """Match the request against protected paths by filesystem identity; pin the request's parent.

    Gated when the request is, lies inside, or is a parent of a protected path (the policy file
    is always protected). Any resolution failure or symlink refuses (fail closed).
    """
    target = None
    try:
        target = gate_paths.walk(
            root, gate_paths.parts_of(normalize_path(value)), pin=True
        )
        gated = False
        for entry in (*entries, normalize_path(policy_path)):
            protected = gate_paths.walk(root, gate_paths.parts_of(entry), pin=False)
            gated = gated or gate_paths.matches(target, protected)
        return gated, target
    except (gate_paths.PathError, PolicyError, ValueError, TypeError):
        if target is not None:
            target.close()
        raise PolicyError("bad-request") from None


def normalize_path(value):
    """Normalize a relative guarded path; refuse absolute, escaping or empty ones."""
    if type(value) is not str or not value or "\\" in value or value.startswith("/"):
        raise PolicyError("bad-path")
    trailing = value.endswith("/")
    clean = posixpath.normpath(value)
    if clean in (".", "") or clean == ".." or clean.startswith("../"):
        raise PolicyError("bad-path")
    return clean + "/" if trailing else clean


def _plain(value, limit=MAX_TEXT):
    return (
        type(value) is str
        and 0 < len(value) <= limit
        and all(32 <= ord(ch) < 127 for ch in value)
    )


def _table(raw, name, allowed):
    table = raw.get(name)
    if table is None:
        return None
    if type(table) is not dict or not set(table) <= allowed:
        raise PolicyError("invalid-policy")
    tier = table.get("tier", "A")
    if tier not in TIERS:
        raise PolicyError("invalid-policy")
    return table, tier


def parse_policy(text):
    """Parse policy TOML text. Every class is optional; absent means refused at the boundary."""
    if (
        type(text) is not str
        or len(text.encode("utf-8", "surrogatepass")) > MAX_POLICY_BYTES
    ):
        raise PolicyError("invalid-policy")
    try:
        raw = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        raise PolicyError("invalid-policy") from None
    known = {
        "schema_version",
        "policy_id",
        "spend",
        "models",
        "guard",
        "secrets",
        "live_assets",
    }
    if (
        not set(raw) <= known
        or raw.get("schema_version") != 1
        or type(raw.get("schema_version")) is not int
    ):
        raise PolicyError("invalid-policy")
    policy_id = raw.get("policy_id")
    if type(policy_id) is not str or not IDENT.fullmatch(policy_id):
        raise PolicyError("invalid-policy")
    tiers, rules = {}, {}
    spend = _table(raw, "spend", {"tier", "threshold", "unit"})
    if spend is not None:
        table, tier = spend
        threshold, unit = table.get("threshold"), table.get("unit")
        # An undefined threshold or unit must never mean unlimited approval.
        if (
            type(threshold) is not int
            or not 0 <= threshold <= MAX_AMOUNT
            or type(unit) is not str
            or not _UNIT.fullmatch(unit)
        ):
            raise PolicyError("invalid-policy")
        tiers["spend"], rules["spend"] = tier, {"threshold": threshold, "unit": unit}
    for action_class, (name, key, _) in _LISTS.items():
        found = _table(raw, name, {"tier", key})
        if found is None:
            continue
        table, tier = found
        entries = table.get(key)
        if (
            type(entries) is not list
            or not 1 <= len(entries) <= MAX_ENTRIES
            or any(not _plain(item) for item in entries)
            or len(set(entries)) != len(entries)
        ):
            raise PolicyError("invalid-policy")
        if action_class == "guard-change":
            entries = [normalize_path(item) for item in entries]
        tiers[action_class], rules[action_class] = tier, {"entries": frozenset(entries)}
    return Policy(
        policy_id, hashlib.sha256(text.encode("utf-8")).hexdigest(), tiers, rules
    )
