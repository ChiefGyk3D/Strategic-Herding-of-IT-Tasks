"""Broker-only, lease-gated chat completions with operator-owned policy."""

import json
import math
import os
import re
from fractions import Fraction

from shit_overflow import transport

from . import approval_leases, dlp_policy, overflow, privacy
from . import approvalbroker as wire

_LIMITS = {
    "max_prompt_bytes": wire.MAX_TEXT_BYTES,
    "max_response_bytes": 1_048_576,
    "max_input_tokens": 1_048_576,
    "max_output_tokens": 65_536,
    "timeout_seconds": 300,
}
_FIELDS = set(_LIMITS) | {
    "base_url",
    "allowed_hosts",
    "model",
    "pricing",
    "secrets_backend",
    "secret_key",
    "data_classes_allowed",
}
_RATES = {"input_usd_per_million", "output_usd_per_million"}
_CLASS_HEADER = re.compile(
    r"\s*(?:data[-_ ]class|sensitivity|classification)\s*:\s*(\w*)", re.IGNORECASE
)


def _source_class(cfg, issue):
    """Bind policy lookup to the same issue the lease store verifies at debit."""
    approval_leases._issues([issue])
    repo = issue.partition("#")[0].lower()
    classes = []
    for section in (cfg, cfg.get("dlp", {})):
        for name, entry in section.get("repos", {}).items():
            if name.lower() == repo:
                label = entry.get("data_class") if isinstance(entry, dict) else None
                classes.append(label if label in dlp_policy.DATA_CLASSES else "private")
    return max(classes, key=dlp_policy.CLASS_RANK.__getitem__, default="private")


def _effective_class(cfg, issue, data_class, prompt):
    effective = dlp_policy.stricter_class(_source_class(cfg, issue), data_class)
    for line in prompt.splitlines():
        if match := _CLASS_HEADER.match(line):
            effective = dlp_policy.stricter_class(effective, match[1].lower())
    return effective


def _charge(provider):
    # One USD per million tokens equals one microdollar per token. Round up
    # once on the total, using exact arithmetic on the configured rates.
    rates = provider["pricing"]
    if type(rates) is not dict or rates.keys() != _RATES:
        raise ValueError
    if any(
        type(v) not in (int, float) or not 0 < v <= 1_000_000 for v in rates.values()
    ):
        raise ValueError
    return math.ceil(
        sum(
            Fraction(str(rates[f"{side}_usd_per_million"]))
            * provider[f"max_{side}_tokens"]
            for side in ("input", "output")
        )
    )


def _url(provider):
    return provider["base_url"].removesuffix("/") + "/chat/completions"


def _validate_provider(name, provider, loopback):
    if (
        not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", name)
        or type(provider) is not dict
        or provider.keys() != _FIELDS
        or provider["secrets_backend"] != "env"
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", provider["secret_key"])
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", provider["model"])
    ):
        raise ValueError
    classes = provider["data_classes_allowed"]
    hosts = provider["allowed_hosts"]
    if (
        type(classes) is not list
        or not 1 <= len(classes) <= 2
        or len(set(classes)) != len(classes)
        or set(classes) - {"public", "internal"}
        or type(hosts) is not list
        or not 1 <= len(hosts) <= 64
        or len(set(hosts)) != len(hosts)
    ):
        raise ValueError
    for key, maximum in _LIMITS.items():
        if type(provider[key]) is not int or not 1 <= provider[key] <= maximum:
            raise ValueError
    _charge(provider)
    transport.validate_url(_url(provider), hosts, _test_loopback=loopback)


def validate_config(overflow, budgets, *, _test_loopback=False):
    """Check all broker settings offline, without consulting credentials or DNS."""
    try:
        if type(budgets) is not dict or budgets.keys() - {"max_calls", "max_microusd"}:
            raise ValueError
        if any(
            type(v) is not int or not 1 <= v <= wire.MAX_INTEGER
            for v in budgets.values()
        ):
            raise ValueError
        if type(overflow) is not dict or overflow.keys() - {"enabled", "providers"}:
            raise ValueError
        if not overflow:
            return
        providers = overflow.get("providers", {})
        if (
            type(overflow["enabled"]) is not bool
            or type(providers) is not dict
            or len(providers) > 64
            or (overflow["enabled"] and not providers)
        ):
            raise ValueError
        for name, provider in providers.items():
            _validate_provider(name, provider, _test_loopback)
        return
    except Exception:  # noqa: BLE001 - discard potentially private policy diagnostics
        refusal = ValueError("invalid overflow policy")
    raise refusal


def _read_secret(provider):
    """Only the broker account supplies the named environment variable."""
    if provider["secrets_backend"] != "env":
        raise ValueError
    key = os.environ.get(provider["secret_key"], "")
    if not re.fullmatch(r"[!-~]{1,4096}", key):
        raise ValueError
    return key


def _screen(text, terms):
    if type(text) is not str or not text.strip():
        raise ValueError
    wire._check_text(text)
    hits, downgrade = dlp_policy.scan_content_dlp(text, privacy_terms=terms)
    if hits or downgrade:
        raise ValueError


def _complete(provider, body, terms, loopback):
    key = _read_secret(provider)
    raw = transport.post(
        _url(provider),
        provider["allowed_hosts"],
        body,
        key,
        provider["timeout_seconds"],
        provider["max_response_bytes"],
        _test_loopback=loopback,
    )
    content = overflow.parse_response(raw, provider["max_response_bytes"])
    if key in content:
        raise ValueError
    _screen(content, terms)
    return {"content": content}


def run(
    store,
    cfg,
    caller_uid,
    *,
    lease_id,
    issue,
    provider,
    data_class,
    prompt,
    _test_loopback=False,
):
    """Debit once before any credential or network access. Never retry or refund."""
    try:
        section = cfg["overflow"]
        budgets = cfg.get("budgets", {})
        validate_config(section, budgets, _test_loopback=_test_loopback)
        if section.get("enabled") is not True:
            raise ValueError
        policy = section["providers"][provider]
        if type(prompt) is not str or len(prompt.encode()) > policy["max_prompt_bytes"]:
            raise ValueError
        effective = _effective_class(cfg, issue, data_class, prompt)
        if effective not in policy["data_classes_allowed"]:
            raise ValueError
        deny = privacy.resolve_deny_path(None)
        terms = privacy.load_deny(deny, os.getcwd()) if deny else ()
        _screen(prompt, terms)
        body = json.dumps(
            {
                "model": policy["model"],
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": policy["max_output_tokens"],
                "stream": False,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode()
        if len(body) > policy["max_input_tokens"]:
            raise ValueError
        if not store.authorize_lease(
            caller_uid=caller_uid,
            lease_id=lease_id,
            scope="api-overflow",
            issue=issue,
            cost_microusd=_charge(policy),
            **budgets,
        ):
            raise ValueError
        return _complete(policy, body, terms, _test_loopback)
    except Exception:  # noqa: BLE001 - discard all backend diagnostics
        refusal = ValueError("overflow refused")
    # Raise outside the handler so even __context__ cannot expose a backend error.
    raise refusal
