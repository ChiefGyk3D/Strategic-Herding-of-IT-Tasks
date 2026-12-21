"""Opt-in, prepaid chat completions. See docs/overflow.md for the trust boundary.

This module is offline logic only. The HTTPS transport lives in scripts/overflow_run.py and is passed to
`generate` as a callable, so no module of the package imports a network library.
"""

import hashlib
import ipaddress
import json
import os
import re
import threading
from dataclasses import dataclass, field

from . import config, privacy
from .errors import ContractError

PUBLIC = "public"


class OverflowError(Exception):
    """A refusal with a fixed diagnostic."""


@dataclass(frozen=True)
class Policy:
    enabled: bool = False
    endpoint: str = ""
    model: str = ""
    credential_ref: str = ""
    allowed_sensitivity: tuple[str, ...] = ("public",)
    max_request_cost_microunits: int = 0
    price_microunits: int = 0
    max_prompt_bytes: int = 16384
    max_response_bytes: int = 262144
    max_output_tokens: int = 1024
    timeout_seconds: int = 15


@dataclass(frozen=True)
class Request:
    sensitivity: str
    prompt_sha256: str
    prompt_bytes: int


@dataclass(frozen=True)
class Message:
    """One prepared POST for a transport. The credential stays out of the repr."""

    url: str
    body: bytes
    authorization: str = field(repr=False)


def is_public_ip(host):
    """Return True only when host parses as a globally routable IP address."""
    if type(host) is not str or not host or "%" in host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _endpoint(url):
    parts = config.parse_endpoint(url)
    if not parts or parts[0] != "https" or parts[3] in ("", "/"):
        raise OverflowError("invalid endpoint")
    host = parts[1]
    if url.startswith("https://[") and ":" not in host:
        raise OverflowError("invalid endpoint")
    labels = host.split(".")
    if ":" in host or all(
        re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", label) for label in labels
    ):
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            raise OverflowError("invalid endpoint") from None
        if ":" not in host and str(addr) != host:
            raise OverflowError("invalid endpoint")
        if not is_public_ip(host):
            raise OverflowError("invalid endpoint")
    else:
        lower = host.lower()
        if lower == "localhost" or lower.endswith(".localhost"):
            raise OverflowError("invalid endpoint")
        if any(
            not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in labels
        ):
            raise OverflowError("invalid endpoint")
    if any(part in (".", "..") for part in parts[3].split("/")):
        raise OverflowError("invalid endpoint")
    return url


def validate_endpoint(url):
    """Public check for transports: return the URL or raise OverflowError."""
    return _endpoint(url)


def resolve(section, env=None):
    """Intersect the project settings with independently supplied operator grants."""
    env = os.environ if env is None else env
    try:
        project = config.overflow_settings(section)
    except ContractError:
        raise OverflowError("invalid project settings") from None
    if not project["enabled"] or env.get("SHIT_OVERFLOW_ENABLED") != "1":
        return Policy()

    def setting(name, default=""):
        value = env.get("SHIT_OVERFLOW_" + name, default)
        if type(value) is not str:
            raise OverflowError("invalid operator settings")
        return value

    def amount(name, default=0):
        value = setting(name, str(default))
        if not re.fullmatch("[0-9]{1,19}", value) or int(value) >= 2**63:
            raise OverflowError("invalid amount")
        return int(value)

    model = setting("MODEL")
    ref = setting("CREDENTIAL_REF")
    if (
        not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,99}", model)
        or model not in setting("ALLOWED_MODELS").split(",")
        or not re.fullmatch(r"ref/[a-zA-Z0-9][a-zA-Z0-9._/-]{0,199}", ref)
        or ".." in ref.split("/")
    ):
        raise OverflowError("invalid model or credential reference")
    allowed = setting("ALLOWED_SENSITIVITY", "public").split(",")
    if any(label != PUBLIC for label in allowed) or any(
        label != PUBLIC for label in project["allowed_sensitivity"]
    ):
        raise OverflowError("invalid sensitivity policy")
    cap = amount("MAX_REQUEST_COST_MICROUNITS")
    limits = {}
    for key, (low, high) in config.OVERFLOW_LIMITS.items():
        if key == "max_request_cost_microunits":
            continue
        limit = amount(key.upper(), config.OVERFLOW_DEFAULTS[key])
        if not low <= limit <= high:
            raise OverflowError("invalid operator limit")
        limits[key] = min(project[key], limit)
    return Policy(
        enabled=True,
        endpoint=_endpoint(setting("ENDPOINT")),
        model=model,
        credential_ref=ref,
        allowed_sensitivity=tuple(
            s for s in project["allowed_sensitivity"] if s == PUBLIC and s in allowed
        ),
        max_request_cost_microunits=min(cap, project["max_request_cost_microunits"]),
        price_microunits=amount("PRICE_MICROUNITS"),
        **limits,
    )


class PrepaidBudget:
    """One shared, process-local balance. Never refund an uncertain request."""

    def __init__(self, microunits):
        if type(microunits) is not int or microunits < 0:
            raise OverflowError("invalid balance")
        self._remaining = microunits
        self._lock = threading.Lock()

    def reserve(self, microunits):
        with self._lock:
            if type(microunits) is not int or not 0 < microunits <= self._remaining:
                return False
            self._remaining -= microunits
            return True


def authorize(request, policy, approval=None, budget=None):
    """Only literal True from both trusted verifiers permits a send."""
    price = policy.price_microunits
    if (
        not policy.enabled
        or request.sensitivity != PUBLIC
        or any(label != PUBLIC for label in policy.allowed_sensitivity)
        or request.sensitivity not in policy.allowed_sensitivity
        or type(price) is not int
        or type(policy.max_request_cost_microunits) is not int
        or not 0 < price <= policy.max_request_cost_microunits
        or approval is None
        or budget is None
    ):
        raise OverflowError("authorization refused")
    try:
        approved = approval(request, policy) is True and budget.reserve(price) is True
    except Exception:  # noqa: BLE001 - verifier errors may contain private data
        approved = False
    if not approved:
        raise OverflowError("authorization refused")
    return True


def _prompt(prompt, cfg):
    if type(prompt) is str and len(prompt) <= cfg.max_prompt_bytes:
        try:
            data = prompt.encode("utf-8")
            if len(data) <= cfg.max_prompt_bytes:
                return data
        except UnicodeError:
            pass
    raise OverflowError("invalid prompt")


def build_request(prompt, cfg, credential):
    url = _endpoint(cfg.endpoint)
    _prompt(prompt, cfg)
    if type(credential) is not str or not re.fullmatch(r"[!-~]{1,4096}", credential):
        raise OverflowError("invalid credential")
    body = json.dumps(
        {
            "model": cfg.model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": cfg.max_output_tokens,
            "stream": False,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    return Message(url, body, "Bearer " + credential)


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _invalid_constant(value):
    raise ValueError


def parse_response(data, max_bytes):
    """Validate one raw response body and return the completion text."""
    try:
        if type(data) not in (bytes, bytearray) or len(data) > max_bytes:
            raise ValueError
        result = json.loads(
            bytes(data).decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_invalid_constant,
        )
        choices = result["choices"]
        if not isinstance(choices, list):
            raise TypeError
        content = choices[0]["message"]["content"]
        if type(content) is not str:
            raise ValueError
        content.encode("utf-8")
    except Exception:  # noqa: BLE001 - never echo response content
        raise OverflowError("invalid response") from None
    return content


def generate(
    prompt,
    cfg,
    *,
    sensitivity,
    approval=None,
    budget=None,
    credential_provider=None,
    repo=None,
    transport=None,
):
    """`transport(message, timeout=, max_bytes=)` returns the raw body bytes; none means refuse."""
    if not cfg.enabled:
        raise OverflowError("disabled")
    if (
        type(sensitivity) is not str
        or sensitivity != PUBLIC
        or sensitivity not in cfg.allowed_sensitivity
    ):
        raise OverflowError("sensitivity refused")
    data = _prompt(prompt, cfg)
    try:
        deny = privacy.resolve_deny_path(None)
        if deny and repo is None:
            raise ValueError
        terms = privacy.load_deny(deny, repo) if deny else ()
        safe = not privacy.scan_text(prompt, terms)
    except Exception:  # noqa: BLE001 - any scan failure must refuse
        safe = False
    if not safe:
        raise OverflowError("privacy refusal")
    if not callable(credential_provider):
        raise OverflowError("credential unavailable")
    if not callable(transport):
        raise OverflowError("transport unavailable")
    request = Request(sensitivity, hashlib.sha256(data).hexdigest(), len(data))
    authorize(request, cfg, approval, budget)
    try:
        credential = credential_provider(cfg.credential_ref)
    except Exception:  # noqa: BLE001 - discard provider diagnostics
        credential = None
    if credential is None:
        raise OverflowError("credential unavailable")
    message = build_request(prompt, cfg, credential)
    if request.sensitivity != PUBLIC:
        raise OverflowError("sensitivity refused")
    try:
        data = transport(
            message, timeout=cfg.timeout_seconds, max_bytes=cfg.max_response_bytes
        )
    except OverflowError:
        raise
    except Exception:  # noqa: BLE001 - discard transport diagnostics
        raise OverflowError("exchange failed") from None
    return parse_response(data, cfg.max_response_bytes)
