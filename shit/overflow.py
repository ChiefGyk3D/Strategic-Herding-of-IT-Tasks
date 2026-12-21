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
import weakref
from dataclasses import dataclass, field
from pathlib import Path

from . import audit_chain, config, privacy
from .errors import ContractError

PUBLIC = "public"
LEDGER_STATUSES = frozenset({"ok", "failed", "unknown", "refused"})
LEDGER_REASONS = frozenset(
    {
        "ok",
        "authorization_refused",
        "credential_unavailable",
        "invalid_request",
        "transport_error",
        "invalid_response",
    }
)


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


def _policy_fingerprint(policy: Policy):
    return (
        policy.enabled,
        policy.endpoint,
        policy.model,
        policy.credential_ref,
        policy.allowed_sensitivity,
        policy.max_request_cost_microunits,
        policy.price_microunits,
        policy.max_prompt_bytes,
        policy.max_response_bytes,
        policy.max_output_tokens,
        policy.timeout_seconds,
    )


def _make_provenance():
    lock = threading.Lock()
    resolved = {}

    def register(policy):
        if type(policy) is not Policy or not policy.enabled:
            raise OverflowError("disabled")
        ident = id(policy)
        fingerprint = _policy_fingerprint(policy)

        def _cleanup(_ref, key=ident):
            with lock:
                entry = resolved.get(key)
                if entry is not None and entry[0] is _ref:
                    resolved.pop(key, None)

        ref = weakref.ref(policy, _cleanup)
        with lock:
            resolved[ident] = (ref, fingerprint)
        return policy

    def verify(policy):
        if type(policy) is not Policy or not policy.enabled:
            return False
        with lock:
            entry = resolved.get(id(policy))
        if entry is None:
            return False
        ref, expected = entry
        return ref() is policy and expected == _policy_fingerprint(policy)

    return register, verify


_register_policy, _is_verified_policy = _make_provenance()


@dataclass(frozen=True)
class LedgerEntry:
    """Redacted local ledger record: counts, estimated spend, and status only."""

    model: str
    sensitivity: str
    prompt_sha256: str
    prompt_bytes: int
    response_bytes: int
    request_count: int
    estimated_spend_microunits: int
    status: str
    reason: str

    def to_detail(self):
        if (
            type(self.model) is not str
            or not self.model
            or type(self.sensitivity) is not str
            or self.sensitivity != PUBLIC
            or type(self.prompt_sha256) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", self.prompt_sha256)
            or type(self.prompt_bytes) is not int
            or self.prompt_bytes < 0
            or type(self.response_bytes) is not int
            or self.response_bytes < 0
            or type(self.request_count) is not int
            or self.request_count < 1
            or type(self.estimated_spend_microunits) is not int
            or self.estimated_spend_microunits < 0
            or self.status not in LEDGER_STATUSES
            or self.reason not in LEDGER_REASONS
        ):
            raise OverflowError("invalid ledger entry")
        return {
            "model": self.model,
            "sensitivity": self.sensitivity,
            "prompt_sha256": self.prompt_sha256,
            "prompt_bytes": self.prompt_bytes,
            "response_bytes": self.response_bytes,
            "request_count": self.request_count,
            "estimated_spend_microunits": self.estimated_spend_microunits,
            "status": self.status,
            "reason": self.reason,
        }


class OverflowLedger:
    """Durable, hash-chained local JSONL ledger for overflow counts, spend, and outcomes."""

    def __init__(self, path, *, create=True):
        if not isinstance(path, (str, os.PathLike)) or not os.fspath(path):
            raise OverflowError("ledger unavailable")
        self.path = Path(path)
        self._create = bool(create)
        self._init_lock = threading.Lock()

    def _ensure_ready(self):
        try:
            audit_chain.verify(self.path)
            return
        except audit_chain.AuditChainError:
            if not self._create:
                raise OverflowError("ledger unavailable") from None
        with self._init_lock:
            try:
                audit_chain.verify(self.path)
                return
            except audit_chain.AuditChainError:
                pass
            checkpoint = self.path.with_name(self.path.name + ".checkpoint.json")
            if os.path.lexists(self.path) or os.path.lexists(checkpoint):
                raise OverflowError("ledger unavailable") from None
            try:
                audit_chain.init_ledger(self.path)
            except audit_chain.AuditChainError:
                try:
                    audit_chain.verify(self.path)
                except audit_chain.AuditChainError:
                    raise OverflowError("ledger unavailable") from None

    def verify(self):
        self._ensure_ready()
        try:
            return audit_chain.verify(self.path)
        except audit_chain.AuditChainError:
            raise OverflowError("ledger unavailable") from None

    def record(self, entry):
        if not isinstance(entry, LedgerEntry):
            raise OverflowError("invalid ledger entry")
        detail = entry.to_detail()
        self._ensure_ready()
        try:
            return audit_chain.append(self.path, "overflow_request", "overflow", detail)
        except audit_chain.AuditChainError:
            raise OverflowError("ledger failed") from None

    def entries(self):
        self._ensure_ready()
        all_rows = []
        cursor = 0
        try:
            while True:
                batch = audit_chain.export_since(
                    self.path, after_seq=cursor, limit=10000
                )
                if not batch:
                    break
                all_rows.extend(batch)
                cursor = batch[-1]["seq"]
                if len(batch) < 10000:
                    break
        except audit_chain.AuditChainError:
            raise OverflowError("ledger unavailable") from None
        return all_rows

    def summary(self):
        counts = {status: 0 for status in sorted(LEDGER_STATUSES)}
        total_requests = 0
        total_spend = 0
        for row in self.entries():
            if row.get("event") != "overflow_request":
                continue
            detail = row.get("detail") or {}
            status = detail.get("status")
            if status in counts:
                counts[status] += detail.get("request_count", 0)
            total_requests += detail.get("request_count", 0)
            total_spend += detail.get("estimated_spend_microunits", 0)
        return {
            "total_requests": total_requests,
            "estimated_spend_microunits": total_spend,
            "counts": counts,
        }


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
    return _register_policy(
        Policy(
            enabled=True,
            endpoint=_endpoint(setting("ENDPOINT")),
            model=model,
            credential_ref=ref,
            allowed_sensitivity=tuple(
                s
                for s in project["allowed_sensitivity"]
                if s == PUBLIC and s in allowed
            ),
            max_request_cost_microunits=min(
                cap, project["max_request_cost_microunits"]
            ),
            price_microunits=amount("PRICE_MICROUNITS"),
            **limits,
        )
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
    if not _is_verified_policy(policy):
        raise OverflowError("authorization refused")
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


def _prepare_ledger(ledger):
    if isinstance(ledger, OverflowLedger):
        ledger.verify()
        return ledger.record
    if isinstance(ledger, (str, os.PathLike)):
        wrapped = OverflowLedger(ledger)
        wrapped.verify()
        return wrapped.record
    if callable(ledger):
        return ledger
    raise OverflowError("ledger unavailable")


def _emit_ledger(record_fn, entry):
    entry.to_detail()
    try:
        record_fn(entry)
    except OverflowError:
        raise
    except Exception:  # noqa: BLE001 - discard ledger diagnostics
        raise OverflowError("ledger failed") from None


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
    ledger=None,
):
    """`transport(message, timeout=, max_bytes=)` returns the raw body bytes; none means refuse."""
    if not _is_verified_policy(cfg):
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
    record_fn = _prepare_ledger(ledger)
    request = Request(sensitivity, hashlib.sha256(data).hexdigest(), len(data))
    try:
        authorize(request, cfg, approval, budget)
    except OverflowError:
        _emit_ledger(
            record_fn,
            LedgerEntry(
                model=cfg.model,
                sensitivity=request.sensitivity,
                prompt_sha256=request.prompt_sha256,
                prompt_bytes=request.prompt_bytes,
                response_bytes=0,
                request_count=1,
                estimated_spend_microunits=0,
                status="refused",
                reason="authorization_refused",
            ),
        )
        raise
    status = "failed"
    reason = "credential_unavailable"
    response_bytes = 0
    try:
        try:
            credential = credential_provider(cfg.credential_ref)
        except Exception:  # noqa: BLE001 - discard provider diagnostics
            credential = None
        if credential is None:
            raise OverflowError("credential unavailable")
        reason = "invalid_request"
        message = build_request(prompt, cfg, credential)
        if request.sensitivity != PUBLIC:
            raise OverflowError("sensitivity refused")
        status = "unknown"
        reason = "transport_error"
        try:
            raw = transport(
                message, timeout=cfg.timeout_seconds, max_bytes=cfg.max_response_bytes
            )
        except OverflowError:
            raise
        except Exception:  # noqa: BLE001 - discard transport diagnostics
            raise OverflowError("exchange failed") from None
        response_bytes = len(raw) if isinstance(raw, (bytes, bytearray)) else 0
        status = "failed"
        reason = "invalid_response"
        content = parse_response(raw, cfg.max_response_bytes)
        status = "ok"
        reason = "ok"
        return content
    finally:
        _emit_ledger(
            record_fn,
            LedgerEntry(
                model=cfg.model,
                sensitivity=request.sensitivity,
                prompt_sha256=request.prompt_sha256,
                prompt_bytes=request.prompt_bytes,
                response_bytes=response_bytes,
                request_count=1,
                estimated_spend_microunits=cfg.price_microunits,
                status=status,
                reason=reason,
            ),
        )
