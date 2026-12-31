# SPDX-License-Identifier: Apache-2.0
"""Broker-owned approval leases. Caller UIDs must come from trusted transport."""

import hashlib
import os
import re
import secrets
import stat
import time
import warnings
from contextlib import contextmanager
from pathlib import Path

from . import audit_chain
from .approval_ux import KeyUxError, _open_directory
from .approvalbroker import (
    MAX_FRAME_BYTES,
    MAX_INTEGER,
    MAX_REQUEST_BYTES,
    _parse_canonical_value,
    encode_canonical,
)
from .highwater import _locked_parent
from .lease_signer import LeaseSigner

MAX_LIST_LIMIT = 100
MAX_SCAN_ENTRIES = 4096
ALLOWED_LEASE_SCOPES = frozenset({"api-overflow", "branch-push"})
FORBIDDEN_LEASE_SCOPES = frozenset(
    {"merge", "guard-edit", "prd-secrets", "exemptions", "admin", "*"}
)
_ID = re.compile("[a-f0-9]{32}")
_SCOPE = re.compile("[a-z][a-z0-9-]{0,63}")
_ISSUE = re.compile(
    r"(?![^/]*--)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?/"
    r"(?!\.{1,2}#)[a-zA-Z0-9._-]{1,100}#[1-9][0-9]{0,18}"
)
_TERMS = {
    "lease_id",
    "issuer_uid",
    "target_uid",
    "scope",
    "issues",
    "created_at",
    "expires_at",
    "ttl_seconds",
    "max_calls",
    "budget_microusd_cap",
    "note",
    "signer_meta",
}
_FIELDS = _TERMS | {
    "digest",
    "signature",
    "revoked_at",
    "calls_used",
    "budget_microusd_spent",
}


def _number(value, minimum=0, maximum=MAX_INTEGER):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("invalid lease quantity")
    return value


def _issues(values):
    if type(values) is not list or not 1 <= len(values) <= 256:
        raise ValueError("invalid lease issue list")
    if any(
        type(v) is not str or len(v) > 160 or not _ISSUE.fullmatch(v) for v in values
    ):
        raise ValueError("invalid lease issue")
    return sorted(set(values))


def _bytes(value):
    return encode_canonical(value).encode("utf-8")


def _digest(row):
    return hashlib.sha256(_bytes({k: row[k] for k in _TERMS})).digest()


def _public(row):
    return {k: v for k, v in row.items() if k not in {"signature", "note"}}


def _scan_ids(root, *, reserve_grant=False):
    """Count every root entry under the store lock, including audit and debris."""
    ids = set()
    capacity = MAX_SCAN_ENTRIES - int(reserve_grant)
    with os.scandir(root) as entries:
        for count, entry in enumerate(entries, 1):
            if count > capacity:
                raise ValueError("lease store scan limit exceeded")
            if _ID.fullmatch(entry.name):
                ids.add(entry.name)
    return ids


def _write(directory, raw):
    name = ".lease-" + secrets.token_hex(16)
    fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=directory,
    )
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        os.rename(name, "lease.json", src_dir_fd=directory, dst_dir_fd=directory)
    except BaseException:
        os.unlink(name, dir_fd=directory)
        raise
    os.fsync(directory)


class LeaseStore:
    """Keep signer and ACL configuration outside the consuming user's control."""

    def __init__(
        self,
        path: Path,
        signer: LeaseSigner,
        *,
        allowed_scopes=ALLOWED_LEASE_SCOPES,
        max_ttl_seconds=43200,
        allow_same_uid_for_tests=False,
    ):
        self.path = Path(path).absolute()
        self.signer = signer
        if type(allowed_scopes) not in (set, frozenset, list, tuple) or any(
            type(s) is not str or (s != "*" and not _SCOPE.fullmatch(s))
            for s in allowed_scopes
        ):
            raise ValueError("invalid lease scope policy")
        self.allowed_scopes = frozenset(allowed_scopes)
        self.max_ttl_seconds = _number(max_ttl_seconds, 1)
        self.allow_same_uid_for_tests = allow_same_uid_for_tests is True
        if self.allow_same_uid_for_tests:
            warnings.warn(
                "TEST ONLY: same-UID lease access enabled", RuntimeWarning, stacklevel=2
            )
        self.refusal_limiter = None
        self.ledger = self.path / "audit" / "events.jsonl"

    def _peer(self, uid):
        _number(uid, 0, 2**32 - 2)
        if uid == os.geteuid() and not self.allow_same_uid_for_tests:
            raise ValueError("lease store and caller must have different UIDs")

    @contextmanager
    def _operation(self, caller_uid, operation, lease_id=None):
        try:
            os.close(_open_directory(self.path))
            with _locked_parent(self.path / "audit", create=False, timeout=10) as root:
                try:
                    os.mkdir("audit", 0o700, dir_fd=root)
                except FileExistsError:
                    os.close(_open_directory(self.ledger.parent))
                else:
                    os.fsync(root)
                    audit_chain.init_ledger(self.ledger)
            try:
                self._peer(caller_uid)
                if operation in ("consume", "revoke") and (
                    type(lease_id) is not str or not _ID.fullmatch(lease_id)
                ):
                    raise ValueError("invalid lease ID")
                yield
            except (ValueError, OSError):
                detail = {"operation": operation}
                if type(lease_id) is str and _ID.fullmatch(lease_id):
                    detail["lease_id"] = lease_id
                self._refusal(caller_uid, detail)
                raise
        except (KeyUxError, audit_chain.AuditChainError):
            raise ValueError(
                "unsafe or unavailable lease store or audit chain"
            ) from None

    def _refusal(self, caller_uid, detail):
        if self.refusal_limiter is not None:
            action = self.refusal_limiter(caller_uid)
            if action == "suppress":
                return
            if action == "marker":
                detail = {"operation": "rate_limit"}
        actor = (
            str(caller_uid)
            if type(caller_uid) is int and 0 <= caller_uid < 2**32
            else "unknown"
        )
        # Refusals may use at most one quarter of an active segment. Only
        # state changes can rotate, even across restarts and multiple brokers.
        audit_chain.append(
            self.ledger,
            "lease.refuse",
            actor,
            detail,
            event_byte_cap=audit_chain.MAX_LEDGER_BYTES // 4,
        )

    def refuse(self, *, caller_uid):
        """Record a broker refusal before lease dispatch, omitting request data."""
        with self._operation(caller_uid, "dispatch"):
            self._refusal(caller_uid, {"operation": "dispatch"})

    def _scope(self, scope):
        if (
            type(scope) is not str
            or scope in FORBIDDEN_LEASE_SCOPES
            or scope not in self.allowed_scopes
        ):
            raise ValueError("lease scope denied")

    def _validate(self, row):
        self._scope(row["scope"])
        self._peer(row["issuer_uid"])
        self._peer(row["target_uid"])
        if _issues(row["issues"]) != row["issues"]:
            raise ValueError("noncanonical lease issues")
        created = _number(row["created_at"])
        ttl = _number(row["ttl_seconds"], 1, self.max_ttl_seconds)
        if _number(row["expires_at"]) != created + ttl:
            raise ValueError("invalid lease lifetime")
        if row["revoked_at"] is not None:
            _number(row["revoked_at"], created)
        cap = _number(row["budget_microusd_cap"], int(row["scope"] == "api-overflow"))
        _number(row["budget_microusd_spent"], 0, cap)
        _number(row["calls_used"], 0, _number(row["max_calls"], 1))
        note = row["note"]
        if (
            type(note) is not str
            or len(note) > 1024
            or (note and not note.isprintable())
        ):
            raise ValueError("invalid lease note")
        meta = row["signer_meta"]
        if (
            type(meta) is not dict
            or not meta
            or any(
                type(s) is not str or len(s) > 1024 or not s.isprintable()
                for pair in meta.items()
                for s in pair
            )
            or meta != self.signer.metadata
        ):
            raise ValueError("invalid lease signer")

    def _verify(self, row):
        signature = row["signature"]
        digest = _digest(row)
        if (
            type(signature) is not str
            or not 1 <= len(signature) <= 16384
            or row["digest"] != digest.hex()
            or self.signer.verify(digest, signature) is not True
        ):
            raise ValueError("invalid lease signature")

    def _latest(self, lease_ids):
        # Only use the accumulated state after the entire chain and tip verify.
        # Detecting whole-store rollback requires an independently retained anchor.
        if len(lease_ids) > MAX_SCAN_ENTRIES:
            raise ValueError("lease store scan limit exceeded")
        latest = {}

        def collect(event):
            if event["event"] in {"lease.grant", "lease.consume", "lease.revoke"}:
                detail = event["detail"]
                key = detail.get("lease_id")
                if type(key) is str and key in lease_ids:
                    digest = detail.get("state_hash")
                    # A malformed checkpoint must supersede any older valid one.
                    latest[key] = (
                        digest if type(digest) is str and len(digest) == 64 else None
                    )

        audit_chain.verify(self.ledger, visit=collect)
        return latest

    @contextmanager
    def _locked(self, lease_id, *, snapshot=None):
        with _locked_parent(
            self.path / lease_id / "lease.json", create=False, timeout=10
        ) as directory:
            if stat.S_IMODE(os.fstat(directory).st_mode) != 0o700:
                raise ValueError("unsafe lease directory")
            fd = os.open(
                "lease.json",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory,
            )
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                ):
                    raise ValueError("unsafe lease file")
                raw = stream.read(MAX_REQUEST_BYTES + 1)
            row = _parse_canonical_value(raw)
            if (
                type(row) is not dict
                or row.keys() != _FIELDS
                or row["lease_id"] != lease_id
            ):
                raise ValueError("invalid lease record")
            self._verify(row)
            self._validate(row)
            if snapshot is None:
                snapshot = self._latest({lease_id})
            if snapshot.get(lease_id) != hashlib.sha256(raw).hexdigest():
                raise ValueError("lease state disagrees with audit chain")
            yield directory, row

    def _save(self, directory, row, operation, caller_uid):
        raw = _bytes(row)
        _parse_canonical_value(raw)
        # Commit the checkpoint first. Interrupted writes leave a mismatch and deny reuse.
        detail = {
            k: row[k]
            for k in ("lease_id", "digest", "calls_used", "budget_microusd_spent")
        }
        detail["state_hash"] = hashlib.sha256(raw).hexdigest()
        audit_chain.append(
            self.ledger, "lease." + operation, str(caller_uid), detail, rotate=True
        )
        _write(directory, raw)
        return _public(row)

    def grant(
        self,
        *,
        caller_uid,
        scope,
        issues,
        ttl_seconds,
        budget_microusd_cap,
        max_calls,
        note="",
        target_uid=None,
    ):
        with self._operation(caller_uid, "grant"):
            created = int(time.time())
            lease_id = secrets.token_hex(16)
            row = {
                "lease_id": lease_id,
                "issuer_uid": caller_uid,
                "target_uid": caller_uid if target_uid is None else target_uid,
                "scope": scope,
                "issues": _issues(issues),
                "ttl_seconds": ttl_seconds,
                "created_at": created,
                "expires_at": created + _number(ttl_seconds, 1, self.max_ttl_seconds),
                "revoked_at": None,
                "budget_microusd_cap": budget_microusd_cap,
                "budget_microusd_spent": 0,
                "max_calls": max_calls,
                "calls_used": 0,
                "note": note,
                "signer_meta": self.signer.metadata,
            }
            self._validate(row)
            digest = _digest(row)
            row.update(digest=digest.hex(), signature=self.signer.sign(digest))
            self._verify(row)
            if int(time.time()) >= row["expires_at"]:
                raise ValueError("lease expired during signing")
            with _locked_parent(
                self.path / "lease.json", create=False, timeout=10
            ) as root:
                _scan_ids(root, reserve_grant=True)
                os.mkdir(lease_id, 0o700, dir_fd=root)
                os.fsync(root)
                with _locked_parent(
                    self.path / lease_id / "lease.json", create=False, timeout=10
                ) as directory:
                    return self._save(directory, row, "grant", caller_uid)

    def list_leases(self, *, caller_uid, offset=0, limit=None):
        with self._operation(caller_uid, "list"):
            _number(offset)
            limit = (
                MAX_LIST_LIMIT
                if limit is None
                else min(_number(limit, 1), MAX_LIST_LIMIT)
            )
            with _locked_parent(
                self.path / "lease.json", create=False, timeout=10
            ) as root:
                lease_ids = _scan_ids(root)
            snapshot = self._latest(lease_ids)
            result = []
            remaining = MAX_FRAME_BYTES - len(_bytes({"result": []}))
            for name in sorted(lease_ids):
                try:
                    with self._locked(name, snapshot=snapshot) as (_, row):
                        if caller_uid not in (row["issuer_uid"], row["target_uid"]):
                            continue
                        item = _public(row)
                except (ValueError, OSError):
                    # A retired signer or policy cannot hide unrelated valid leases.
                    item = {"lease_id": name, "status": "unverified"}
                if offset:
                    offset -= 1
                    continue
                remaining -= len(_bytes(item)) + int(bool(result))
                if remaining < 0:
                    if not result:
                        raise ValueError("lease exceeds reply size")
                    break
                result.append(item)
                if len(result) == limit:
                    break
            return result

    def revoke(self, *, caller_uid, lease_id):
        with (
            self._operation(caller_uid, "revoke", lease_id),
            self._locked(lease_id) as (directory, row),
        ):
            if caller_uid != row["issuer_uid"] or row["revoked_at"] is not None:
                raise ValueError("lease revocation denied")
            row["revoked_at"] = _number(int(time.time()), row["created_at"])
            return self._save(directory, row, "revoke", caller_uid)

    def authorize_lease(
        self,
        *,
        caller_uid,
        lease_id,
        scope,
        issue,
        cost_microusd,
        max_calls=None,
        max_microusd=None,
    ):
        """Debit once under the tighter of the signed lease and broker limits."""
        with (
            self._operation(caller_uid, "consume", lease_id),
            self._locked(lease_id) as (directory, row),
        ):
            self._scope(scope)
            _issues([issue])
            if (
                caller_uid != row["target_uid"]
                or scope != row["scope"]
                or issue not in row["issues"]
            ):
                raise ValueError("lease binding mismatch")
            if (
                row["revoked_at"] is not None
                or not row["created_at"] <= int(time.time()) < row["expires_at"]
            ):
                raise ValueError("lease inactive")
            calls = row["max_calls"]
            if max_calls is not None:
                calls = min(calls, _number(max_calls, 1))
            if row["calls_used"] >= calls:
                raise ValueError("lease call limit reached")
            cost = _number(cost_microusd, int(scope == "api-overflow"))
            cap = row["budget_microusd_cap"]
            if max_microusd is not None:
                cap = min(cap, _number(max_microusd, 1))
            remaining = cap - row["budget_microusd_spent"]
            if cost > remaining or (cap and not remaining):
                raise ValueError("lease budget exhausted")
            row["calls_used"] += 1
            row["budget_microusd_spent"] += cost
            return self._save(directory, row, "consume", caller_uid)
