"""Issue, inspect, revoke and prune persistent approval challenges."""

import re
import secrets

from . import store


class GateStoreError(Exception):
    """A content-free challenge refusal."""


def issue_challenge(
    conn,
    *,
    nonce,
    action_class,
    request_digest,
    issued_at,
    expires_at,
    created_by,
    skew=0,
):
    """Create one issued challenge or refuse invalid and duplicate input."""
    if (
        not isinstance(nonce, str)
        or re.fullmatch(r"[0-9a-f]{32}", nonce) is None
        or not isinstance(action_class, str)
        or not action_class
        or not isinstance(request_digest, str)
        or not request_digest
        or not isinstance(created_by, str)
        or type(skew) is not int
        or not 0 <= skew <= 120
        or type(issued_at) is not int
        or type(expires_at) is not int
        or not 0 <= issued_at < expires_at <= 9223372036854775807
        or expires_at - issued_at > 3600
    ):
        raise GateStoreError("invalid challenge")
    result = store.gate_issue(
        conn,
        nonce,
        action_class,
        request_digest,
        issued_at,
        expires_at,
        created_by,
        skew,
    )
    if isinstance(result, str):
        raise GateStoreError(result)
    if not result:
        raise GateStoreError("invalid challenge")


def get_challenge(conn, nonce):
    """Return a challenge dictionary, or None."""
    return store.gate_get(conn, nonce)


def revoke_challenge(conn, nonce):
    """Revoke an issued challenge once."""
    return store.gate_revoke(conn, nonce)


def prune_expired(conn, now, older_than_seconds):
    """Delete expired, unconsumed challenges older than the retention period."""
    if (
        type(now) is not int
        or type(older_than_seconds) is not int
        or not 0 <= older_than_seconds <= now <= 9223372036854775807
    ):
        raise GateStoreError("invalid challenge")
    return store.gate_prune(conn, now - older_than_seconds)


def consume_challenge(
    conn,
    nonce,
    key_fingerprint,
    counter,
    now,
    skew,
    *,
    expected_action_class=None,
    expected_request_digest=None,
):
    """Atomically consume an issued challenge and advance its key counter."""
    if (
        not isinstance(key_fingerprint, str)
        or not key_fingerprint
        or type(counter) is not int
        or not 0 <= counter <= 9223372036854775807
        or type(now) is not int
        or not 0 <= now <= 9223372036854775807
        or type(skew) is not int
        or not 0 <= skew <= 120
    ):
        raise GateStoreError("invalid challenge")
    result = store.gate_consume(
        conn,
        nonce,
        key_fingerprint,
        counter,
        now,
        skew,
        expected_action_class,
        expected_request_digest,
    )
    if isinstance(result, str):
        raise GateStoreError(result)
    return result


def mark_executed(conn, nonce, now):
    """Record execution of a consumed challenge once."""
    if type(now) is not int or not 0 <= now <= 9223372036854775807:
        raise GateStoreError("invalid challenge")
    result = store.gate_mark_executed(conn, nonce, now)
    if result:
        raise GateStoreError(result)


def reissue_after_crash(conn, nonce, now, lifetime_seconds):
    """Reissue an unexecuted consumed challenge under one write lock."""
    if (
        type(now) is not int
        or type(lifetime_seconds) is not int
        or not 1 <= lifetime_seconds <= 3600
        or not 0 <= now <= 9223372036854775807 - lifetime_seconds
    ):
        raise GateStoreError("invalid challenge")
    result = store.gate_reissue(
        conn, nonce, secrets.token_hex(16), now, lifetime_seconds
    )
    if isinstance(result, str):
        raise GateStoreError(result)
    return result
