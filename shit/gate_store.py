"""Issue, inspect, revoke and prune persistent approval challenges."""

import hashlib
import secrets

from . import gate_challenge, store


class GateStoreError(Exception):
    """A content-free challenge refusal."""


def issue_challenge(
    conn, *, challenge_bytes, created_by, now, skew=0, _locked=False, clock=None
):
    """Create an issued challenge from its canonical bytes."""
    try:
        data = gate_challenge.parse_challenge(challenge_bytes)
    except gate_challenge.ChallengeError:
        raise GateStoreError("bad-challenge") from None
    if (
        not isinstance(created_by, str)
        or type(now) is not int
        or not 0 <= now <= 9223372036854775807
        or type(skew) is not int
        or not 0 <= skew <= 120
    ):
        raise GateStoreError("invalid challenge")
    if clock is None and data["issued_at"] > now + skew:
        raise GateStoreError("not-yet-valid")
    result = store.gate_issue(
        conn,
        data["nonce"],
        data["action"],
        data["request_sha256"],
        hashlib.sha256(challenge_bytes).hexdigest(),
        data["worker"],
        data["policy_id"],
        data["key_id"],
        data["issued_at"],
        data["expires_at"],
        created_by,
        skew,
        _locked=_locked,
        clock=clock,
    )
    if isinstance(result, str):
        raise GateStoreError(result)
    if not result:
        raise GateStoreError("invalid challenge")
    return result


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
    challenge_digest,
    expected_action_class=None,
    expected_request_digest=None,
    clock=None,
):
    """Atomically consume an issued challenge and advance its key counter."""
    if type(counter) is not int or not 0 <= counter <= 4294967295:
        raise GateStoreError("bad-counter")
    if (
        not isinstance(key_fingerprint, str)
        or not key_fingerprint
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
        challenge_digest=challenge_digest,
        clock=clock,
    )
    if isinstance(result, str):
        raise GateStoreError(result)
    return result


def mark_executed(conn, nonce, now=None, skew=0, clock=None):
    """Record execution of a consumed challenge once."""
    if (
        (
            now is not None
            and (type(now) is not int or not 0 <= now <= 9223372036854775807)
        )
        or type(skew) is not int
        or not 0 <= skew <= 120
    ):
        raise GateStoreError("invalid challenge")
    result = store.gate_mark_executed(conn, nonce, now, skew, clock=clock)
    if result:
        raise GateStoreError(result)


def reissue_after_crash(conn, nonce, now, lifetime_seconds):
    """Reissue an unexecuted consumed challenge under one write lock."""
    if (
        type(now) is not int
        or type(lifetime_seconds) is not int
        or not 30 <= lifetime_seconds <= 3600
        or not 0 <= now <= 9223372036854775807 - lifetime_seconds
    ):
        raise GateStoreError("invalid challenge")

    def issue(row):
        new_nonce = secrets.token_hex(16)
        try:
            blob = gate_challenge.challenge_from_digest(
                row[1],
                row[2],
                bytes.fromhex(new_nonce),
                now,
                now + lifetime_seconds,
                row[4],
                row[5],
                row[6],
            )
        except gate_challenge.ChallengeError:
            raise GateStoreError("invalid challenge") from None
        result = issue_challenge(
            conn, challenge_bytes=blob, created_by=row[3], now=now, _locked=True
        )
        result["challenge_bytes"] = blob
        return result

    result = store.gate_reissue(conn, nonce, issue)
    if isinstance(result, str):
        raise GateStoreError(result)
    return result
