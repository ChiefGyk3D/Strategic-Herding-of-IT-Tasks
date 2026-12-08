"""Canonical, bounded approval challenge data; this grants no authority."""

import hashlib
import json
import re

MAX_CHALLENGE_BYTES = 8192


class ChallengeError(ValueError):
    """A fixed, content-free challenge refusal."""


_FIELDS = frozenset(
    (
        "action",
        "request_sha256",
        "nonce",
        "issued_at",
        "expires_at",
        "worker",
        "policy_id",
        "key_id",
        "v",
    )
)
_IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_HEX = re.compile(r"[0-9a-f]+\Z")


def _validate(data):
    if type(data) is not dict or data.keys() != _FIELDS:
        raise ChallengeError("invalid challenge")
    if type(data["v"]) is not int or data["v"] != 1:
        raise ChallengeError("invalid challenge")
    for field in ("action", "worker", "policy_id"):
        value = data[field]
        if type(value) is not str or not _IDENT.fullmatch(value):
            raise ChallengeError("invalid challenge")
    if type(data["key_id"]) is not str or not re.fullmatch(
        r"(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,127}|SHA256:[A-Za-z0-9+/]{43})", data["key_id"]
    ):
        raise ChallengeError("invalid challenge")
    for field, size in (("nonce", 32), ("request_sha256", 64)):
        value = data[field]
        if type(value) is not str or len(value) != size or not _HEX.fullmatch(value):
            raise ChallengeError("invalid challenge")
    for field in ("issued_at", "expires_at"):
        if type(data[field]) is not int or not 0 <= data[field] <= 253402300799:
            raise ChallengeError("invalid challenge")
    if not 30 <= data["expires_at"] - data["issued_at"] <= 3600:
        raise ChallengeError("invalid challenge")


def _encode(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def canonical_challenge(
    action, request, nonce, issued_at, expires_at, worker, policy_id, key_id
):
    """Build exact bytes to be signed; nonce generation belongs to the caller."""
    if type(request) is not bytes or type(nonce) is not bytes or len(nonce) != 16:
        raise ChallengeError("invalid challenge")
    return challenge_from_digest(
        action,
        hashlib.sha256(request).hexdigest(),
        nonce,
        issued_at,
        expires_at,
        worker,
        policy_id,
        key_id,
    )


def challenge_from_digest(
    action, request_digest, nonce, issued_at, expires_at, worker, policy_id, key_id
):
    """Build canonical bytes using an existing request digest."""
    if type(nonce) is not bytes or len(nonce) != 16:
        raise ChallengeError("invalid challenge")
    data = {
        "action": action,
        "request_sha256": request_digest,
        "nonce": nonce.hex(),
        "issued_at": issued_at,
        "expires_at": expires_at,
        "worker": worker,
        "policy_id": policy_id,
        "key_id": key_id,
        "v": 1,
    }
    _validate(data)
    return _encode(data)


def parse_challenge(blob):
    """Refuse alternate encodings and all malformed or oversized inputs."""
    if type(blob) is not bytes or len(blob) > MAX_CHALLENGE_BYTES:
        raise ChallengeError("invalid challenge")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ChallengeError("invalid challenge")
            result[key] = value
        return result

    try:
        data = json.loads(blob.decode("ascii"), object_pairs_hook=unique)
        _validate(data)
        if _encode(data) != blob:
            raise ChallengeError("invalid challenge")
        return data
    except (UnicodeError, ValueError, RecursionError, TypeError):
        raise ChallengeError("invalid challenge") from None
