"""Bounded, non-cryptographic parsing of security-key SSHSIG envelopes."""

import base64
import binascii
import hashlib
from dataclasses import dataclass

MAX_SIGNATURE_BYTES = 16384


class SignatureError(ValueError):
    """A fixed, non-sensitive signature refusal."""


@dataclass(frozen=True)
class ParsedSignature:
    key_type: bytes
    public_key: bytes
    signature: bytes
    user_verified: bool
    counter: int
    namespace: bytes
    hash_algorithm: bytes
    flags: int
    signature_blob: bytes

    @property
    def public_key_blob(self):
        return self.public_key

    def signed_message_digest_input(self, message: bytes) -> bytes:
        def string(value):
            return len(value).to_bytes(4, "big") + value

        digest = hashlib.new(self.hash_algorithm.decode("ascii"), message).digest()
        return (
            b"SSHSIG"
            + string(self.namespace)
            + string(b"")
            + string(self.hash_algorithm)
            + string(digest)
        )


class _Reader:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def take(self, size):
        if size < 0 or size > len(self.data) - self.offset:
            raise SignatureError("invalid signature")
        result = self.data[self.offset : self.offset + size]
        self.offset += size
        return result

    def integer(self):
        return int.from_bytes(self.take(4), "big")

    def string(self):
        return self.take(self.integer())

    def end(self):
        if self.offset != len(self.data):
            raise SignatureError("invalid signature")


def parse_signature(
    blob: bytes, *, expected_namespace: bytes = b"shit-approval"
) -> ParsedSignature:
    """Parse an armored SSHSIG; this does not verify its cryptography."""
    if not isinstance(blob, bytes) or len(blob) > MAX_SIGNATURE_BYTES:
        raise SignatureError("invalid signature")
    lines = blob.split(b"\n")
    if (
        len(lines) < 4
        or lines[0] != b"-----BEGIN SSH SIGNATURE-----"
        or lines[-2:] != [b"-----END SSH SIGNATURE-----", b""]
    ):
        raise SignatureError("invalid signature")
    body = lines[1:-2]
    if any(not line or len(line) > 76 for line in body):
        raise SignatureError("invalid signature")
    encoded = b"".join(body)
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise SignatureError("invalid signature") from None
    if base64.b64encode(raw) != encoded:
        raise SignatureError("invalid signature")
    reader = _Reader(raw)
    if reader.take(6) != b"SSHSIG" or reader.integer() != 1:
        raise SignatureError("invalid signature")
    public_key = reader.string()
    namespace = reader.string()
    if namespace != expected_namespace:
        raise SignatureError("namespace mismatch")
    reserved = reader.string()
    hash_algorithm = reader.string()
    if reserved != b"" or hash_algorithm not in (b"sha256", b"sha512"):
        raise SignatureError("invalid signature")
    signature = reader.string()
    reader.end()
    key = _Reader(public_key)
    key_type = key.string()
    if key_type == b"sk-ssh-ed25519@openssh.com":
        if len(key.string()) != 32 or not key.string():
            raise SignatureError("invalid signature")
    elif key_type == b"sk-ecdsa-sha2-nistp256@openssh.com":
        if key.string() != b"nistp256" or len(key.string()) != 65 or not key.string():
            raise SignatureError("invalid signature")
    else:
        raise SignatureError("unsupported key")
    key.end()
    sig = _Reader(signature)
    if sig.string() != key_type:
        raise SignatureError("invalid signature")
    inner = sig.string()
    if not inner:
        raise SignatureError("invalid signature")
    flags = sig.take(1)[0]
    counter = sig.integer()
    sig.end()
    if not flags & 1:
        raise SignatureError("presence required")
    if flags & ~5:
        raise SignatureError("invalid signature")
    return ParsedSignature(
        key_type,
        public_key,
        inner,
        bool(flags & 4),
        counter,
        namespace,
        hash_algorithm,
        flags,
        signature,
    )
