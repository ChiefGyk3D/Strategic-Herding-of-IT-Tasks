"""Hardware-key prompt, signed payload format and local single-use ledger."""

import base64
import fcntl
import json
import os
import re
import secrets
import stat
import time
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
from pathlib import Path

_PREVIEW = "ctap23_preview"
_SSH = "fido2_ssh_keygen"
_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_NONCE = re.compile(r"[0-9a-fA-F]{32}")
_MAX_TIME = 253402300799
MAX_RECEIPT_BYTES = 4096
_MAX_LEDGER = 1024 * 1024
_LEDGER = "replay.json"


class KeyUxError(Exception):
    """A single-line refusal. Call sites supply only fixed reasons."""

    def __init__(self, reason: str):
        self.reason = (
            reason if re.fullmatch(r"[a-z0-9 -]{1,80}", reason) else "approval refused"
        )
        super().__init__(self.reason)


@dataclass(frozen=True)
class KeyCapability:
    backend: str
    firmware: str | None
    label: str
    hardware_preview: bool


def select_backend(
    firmware: str | None,
    *,
    ctap_versions: Sequence[str] = (),
    extensions: Sequence[str] = (),
    prefer_ctap23: bool = True,
) -> KeyCapability:
    version = (0, 0, 0)
    if firmware is not None:
        if type(firmware) is not str or not re.fullmatch(
            r"[0-9]{1,5}(?:\.[0-9]{1,5}){1,2}", firmware
        ):
            raise KeyUxError("invalid firmware")
        parts = tuple(map(int, firmware.split(".")))
        version = parts + (0,) * (3 - len(parts))
    if prefer_ctap23 and (
        version >= (5, 8, 0)
        or "FIDO_2_3" in ctap_versions
        or "previewSign" in extensions
    ):
        return KeyCapability(_PREVIEW, firmware, "CTAP 2.3 preview", True)
    return KeyCapability(_SSH, firmware, "FIDO2 ssh-keygen", False)


@dataclass(frozen=True)
class ApprovalRequest:
    action: str
    target: str
    target_digest: str
    scope: str
    ttl_seconds: int
    nonce: str

    def validate(self):
        if (
            any(
                type(s) is not str or not _SLUG.fullmatch(s)
                for s in (self.action, self.scope)
            )
            or type(self.target) is not str
            or not 1 <= len(self.target) <= 160
            or not self.target.isprintable()
            or self.target != self.target.strip()
            or type(self.target_digest) is not str
            or not re.fullmatch(r"[0-9a-fA-F]{64}", self.target_digest)
            or type(self.ttl_seconds) is not int
            or not 15 <= self.ttl_seconds <= 900
            or type(self.nonce) is not str
            or not _NONCE.fullmatch(self.nonce)
        ):
            raise KeyUxError("invalid approval request")


def format_prompt(
    request: ApprovalRequest, capability: KeyCapability, *, timeout_s: int = 20
) -> tuple[str, str]:
    request.validate()
    if (
        type(timeout_s) is not int
        or not 1 <= timeout_s <= 900
        or type(capability.label) is not str
        or not 1 <= len(capability.label) <= 80
        or not capability.label.isprintable()
        or capability.backend not in (_SSH, _PREVIEW)
    ):
        raise KeyUxError("invalid prompt")
    return (
        f"Approve {request.action} in {request.scope} for {request.ttl_seconds}s? Target {json.dumps(request.target, ensure_ascii=False)}",
        f"SHA-256 {request.target_digest} | Touch key within {timeout_s}s ({capability.label})",
    )


def _timestamp(value):
    return type(value) is int and 0 <= value <= _MAX_TIME


def _encode(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise KeyUxError("duplicate json key")
    return data


def _decode(raw, limit):
    if type(raw) is not bytes or len(raw) > limit:
        raise KeyUxError("invalid data")
    try:
        data = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
        if type(data) is dict and _encode(data) == raw:
            return data
    except (ValueError, RecursionError):
        pass
    raise KeyUxError("invalid data")


def build_receipt_bytes(
    request: ApprovalRequest, capability: KeyCapability, *, issued_at: int
) -> bytes:
    request.validate()
    if (
        not _timestamp(issued_at)
        or not _timestamp(issued_at + request.ttl_seconds)
        or capability.backend not in (_SSH, _PREVIEW)
    ):
        raise KeyUxError("invalid receipt")
    return _encode(
        dict(
            asdict(request),
            backend=capability.backend,
            issued_at=issued_at,
            expires_at=issued_at + request.ttl_seconds,
        )
    )


def validate_receipt_bytes(
    raw: bytes, *, expected_action, expected_target_digest, expected_scope, now: int
) -> dict:
    """Check structure and binding only. The caller must verify the same bytes."""
    data = _decode(raw, MAX_RECEIPT_BYTES)
    names = {field.name for field in fields(ApprovalRequest)}
    if data.keys() != names | {"backend", "issued_at", "expires_at"}:
        raise KeyUxError("invalid receipt")
    request = ApprovalRequest(**{name: data[name] for name in names})
    request.validate()
    if (
        data["backend"] not in (_SSH, _PREVIEW)
        or not _timestamp(data["issued_at"])
        or not _timestamp(data["expires_at"])
        or data["expires_at"] != data["issued_at"] + request.ttl_seconds
        or not _timestamp(now)
        or data["issued_at"] > now + 30
        or now > data["expires_at"]
    ):
        raise KeyUxError("invalid or expired receipt")
    if (request.action, request.target_digest, request.scope) != (
        expected_action,
        expected_target_digest,
        expected_scope,
    ):
        raise KeyUxError("receipt binding mismatch")
    return data


_HARDWARE_KEYS = {b"sk-ssh-ed25519@openssh.com", b"sk-ecdsa-sha2-nistp256@openssh.com"}
_SOFTWARE_KEYS = {
    b"ssh-ed25519",
    b"ssh-rsa",
    b"ecdsa-sha2-nistp256",
    b"ecdsa-sha2-nistp384",
    b"ecdsa-sha2-nistp521",
}
# Only quoted constraints are supported. Never authorize a CA, even in fallback mode.
_OPTION = rb'(?i:namespaces|valid-after|valid-before)="[^"\\\x00-\x1f]+"'
_SIGNER = re.compile(
    rb"[^, \t]+(?:,[^, \t]+)*[ \t]+"
    rb"(?:(?:" + _OPTION + rb")(?:," + _OPTION + rb")*[ \t]+)?"
    rb"(?P<kind>[^ \t]+)[ \t]+(?P<blob>[^ \t]+)(?:[ \t]+.*)?"
)


def validate_signers(raw: bytes, *, allow_software_key: bool = False) -> None:
    """Check every active line before OpenSSH verifies the key and constraints."""
    allowed = _HARDWARE_KEYS | _SOFTWARE_KEYS if allow_software_key else _HARDWARE_KEYS
    active = False
    for line in raw.split(b"\n"):
        line = line.removesuffix(b"\r").strip(b" \t")
        if not line or line.startswith(b"#"):
            continue
        match = _SIGNER.fullmatch(line)
        if not match or b"\0" in line or b"\r" in line or match["kind"] not in allowed:
            raise KeyUxError("invalid allowed signers")
        kind = match["kind"]
        try:
            blob = base64.b64decode(match["blob"], validate=True)
        except ValueError:
            raise KeyUxError("invalid allowed signers") from None
        # The wire-format algorithm must agree with the exact key field.
        if not blob.startswith(len(kind).to_bytes(4, "big") + kind):
            raise KeyUxError("invalid allowed signers")
        active = True
    if not active:
        raise KeyUxError("invalid allowed signers")


_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_DIRECTORY = _READ | os.O_DIRECTORY


@contextmanager
def _trusted_parent(path):
    if not path.name or ".." in path.parts:
        raise KeyUxError("invalid policy path")
    fd = os.open("/", _DIRECTORY)
    try:
        for part in (None, *path.absolute().parent.parts[1:]):
            if part is not None:
                child = os.open(part, _DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = child
            info = os.fstat(fd)
            sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if info.st_uid not in (0, os.geteuid()) or (
                info.st_mode & 0o022 and not sticky
            ):
                raise KeyUxError("unsafe policy directory")
        yield fd
    finally:
        os.close(fd)


def read_signers(path: Path) -> bytes:
    """Bound the read and check metadata on the same descriptor used for copying."""
    try:
        with _trusted_parent(path) as parent:
            source = os.open(path.name, _READ, dir_fd=parent)
            try:
                info = os.fstat(source)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_uid not in (0, os.geteuid())
                    or info.st_mode & 0o022
                ):
                    raise KeyUxError("unsafe allowed signers")
                with os.fdopen(source, "rb", closefd=False) as stream:
                    raw = stream.read(65537)
                if len(raw) > 65536:
                    raise KeyUxError("invalid allowed signers")
                return raw
            finally:
                os.close(source)
    except (OSError, ValueError):
        raise KeyUxError("unsafe allowed signers") from None


def _open_directory(path):
    with _trusted_parent(path) as parent:
        try:
            os.mkdir(path.name, 0o700, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
        fd = os.open(path.name, _DIRECTORY, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise KeyUxError("unsafe replay directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read_ledger(fd):
    try:
        source = os.open(
            _LEDGER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd
        )
    except FileNotFoundError:
        return {}
    try:
        info = os.fstat(source)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise KeyUxError("unsafe replay ledger")
        with os.fdopen(source, "rb", closefd=False) as stream:
            entries = _decode(stream.read(_MAX_LEDGER + 1), _MAX_LEDGER)
    finally:
        os.close(source)
    if any(
        not _NONCE.fullmatch(k) or k != k.lower() or not _timestamp(v)
        for k, v in entries.items()
    ):
        raise KeyUxError("invalid replay ledger")
    return entries


def _publish(fd, entries):
    raw = _encode(entries)
    if len(raw) > _MAX_LEDGER:
        raise KeyUxError("replay ledger full")
    name = ".replay-" + secrets.token_hex(16)
    out = os.open(
        name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd
    )
    try:
        with os.fdopen(out, "wb") as stream:
            os.fchmod(out, 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(out)
        os.rename(name, _LEDGER, src_dir_fd=fd, dst_dir_fd=fd)
    except BaseException:
        os.unlink(name, dir_fd=fd)
        raise
    os.fsync(fd)


def claim_nonce(replay_dir: Path, nonce: str, expires_at: int, *, now: int) -> None:
    """Serialize claims on the stable directory descriptor across file replacements."""
    if (
        type(nonce) is not str
        or not _NONCE.fullmatch(nonce)
        or not _timestamp(now)
        or not _timestamp(expires_at)
    ):
        raise KeyUxError("invalid nonce claim")
    nonce = nonce.lower()
    try:
        fd = _open_directory(replay_dir)
        try:
            deadline = time.monotonic() + 2
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise KeyUxError("replay ledger busy") from None
                    time.sleep(0.01)
            entries = {k: v for k, v in _read_ledger(fd).items() if v >= now}
            if nonce in entries:
                raise KeyUxError("receipt already used")
            if now > expires_at:
                raise KeyUxError("expired receipt")
            entries[nonce] = expires_at
            _publish(fd, entries)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        raise KeyUxError("replay ledger unavailable") from None
