"""Broker-only process boundary for approval lease signatures."""

import base64
import hashlib
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from shit import approval_ux as ux
from shit.gate_signature import parse_signature
from shit.lease_signer import LeaseSigner

_NAMESPACE = "shit-lease-v1"
_LIMIT = 16384


def _path(value) -> Path:
    if not isinstance(value, str) or not value.isprintable():
        raise ValueError("invalid lease signer path")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts or not path.name:
        raise ValueError("invalid lease signer path")
    return path


def _trusted(path: Path, *, executable=True, system=False) -> str:
    owners = {0} if system else {0, os.geteuid()}
    try:
        for parent in reversed(path.parents):
            info = parent.lstat()
            sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid not in owners
                or info.st_mode & 0o022
                and (not sticky or parent == path.parent)
            ):
                raise ValueError("unsafe signer directory")
        info = path.lstat()
        if (
            stat.S_ISREG(info.st_mode)
            and info.st_uid in owners
            and not info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
            and (info.st_mode & 0o111 if executable else not info.st_mode & 0o077)
        ):
            return str(path)
    except OSError:
        pass
    raise ValueError("unsafe signer file")


def _keygen(override):
    if override is not None:
        return _trusted(override, system=True)
    for directory in ("/usr/bin", "/usr/local/bin", "/bin"):
        try:
            return _trusted(Path(directory) / "ssh-keygen", system=True)
        except ValueError:
            continue
    raise ValueError("trusted ssh-keygen required")


def _wait_for_success(pid: int, deadline: float) -> None:
    # Keep the leader unreaped until group cleanup so its PID cannot be reused.
    while True:
        status = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if status is not None:
            if status.si_code != os.CLD_EXITED or status.si_status != 0:
                raise ValueError("lease signer refused")
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("lease signer timed out")
        time.sleep(min(remaining, 0.01))


def _run(command: list[str], raw: bytes, *, timeout: int) -> bytes:
    # A private, anonymous input file avoids blocking on a helper that never
    # reads stdin. Bound output before buffering it and share one deadline.
    try:
        with tempfile.TemporaryFile() as source, selectors.DefaultSelector() as events:
            source.write(raw)
            source.seek(0)
            deadline = time.monotonic() + timeout
            with subprocess.Popen(
                command,
                stdin=source,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={"LC_ALL": "C"},
                cwd="/",
                shell=False,
                start_new_session=True,
            ) as child:
                try:
                    assert child.stdout is not None
                    events.register(child.stdout, selectors.EVENT_READ)
                    output = bytearray()
                    while len(output) <= _LIMIT + 1:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not events.select(remaining):
                            raise ValueError("lease signer timed out")
                        block = os.read(child.stdout.fileno(), _LIMIT + 2 - len(output))
                        if not block:
                            _wait_for_success(child.pid, deadline)
                            return bytes(output)
                        output.extend(block)
                    raise ValueError("oversize signer output")
                finally:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    finally:
                        child.wait()
    except (OSError, subprocess.SubprocessError):
        raise ValueError("lease signer unavailable or refused") from None


def _decode(signature: str) -> bytes:
    if not isinstance(signature, str) or not 0 < len(signature) <= _LIMIT:
        raise ValueError("invalid lease signature")
    raw = base64.b64decode(signature, validate=True)
    if base64.b64encode(raw).decode("ascii") != signature:
        raise ValueError("invalid lease signature")
    return raw


@dataclass(frozen=True)
class _Hardware:
    key: Path
    public: bytes
    allowed: Path
    principal: str
    firmware: str
    binary: Path | None
    timeout: int

    @property
    def metadata(self):
        return {
            "backend": "fido2_ssh_keygen",
            "firmware": self.firmware,
            "principal": self.principal,
            "fingerprint": hashlib.sha256(self.public).hexdigest(),
        }

    def _check(self, raw):
        parsed = parse_signature(raw, expected_namespace=_NAMESPACE.encode("ascii"))
        if parsed.public_key != self.public:
            raise ValueError("unexpected lease signing key")

    def sign(self, payload):
        try:
            with tempfile.TemporaryDirectory() as directory:
                message = Path(directory) / "lease"
                message.touch(mode=0o600, exist_ok=False)
                message.write_bytes(payload)
                _run(
                    [
                        _keygen(self.binary),
                        "-Y",
                        "sign",
                        "-f",
                        _trusted(self.key, executable=False),
                        "-n",
                        _NAMESPACE,
                        str(message),
                    ],
                    b"",
                    timeout=self.timeout,
                )
                fd = os.open(
                    message.with_suffix(".sig"),
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                )
                with os.fdopen(fd, "rb") as signed:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise ValueError("invalid lease signature file")
                    raw = signed.read(_LIMIT + 1)
                    if len(raw) > _LIMIT:
                        raise ValueError("oversize lease signature")
        except OSError:
            raise ValueError("lease signature unavailable") from None
        self._check(raw)
        return base64.b64encode(raw).decode("ascii")

    def verify(self, payload, signature):
        try:
            raw = _decode(signature)
            self._check(raw)
            policy = ux.read_signers(self.allowed)
            ux.validate_signers(policy)
            with tempfile.TemporaryDirectory() as directory:
                allowed = Path(directory) / "allowed_signers"
                signed = Path(directory) / "lease.sig"
                for path, content in ((allowed, policy), (signed, raw)):
                    path.touch(mode=0o600, exist_ok=False)
                    path.write_bytes(content)
                _run(
                    [
                        _keygen(self.binary),
                        "-Y",
                        "verify",
                        "-f",
                        str(allowed),
                        "-I",
                        self.principal,
                        "-n",
                        _NAMESPACE,
                        "-s",
                        str(signed),
                    ],
                    payload,
                    timeout=self.timeout,
                )
            return True
        except (ValueError, OSError, ux.KeyUxError):
            return False


@dataclass(frozen=True)
class _External:
    helper: Path
    timeout: int

    @property
    def metadata(self):
        return {"backend": "external"}

    def _call(self, operation, payload, **fields):
        request = dict(
            namespace=_NAMESPACE,
            payload=base64.b64encode(payload).decode("ascii"),
            **fields,
        )
        return _run(
            [_trusted(self.helper), operation],
            json.dumps(request).encode("ascii"),
            timeout=self.timeout,
        )

    def sign(self, payload):
        signature = self._call("sign", payload).removesuffix(b"\n").decode("ascii")
        _decode(signature)
        return signature

    def verify(self, payload, signature):
        try:
            _decode(signature)
            return self._call("verify", payload, signature=signature) == b"OK\n"
        except ValueError:
            return False


def signer_from_config(config: dict) -> LeaseSigner:
    """Use only the broker's trusted [leases] table, never client-supplied data."""
    timeout = config.get("signer_timeout_seconds", 20)
    if type(timeout) is not int or not 1 <= timeout <= 600:
        raise ValueError("invalid signer timeout")
    if config.get("signer") == "external":
        helper = _path(config.get("helper"))
        _trusted(helper)
        return _External(helper, timeout)
    principal = config.get("principal")
    if (
        config.get("signer") != "fido2"
        or not isinstance(principal, str)
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}", principal)
    ):
        raise ValueError("invalid lease signer configuration")
    binary = _path(config["ssh_keygen"]) if "ssh_keygen" in config else None
    key = _path(config.get("key"))
    allowed = _path(config.get("allowed_signers"))
    _trusted(key, executable=False)
    try:
        ux.validate_signers(ux.read_signers(allowed))
        firmware = ux.select_backend(
            config.get("firmware"), prefer_ctap23=False
        ).firmware
        line = ux.read_signers(Path(str(key) + ".pub"))
        parts = line.split(maxsplit=2)
        if len(line.splitlines()) != 1 or len(parts) < 2:
            raise ValueError("invalid lease public key")
        public = ux.hardware_key_blob(parts[0], parts[1])
    except ux.KeyUxError:
        raise ValueError("invalid lease signer policy") from None
    return _Hardware(
        key, public, allowed, principal, firmware or "unknown", binary, timeout
    )
