"""Standalone cryptographic check; this does not grant authorization."""

import base64
import pathlib
import subprocess
import tempfile

from shit.gate_signature import SignatureError, parse_signature

_NAMESPACE = "shit-approval"
_MESSAGE = b"SHIT SSHSIG capability test v1\n"
_FIXTURE = pathlib.Path(__file__).with_name("approval-capability.sig")


def _check(executable, message, signature):
    try:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "signature"
            path.write_bytes(signature)
            result = subprocess.run(
                [
                    executable,
                    "-Y",
                    "check-novalidate",
                    "-n",
                    _NAMESPACE,
                    "-s",
                    str(path),
                ],
                input=message,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return None


def capability(executable="ssh-keygen"):
    """Prove this executable accepts and rejects a known SSHSIG."""
    try:
        signature = _FIXTURE.read_bytes()
        lines = signature.splitlines()
        raw = bytearray(base64.b64decode(b"".join(lines[1:-1]), validate=True))
        raw[-1] ^= 1
        encoded = base64.b64encode(raw)
        bad = (
            b"-----BEGIN SSH SIGNATURE-----\n"
            + b"\n".join(encoded[i : i + 70] for i in range(0, len(encoded), 70))
            + b"\n-----END SSH SIGNATURE-----\n"
        )
    except (OSError, ValueError, IndexError):
        return False
    return (
        _check(executable, _MESSAGE, signature) is True
        and _check(executable, _MESSAGE, bad) is False
    )


def verify_signature(message, signature, enrolled_key, executable="ssh-keygen"):
    """Check a parsed sk signature against exact enrolled key bytes; no authority implied."""
    if not isinstance(message, bytes) or len(message) > 8192:
        return False
    try:
        parsed = parse_signature(signature)
    except SignatureError:
        return False
    if parsed.public_key != enrolled_key or not capability(executable):
        return False
    return _check(executable, message, signature) is True
