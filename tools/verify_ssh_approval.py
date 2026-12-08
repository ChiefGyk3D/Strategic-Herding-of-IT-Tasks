"""Standalone cryptographic check; this does not grant authorization."""

import base64
import binascii
import pathlib
import shutil
import subprocess
import tempfile

_NAMESPACE = "shit-approval"
_MESSAGE = b"SHIT SSHSIG capability test v1\n"
_FIXTURE = pathlib.Path(__file__).with_name("approval-capability.sig")


class VerificationError(RuntimeError):
    """Fixed, non-sensitive verifier failure."""


def _flip(signature):
    lines = signature.splitlines()
    raw = bytearray(base64.b64decode(b"".join(lines[1:-1]), validate=True))
    raw[-1] ^= 1
    encoded = base64.b64encode(raw)
    return (
        b"-----BEGIN SSH SIGNATURE-----\n"
        + b"\n".join(encoded[i : i + 70] for i in range(0, len(encoded), 70))
        + b"\n-----END SSH SIGNATURE-----\n"
    )


def _check(executable, directory, namespace, message, signature):
    path = pathlib.Path(directory) / "signature"
    path.write_bytes(signature)
    result = subprocess.run(
        [executable, "-Y", "check-novalidate", "-n", namespace, "-s", str(path)],
        input=message,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
        check=False,
    )
    return result.returncode


def _key(signature):
    try:
        lines = signature.splitlines()
        if (
            lines[0] != b"-----BEGIN SSH SIGNATURE-----"
            or lines[-1] != b"-----END SSH SIGNATURE-----"
        ):
            return None
        raw = base64.b64decode(b"".join(lines[1:-1]), validate=True)
        if len(raw) < 14 or raw[:10] != b"SSHSIG\x00\x00\x00\x01":
            return None
        size = int.from_bytes(raw[10:14], "big")
        if not size or size > len(raw) - 14:
            return None
        return raw[14 : 14 + size]
    except (ValueError, IndexError, binascii.Error):
        return None


def verify_signature(
    public_key_blob, namespace, message, signature_blob, executable="ssh-keygen"
):
    """Verify an SSHSIG against the exact enrolled public-key blob."""
    executable = shutil.which(executable)
    if executable is None:
        raise VerificationError("ssh-keygen-capability")
    try:
        with tempfile.TemporaryDirectory() as directory:
            try:
                fixture = _FIXTURE.read_bytes()
                if (
                    _check(executable, directory, _NAMESPACE, _MESSAGE, fixture) != 0
                    or _check(
                        executable, directory, _NAMESPACE, _MESSAGE, _flip(fixture)
                    )
                    == 0
                ):
                    raise VerificationError("ssh-keygen-capability")
            except (
                OSError,
                subprocess.SubprocessError,
                ValueError,
                IndexError,
                binascii.Error,
            ):
                raise VerificationError("ssh-keygen-capability") from None
            if (
                not isinstance(message, bytes)
                or not isinstance(signature_blob, bytes)
                or not isinstance(public_key_blob, bytes)
                or not isinstance(namespace, str)
                or not namespace
                or namespace.startswith("-")
                or len(message) > 8192
                or len(signature_blob) > 16384
            ):
                return False
            if _key(signature_blob) != public_key_blob:
                return False
            try:
                return (
                    _check(executable, directory, namespace, message, signature_blob)
                    == 0
                )
            except subprocess.TimeoutExpired:
                raise VerificationError("ssh-keygen-timeout") from None
            except (OSError, subprocess.SubprocessError, ValueError):
                raise VerificationError("ssh-keygen-failed") from None
    except OSError:
        raise VerificationError("ssh-keygen-capability") from None
