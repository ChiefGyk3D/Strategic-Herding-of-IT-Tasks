"""Standalone cryptographic check; this does not grant authorization."""

import base64
import binascii
import hashlib
import os
import pathlib
import shutil
import stat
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


def _identity(executable):
    path = shutil.which(executable, path="/usr/bin:/bin")
    if not path or not os.path.isabs(path):
        raise VerificationError("ssh-keygen-capability")
    path = os.path.realpath(path)
    current = pathlib.Path(path)
    try:
        for item in (current, *current.parents):
            info = item.stat()
            if info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
                raise VerificationError("ssh-keygen-capability")
        info = current.stat()
        if not stat.S_ISREG(info.st_mode):
            raise VerificationError("ssh-keygen-capability")
        return {
            "realpath": path,
            "st_dev": info.st_dev,
            "st_ino": info.st_ino,
            "sha256": hashlib.sha256(current.read_bytes()).hexdigest(),
        }
    except OSError:
        raise VerificationError("ssh-keygen-capability") from None


def _write_entry(fd, name, data):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
    handle = os.open(name, flags, 0o600, dir_fd=fd)
    with os.fdopen(handle, "wb") as stream:
        stream.write(data)


def _check(executable, directory, namespace, message, signature):
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    names = ("message", "signature", "allowed_signers")
    created = []
    try:
        info = os.fstat(directory_fd)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise VerificationError("ssh-keygen-capability")
        _write_entry(directory_fd, names[0], message)
        created.append(names[0])
        _write_entry(directory_fd, names[1], signature)
        created.append(names[1])
        _write_entry(directory_fd, names[2], b"")
        created.append(names[2])
        result = subprocess.run(
            [
                executable,
                "-Y",
                "check-novalidate",
                "-n",
                namespace,
                "-s",
                str(pathlib.Path(directory) / names[1]),
            ],
            input=message,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
            shell=False,
            env={"LC_ALL": "C"},
        )
        return result.returncode
    finally:
        for name in created:
            try:
                os.unlink(name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
        os.close(directory_fd)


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
    identity = _identity(executable)
    executable = identity["realpath"]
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
