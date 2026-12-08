"""Standalone cryptographic check; this does not grant authorization."""

import base64
import binascii
import hashlib
import os
import pathlib
import stat
import subprocess
from dataclasses import dataclass

try:
    import fcntl
except ImportError:
    fcntl = None

_NAMESPACE = "shit-approval"
_MESSAGE = b"SHIT SSHSIG capability test v1\n"
CANDIDATE_PATHS = ("/usr/bin/ssh-keygen", "/bin/ssh-keygen")
TRUSTED_UIDS = (0,)
_TRUSTED_ROOTS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
_after_inspect = None
_after_signature_handoff = None
_FIXTURE = pathlib.Path(__file__).with_name("approval-capability.sig")


class VerificationError(RuntimeError):
    """Fixed, non-sensitive verifier failure."""


@dataclass(frozen=True)
class VerificationResult:
    verified: bool
    identity: dict

    def __bool__(self):
        return self.verified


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


def _identity():
    """Open and identify a trusted executable; the caller owns the descriptor."""
    fd = None
    try:
        candidate = next((p for p in CANDIDATE_PATHS if os.path.exists(p)), None)
        if candidate is None:
            raise VerificationError("ssh-keygen-capability")
        candidate_path = pathlib.Path(os.path.abspath(candidate))
        if any(
            stat.S_ISLNK(os.lstat(item).st_mode)
            for item in (candidate_path, *candidate_path.parents)
        ):
            raise VerificationError("ssh-keygen-capability")
        path = os.path.realpath(candidate)
        if not any(os.path.commonpath((path, root)) == root for root in _TRUSTED_ROOTS):
            raise VerificationError("ssh-keygen-capability")
        current = pathlib.Path(path)
        for item in (current, *current.parents):
            info = os.lstat(item)
            if (
                stat.S_ISLNK(info.st_mode)
                or info.st_uid not in TRUSTED_UIDS
                or info.st_mode & 0o022
            ):
                raise VerificationError("ssh-keygen-capability")
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            raise VerificationError("ssh-keygen-capability")
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        opened = os.fstat(fd)
        if (
            (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
            or opened.st_uid not in TRUSTED_UIDS
            or opened.st_mode & 0o022
            or not stat.S_ISREG(opened.st_mode)
        ):
            raise VerificationError("ssh-keygen-capability")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            digest.update(chunk)
        os.lseek(fd, 0, os.SEEK_SET)
        if not os.path.isdir("/proc/self/fd"):
            raise VerificationError("no-sealed-input")
        result = {
            "realpath": path,
            "st_dev": opened.st_dev,
            "st_ino": opened.st_ino,
            "sha256": digest.hexdigest(),
            "uid": opened.st_uid,
            "mode": stat.S_IMODE(opened.st_mode),
        }
        return fd, result
    except (OSError, ValueError):
        if fd is not None:
            os.close(fd)
        raise VerificationError("ssh-keygen-capability") from None
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise


def _check(executable, directory, namespace, message, signature):
    del directory
    fd = None
    seals = 0x0008 | 0x0002 | 0x0004 | 0x0001
    try:
        try:
            if not os.path.isdir("/proc/self/fd"):
                raise OSError
            fd = os.memfd_create("sig", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            view = memoryview(signature)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError
                view = view[written:]
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals != seals:
                raise OSError
            content = os.pread(fd, len(signature) + 1, 0)
            if hashlib.sha256(content).digest() != hashlib.sha256(signature).digest():
                raise OSError
        except (AttributeError, OSError, ValueError):
            raise VerificationError("no-sealed-input") from None
        if _after_signature_handoff is not None:
            _after_signature_handoff(fd)
        result = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "check-novalidate",
                "-n",
                namespace,
                "-s",
                f"/proc/self/fd/{fd}",
            ],
            executable=f"/proc/self/fd/{executable}",
            pass_fds=(executable, fd),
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
        if fd is not None:
            os.close(fd)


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


def verify_signature(public_key_blob, namespace, message, signature_blob) -> bool:
    """Return a plain boolean for the approval verification seam."""
    return verify_signature_detailed(
        public_key_blob, namespace, message, signature_blob
    ).verified


def verify_signature_detailed(public_key_blob, namespace, message, signature_blob):
    """Verify an SSHSIG and return its executable identity and outcome."""
    executable, identity = _identity()
    try:
        if _after_inspect is not None:
            _after_inspect()
        directory = None
        try:
            fixture = _FIXTURE.read_bytes()
            positive = _check(executable, directory, _NAMESPACE, _MESSAGE, fixture)
            negative = _check(
                executable, directory, _NAMESPACE, _MESSAGE, _flip(fixture)
            )
            if positive != 0 or negative == 0:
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
            return VerificationResult(False, identity)
        if _key(signature_blob) != public_key_blob:
            return VerificationResult(False, identity)
        try:
            return VerificationResult(
                _check(executable, directory, namespace, message, signature_blob) == 0,
                identity,
            )
        except subprocess.TimeoutExpired:
            raise VerificationError("ssh-keygen-timeout") from None
        except (OSError, subprocess.SubprocessError, ValueError):
            raise VerificationError("ssh-keygen-failed") from None
    except OSError:
        raise VerificationError("ssh-keygen-capability") from None
    finally:
        os.close(executable)


def _read_bounded(path, limit):
    """Read a bounded regular file without following a final symlink."""
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise VerificationError("bad-input-file")
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                return bytes(data)
            data.extend(chunk)
        raise VerificationError("bad-input-file")
    except OSError:
        raise VerificationError("bad-input-file") from None
    finally:
        if fd is not None:
            os.close(fd)


def inspect_signature(public_path, message_path, signature_path):
    """Print limited diagnostic facts; this does not authorize an action."""
    import sys

    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
    from shit.gate_signature import SignatureError, _Reader

    try:
        public = _read_bounded(public_path, 16384).split()
        message = _read_bounded(message_path, 8192)
        armored = _read_bounded(signature_path, 16384)
        if len(public) < 2 or len(armored) > 16384 or len(message) > 8192:
            raise ValueError
        key = base64.b64decode(public[1], validate=True)
        lines = armored.splitlines()
        if (
            lines[0] != b"-----BEGIN SSH SIGNATURE-----"
            or lines[-1] != b"-----END SSH SIGNATURE-----"
        ):
            raise ValueError
        reader = _Reader(base64.b64decode(b"".join(lines[1:-1]), validate=True))
        if (
            reader.take(6) != b"SSHSIG"
            or reader.integer() != 1
            or reader.string() != key
        ):
            raise ValueError
        if reader.string() != b"shit-approval" or reader.string() != b"":
            raise ValueError
        if reader.string() not in (b"sha256", b"sha512"):
            raise ValueError
        sig = _Reader(reader.string())
        reader.end()
        keyreader = _Reader(key)
        kind = keyreader.string()
        if kind != b"sk-ssh-ed25519@openssh.com" or public[0] != kind:
            raise ValueError
        if len(keyreader.string()) != 32 or not keyreader.string():
            raise ValueError
        keyreader.end()
        if sig.string() != kind or not sig.string():
            raise ValueError
        flags = sig.take(1)[0]
        sig.integer()
        sig.end()
        verified = verify_signature_detailed(key, "shit-approval", message, armored)
        return f"key={kind.decode('ascii')} touch={'yes' if flags & 1 else 'no'} flags=0x{flags:02x} counter=present verified={'yes' if verified else 'no'} sha256={verified.identity['sha256']} inode={verified.identity['st_ino']}"
    except (
        OSError,
        ValueError,
        IndexError,
        binascii.Error,
        SignatureError,
        VerificationError,
    ):
        raise VerificationError("inspection failed") from None


if __name__ == "__main__":
    import sys

    try:
        if (
            len(sys.argv) != 5
            or sys.argv[1] != "inspect"
            or any(arg.startswith("--") for arg in sys.argv[2:])
        ):
            print(
                "usage: verify_ssh_approval.py inspect PUBLIC MESSAGE SIGNATURE",
                file=sys.stderr,
            )
            sys.exit(2)
        print(inspect_signature(*sys.argv[2:]))
    except VerificationError:
        print("inspection failed", file=sys.stderr)
        sys.exit(1)
