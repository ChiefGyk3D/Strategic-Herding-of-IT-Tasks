"""Operator-supplied OpenSSH verifier for shit.mem signed reads."""

import base64
import fcntl
import os
import re
import stat
import subprocess
from contextlib import contextmanager
from pathlib import Path

_KEYGEN = Path("/usr/bin/ssh-keygen")
_HARDWARE = {"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}
_DIRECT = _HARDWARE | {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
}
_OPTION = r'(?:namespaces|valid-after|valid-before)="[a-zA-Z0-9_.,*+-]+"'
_OPTIONS = re.compile(rf"{_OPTION}(?:,{_OPTION})*")


def _valid_signers(raw, hardware):
    # Parse only a strict subset of allowed_signers. Never search the comment
    # for a key type or accept a CA that could certify a software key.
    if b"\0" in raw:
        return False
    found = False
    for line in raw.decode().split("\n"):
        line = line.removesuffix("\r").strip(" \t")
        if not line or line.startswith("#"):
            continue
        fields = re.split(r"[ \t]+", line, maxsplit=4)
        if len(fields) < 3 or any(
            not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", principal)
            or principal in _DIRECT
            or principal == "cert-authority"
            for principal in fields[0].split(",")
        ):
            return False
        index = 2 if _OPTIONS.fullmatch(fields[1]) else 1
        if len(fields) <= index + 1 or fields[index] not in (
            _HARDWARE if hardware else _DIRECT
        ):
            return False
        if not base64.b64decode(fields[index + 1], validate=True):
            return False
        found = True
    return found


@contextmanager
def _sealed(data):
    fd = os.memfd_create("checkpoint", os.MFD_ALLOW_SEALING)
    try:
        if os.write(fd, data) != len(data):
            raise OSError("short write")
        fcntl.fcntl(
            fd,
            fcntl.F_ADD_SEALS,
            fcntl.F_SEAL_WRITE
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_SEAL,
        )
        yield fd
    finally:
        os.close(fd)


def verify_signature(data, signature, signers, zone, require_hardware_key):
    """Verify the exact checkpoint bytes with a direct key enrolled for this zone."""
    try:
        if not _valid_signers(signers, require_hardware_key):
            return False
        # The system root may have an unmapped UID in a user namespace.
        owner = Path("/").stat().st_uid
        for path in (*_KEYGEN.parents, _KEYGEN):
            info = path.lstat()
            if (
                info.st_uid != owner
                or info.st_mode & 0o022
                or stat.S_ISLNK(info.st_mode)
            ):
                return False
        if not stat.S_ISREG(info.st_mode) or info.st_mode & (
            stat.S_ISUID | stat.S_ISGID
        ):
            return False
        with _sealed(signers) as keys, _sealed(signature) as sig:
            result = subprocess.run(
                [
                    str(_KEYGEN),
                    "-Y",
                    "verify",
                    "-n",
                    "shit-mem",
                    "-I",
                    zone,
                    "-f",
                    f"/proc/self/fd/{keys}",
                    "-s",
                    f"/proc/self/fd/{sig}",
                ],
                input=data,
                check=False,
                pass_fds=(keys, sig),
                timeout=10,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={"SSH_ASKPASS_REQUIRE": "never"},
            )
            return result.returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
