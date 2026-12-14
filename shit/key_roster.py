"""Roster of enrolled approval keys: list, add, revoke, remove, lockout guard and health check.

The roster is one owner-only JSON file in a directory the operator chooses. It records only public
material (a security-key public key and its fingerprint), a label, an optional handle-file path and
dates. It holds no PIN, passphrase or private key. This module never launches a process: creating a
key and signing are done by the tools under tools/, and the approval verifier recomputes everything
from the signature itself. A roster line is a record of what was enrolled, not an authorization.

Every change takes the directory lock, writes a backup of the previous roster, replaces the roster
atomically, reads it back and compares it with what was meant to be written. A failed read-back
restores the previous bytes and reports a rollback. A roster that does not parse is never edited.
"""

import base64
import binascii
import dataclasses
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass

try:
    import fcntl
except ImportError:  # pragma: no cover - platforms without flock refuse to edit
    fcntl = None

ROSTER_NAME = "approval-keys.json"
BACKUP_SUFFIX = ".bak"
MAX_ROSTER_BYTES = 65536
MAX_KEYS = 64
MAX_LINE_BYTES = 2048
MAX_HANDLE = 512
SK_TYPES = ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
_FIELDS = ("label", "fingerprint", "public_key", "handle", "state", "enrolled", "revoked")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}", re.ASCII)
LOCK_WAIT_SECONDS = 2.0


class RosterError(Exception):
    """A fixed, content-free refusal; it never carries roster text."""


class LockoutError(RosterError):
    """The change would leave no active key and was not explicitly confirmed."""


class RollbackError(RosterError):
    """A change failed its read-back; the message says whether the old roster is back."""


@dataclass(frozen=True)
class Key:
    label: str
    fingerprint: str
    public_key: str
    handle: str
    state: str
    enrolled: str
    revoked: str


@dataclass(frozen=True)
class Roster:
    keys: tuple


@dataclass(frozen=True)
class Report:
    problems: tuple
    warnings: tuple
    notes: tuple

    @property
    def ok(self):
        return not self.problems


# --- public key parsing -------------------------------------------------------------------------


class _Reader:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def string(self):
        if len(self.data) - self.offset < 4:
            raise RosterError("invalid public key")
        size = int.from_bytes(self.data[self.offset : self.offset + 4], "big")
        self.offset += 4
        if size > len(self.data) - self.offset:
            raise RosterError("invalid public key")
        value = self.data[self.offset : self.offset + size]
        self.offset += size
        return value

    def end(self):
        if self.offset != len(self.data):
            raise RosterError("invalid public key")


# NIST P-256 (secp256r1) domain parameters: SEC 2 v2 section 2.4.2 and FIPS 186-4 D.1.2.3.
# The curve is y^2 = x^3 - 3x + b over GF(p).
_P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def _p256_point_ok(point):
    """True for a SEC1 uncompressed point (0x04, x, y) with x and y below p that lies on P-256."""
    if len(point) != 65 or point[0] != 4:
        return False
    x = int.from_bytes(point[1:33], "big")
    y = int.from_bytes(point[33:], "big")
    if x >= _P256_P or y >= _P256_P:
        return False
    return (y * y - (x * x * x - 3 * x + _P256_B)) % _P256_P == 0


def _blob_type(encoded):
    """Validate a base64 security-key public key blob and return its key type."""
    if type(encoded) is not str or not 0 < len(encoded) <= MAX_LINE_BYTES or not encoded.isascii():
        raise RosterError("invalid public key")
    try:
        blob = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise RosterError("invalid public key") from None
    if base64.b64encode(blob).decode("ascii") != encoded:
        raise RosterError("invalid public key")
    reader = _Reader(blob)
    try:
        key_type = reader.string().decode("ascii")
    except UnicodeDecodeError:
        raise RosterError("invalid public key") from None
    if key_type == SK_TYPES[0]:
        if len(reader.string()) != 32:
            raise RosterError("invalid public key")
    elif key_type == SK_TYPES[1]:
        if reader.string() != b"nistp256" or not _p256_point_ok(reader.string()):
            raise RosterError("invalid public key")
    else:
        raise RosterError("only security-key types are accepted")
    if not 0 < len(reader.string()) <= 256:
        raise RosterError("invalid public key")
    reader.end()
    return key_type


def fingerprint(encoded):
    """OpenSSH SHA256 fingerprint of a base64 public key blob."""
    _blob_type(encoded)
    digest = hashlib.sha256(base64.b64decode(encoded)).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def parse_public_key_line(line):
    """Return the base64 blob of an `sk-...` public key line; the comment is ignored."""
    if type(line) is not str or not 0 < len(line) <= MAX_LINE_BYTES or not line.isascii():
        raise RosterError("invalid public key")
    if not line.isprintable():
        raise RosterError("invalid public key")
    parts = line.split()
    if len(parts) < 2 or _blob_type(parts[1]) != parts[0]:
        raise RosterError("invalid public key")
    return parts[1]


# --- validation and serialization ---------------------------------------------------------------


def _date_ok(value):
    if type(value) is not str or _DATE.fullmatch(value) is None:
        return False
    try:
        dt.date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _handle_ok(value):
    return (
        type(value) is str
        and len(value) <= MAX_HANDLE
        and (value == "" or (value.isprintable() and not value.startswith("-")))
    )


def _validate_key(item):
    if type(item) is not dict or set(item) != set(_FIELDS):
        raise RosterError("invalid roster")
    if any(type(item[name]) is not str for name in _FIELDS):
        raise RosterError("invalid roster")
    if _LABEL.fullmatch(item["label"]) is None or _FINGERPRINT.fullmatch(item["fingerprint"]) is None:
        raise RosterError("invalid roster")
    if fingerprint(item["public_key"]) != item["fingerprint"]:
        raise RosterError("invalid roster")
    if not _handle_ok(item["handle"]) or not _date_ok(item["enrolled"]):
        raise RosterError("invalid roster")
    state, revoked = item["state"], item["revoked"]
    if state == "active":
        if revoked != "":
            raise RosterError("invalid roster")
    elif state == "revoked":
        if not _date_ok(revoked):
            raise RosterError("invalid roster")
    else:
        raise RosterError("invalid roster")
    return Key(*(item[name] for name in _FIELDS))


def _pairs(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate")
        result[name] = value
    return result


def _reject_constant(_name):
    raise ValueError("constant")


def _parse(raw):
    if type(raw) is not bytes or len(raw) > MAX_ROSTER_BYTES:
        raise RosterError("invalid roster")
    try:
        text = raw.decode("utf-8")
        data = json.loads(text, object_pairs_hook=_pairs, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise RosterError("invalid roster") from None
    if type(data) is not dict or set(data) != {"version", "keys"}:
        raise RosterError("invalid roster")
    if type(data["version"]) is not int or data["version"] != 1:
        raise RosterError("invalid roster")
    items = data["keys"]
    if type(items) is not list or len(items) > MAX_KEYS:
        raise RosterError("invalid roster")
    keys = tuple(_validate_key(item) for item in items)
    if len({k.label.casefold() for k in keys}) != len(keys) or len({k.fingerprint for k in keys}) != len(keys):
        raise RosterError("invalid roster")
    return Roster(keys)


def _serialize(roster):
    body = {"version": 1, "keys": [dataclasses.asdict(key) for key in roster.keys]}
    return (json.dumps(body, indent=2, ensure_ascii=True) + "\n").encode("ascii")


# --- files --------------------------------------------------------------------------------------


def _open_dir(directory):
    if getattr(os, "O_NOFOLLOW", None) is None or getattr(os, "getuid", None) is None:
        raise RosterError("unsupported platform")
    try:
        path = os.fspath(directory)
    except TypeError:
        raise RosterError("invalid directory") from None
    if type(path) is not str or not path:
        raise RosterError("invalid directory")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise RosterError("directory unavailable") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RosterError("directory is not owner-only")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_file(dirfd, name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dirfd)
    except FileNotFoundError:
        raise RosterError("roster is missing") from None
    except OSError:
        raise RosterError("roster unavailable") from None
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or info.st_size > MAX_ROSTER_BYTES
        ):
            raise RosterError("roster file is unsafe")
        try:
            raw = os.read(fd, MAX_ROSTER_BYTES + 1)
        except OSError:
            raise RosterError("roster unavailable") from None
        if len(raw) > MAX_ROSTER_BYTES:
            raise RosterError("roster file is unsafe")
        return raw
    finally:
        os.close(fd)


def _write_atomic(dirfd, name, data):
    temp = f"{name}.tmp-{secrets.token_hex(8)}"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dirfd)
    try:
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(temp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
    except BaseException:
        try:
            os.unlink(temp, dir_fd=dirfd)
        except OSError:
            pass
        raise
    os.fsync(dirfd)


def _lock(dirfd):
    if fcntl is None:
        raise RosterError("unsupported platform")
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(dirfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise RosterError("roster is busy") from None
            time.sleep(0.01)
        except OSError:
            raise RosterError("roster is busy") from None


def load(directory):
    """Read and fully validate the roster; any problem is a RosterError."""
    dirfd = _open_dir(directory)
    try:
        return _parse(_read_file(dirfd, ROSTER_NAME))
    finally:
        os.close(dirfd)


def _restore(dirfd, original):
    try:
        if original is None:
            try:
                os.unlink(ROSTER_NAME, dir_fd=dirfd)
            except FileNotFoundError:
                pass
            try:
                os.stat(ROSTER_NAME, dir_fd=dirfd, follow_symlinks=False)
            except FileNotFoundError:
                return True
            return False
        _write_atomic(dirfd, ROSTER_NAME, original)
        return _read_file(dirfd, ROSTER_NAME) == original
    except (OSError, RosterError):
        return False


def _mutate(directory, change, *, create=False):
    """Apply `change(roster) -> roster` under the lock with backup, read-back and rollback."""
    dirfd = _open_dir(directory)
    try:
        _lock(dirfd)
        try:
            original = _read_file(dirfd, ROSTER_NAME)
            current = _parse(original)
        except RosterError as exc:
            if not create or str(exc) != "roster is missing":
                raise
            original, current = None, Roster(())
        wanted = change(current)
        data = _serialize(wanted)
        if original is not None:
            _write_atomic(dirfd, ROSTER_NAME + BACKUP_SUFFIX, original)
        try:
            _write_atomic(dirfd, ROSTER_NAME, data)
            if _parse(_read_file(dirfd, ROSTER_NAME)) != wanted:
                raise RosterError("read-back mismatch")
        except (OSError, RosterError):
            if _restore(dirfd, original):
                raise RollbackError("change failed read-back; the previous roster was restored") from None
            raise RollbackError(
                "change failed read-back and the previous roster was not restored; "
                f"restore it from {ROSTER_NAME}{BACKUP_SUFFIX}"
            ) from None
        return wanted
    finally:
        os.close(dirfd)


# --- operations ---------------------------------------------------------------------------------


def active_keys(roster):
    return tuple(key for key in roster.keys if key.state == "active")


def _find(roster, label):
    if type(label) is not str:
        raise RosterError("no such key")
    for key in roster.keys:
        if key.label.casefold() == label.casefold():
            return key
    raise RosterError("no such key")


def add(directory, label, public_key_line, *, today, handle=""):
    """Enroll a security key under a unique label; never overwrites an existing key."""
    if type(label) is not str or _LABEL.fullmatch(label) is None:
        raise RosterError("invalid label")
    if not _handle_ok(handle):
        raise RosterError("invalid handle")
    if type(today) is not dt.date:
        raise RosterError("invalid date")
    encoded = parse_public_key_line(public_key_line)
    key = Key(label, fingerprint(encoded), encoded, handle, "active", today.isoformat(), "")

    def change(roster):
        if len(roster.keys) >= MAX_KEYS:
            raise RosterError("roster is full")
        if any(k.label.casefold() == label.casefold() for k in roster.keys):
            raise RosterError("label already enrolled")
        if any(k.fingerprint == key.fingerprint for k in roster.keys):
            raise RosterError("key already enrolled")
        return Roster(roster.keys + (key,))

    _mutate(directory, change, create=True)
    return key


def revoke(directory, label, *, today, confirm_lockout=False):
    """Mark a key revoked. Revoking the last active key needs confirm_lockout=True."""
    if type(today) is not dt.date:
        raise RosterError("invalid date")

    def change(roster):
        target = _find(roster, label)
        if target.state != "active":
            raise RosterError("key is already revoked")
        if len(active_keys(roster)) == 1 and confirm_lockout is not True:
            raise LockoutError(
                "refused: this is the last active key; revoking it leaves no key able to approve, "
                "so every gated approval will refuse until a new key is enrolled. "
                "Confirm explicitly to proceed."
            )
        revoked = dataclasses.replace(target, state="revoked", revoked=today.isoformat())
        return Roster(tuple(revoked if k is target else k for k in roster.keys))

    _mutate(directory, change)


def remove(directory, label):
    """Delete a revoked key's line; an active key must be revoked first."""

    def change(roster):
        target = _find(roster, label)
        if target.state != "revoked":
            raise RosterError("revoke the key before removing it")
        return Roster(tuple(k for k in roster.keys if k is not target))

    _mutate(directory, change)


def _present(probe, path):
    try:
        return probe(path) is True
    except Exception:  # noqa: BLE001 - a broken probe means unavailable, never available
        return False


def candidates(roster, handle_exists):
    """Active keys whose handle file is present, in roster order; keys are interchangeable."""
    return tuple(
        key for key in active_keys(roster) if key.handle and _present(handle_exists, key.handle)
    )


def check(directory, handle_exists):
    """Read-only health report: never writes, locks or prints secrets or handle paths."""
    problems, warnings, notes = [], [], []
    try:
        roster = load(directory)
    except RosterError as exc:
        return Report((f"roster: {exc}",), (), ())
    active = active_keys(roster)
    if not active:
        problems.append("no active key is enrolled; approvals will refuse")
    elif len(active) == 1:
        warnings.append("only one active key is enrolled; enroll a second key before one is lost")
    for key in active:
        if not key.handle:
            notes.append(f"key {key.label}: no handle file recorded, so it cannot be tried automatically")
        elif not _present(handle_exists, key.handle):
            problems.append(f"key {key.label}: its recorded handle file is not present")
    revoked = len(roster.keys) - len(active)
    notes.append(f"{len(active)} active, {revoked} revoked")
    return Report(tuple(problems), tuple(warnings), tuple(notes))
