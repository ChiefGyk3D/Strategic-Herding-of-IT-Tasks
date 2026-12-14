#!/usr/bin/env python3
"""Manage the enrolled approval keys: list, add, revoke, remove and doctor.

Usage:
  approval_keys.py list    [--dir DIR]
  approval_keys.py add     LABEL --pubkey FILE [--handle PATH] [--dir DIR]
  approval_keys.py revoke  LABEL [--confirm-lockout] [--dir DIR]
  approval_keys.py remove  LABEL [--dir DIR]
  approval_keys.py doctor  [--dir DIR]

DIR is the roster directory (owner-only); without --dir it comes from SHIT_APPROVAL_KEYS_DIR and
there is no default. `add` records a public key; create the key itself first with your own
`ssh-keygen -t ed25519-sk -O verify-required -f HANDLE` (or ecdsa-sk) and pass HANDLE.pub as FILE.
Revoking the last active key needs --confirm-lockout and a typed phrase on a terminal.

Keys are interchangeable: `sign_with_any` tries each active key whose handle file is present, in
roster order, and the user never names one. A cancel stops the whole attempt.

This tool launches no process itself; the roster logic is shit/key_roster.py.
"""

import datetime as dt
import importlib.util
import os
import stat
import sys
from pathlib import Path

_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from shit import key_roster
from shit.errors import FAILED_CLOSED, USAGE

DIR_ENV = "SHIT_APPROVAL_KEYS_DIR"
CONFIRM_PHRASE = "I ACCEPT LOSING APPROVAL"
_RESULTS = ("signed", "unavailable", "cancelled")
_COMMANDS = {
    "list": ((), ("--dir",), ()),
    "doctor": ((), ("--dir",), ()),
    "add": (("LABEL",), ("--pubkey", "--handle", "--dir"), ()),
    "revoke": (("LABEL",), ("--dir",), ("--confirm-lockout",)),
    "remove": (("LABEL",), ("--dir",), ()),
}


def _parse(argv):
    """Strict argument parsing: each option once, values never look like options."""
    if not argv or argv[0] not in _COMMANDS:
        raise ValueError
    positional, valued, flags = _COMMANDS[argv[0]]
    values, seen, rest, index = [], {}, argv[1:], 0
    while index < len(rest):
        arg = rest[index]
        if arg in valued:
            if arg in seen or index + 1 >= len(rest) or rest[index + 1].startswith("--"):
                raise ValueError
            seen[arg] = rest[index + 1]
            index += 2
        elif arg in flags:
            if arg in seen:
                raise ValueError
            seen[arg] = True
            index += 1
        elif arg.startswith("-"):
            raise ValueError
        else:
            values.append(arg)
            index += 1
    if len(values) != len(positional) or (argv[0] == "add" and "--pubkey" not in seen):
        raise ValueError
    return argv[0], values, seen


def _read_public_key(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except (OSError, ValueError, TypeError):
        raise key_roster.RosterError("public key file unusable") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > key_roster.MAX_LINE_BYTES:
            raise key_roster.RosterError("public key file unusable")
        data = os.read(fd, key_roster.MAX_LINE_BYTES + 1)
    except OSError:
        raise key_roster.RosterError("public key file unusable") from None
    finally:
        os.close(fd)
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError:
        raise key_roster.RosterError("public key file unusable") from None
    if len(lines) != 1:
        raise key_roster.RosterError("public key file unusable")
    return lines[0]


HELPER = Path(__file__).resolve().parent / "approval_askpass.py"
HELPER_PROBLEM = "the askpass helper is missing or not a trusted file"


def _safe_to_import(path):
    """Check the file and its directory BEFORE any import: regular, owned by root or this user, not
    group or other writable, executable. Importing runs the file's code, so this must come first."""
    try:
        path = Path(path).absolute()
        uid = os.getuid()
        info, parent = os.lstat(path), os.lstat(path.parent)
        return (
            stat.S_ISREG(info.st_mode)
            and info.st_uid in (0, uid)
            and not info.st_mode & 0o022
            and stat.S_ISDIR(parent.st_mode)
            and parent.st_uid in (0, uid)
            and not parent.st_mode & 0o022
            and os.access(path, os.X_OK)
        )
    except (OSError, AttributeError, ValueError, TypeError):
        return False


def _helper_is_trusted(path):
    """True only if the helper passed the file checks, imported cleanly and its own check agrees."""
    if not _safe_to_import(path):
        return False
    try:
        spec = importlib.util.spec_from_file_location("approval_askpass", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.trusted_helper(path) is not None
    except (Exception, SystemExit):  # noqa: BLE001 - a broken helper is a doctor problem, never a traceback
        return False


def _attempt(attempt, key):
    try:
        return attempt(key)
    except Exception:  # noqa: BLE001 - a broken device must not block the other keys
        return "unavailable"


def try_keys(keys, attempt):
    """Try each key until one signs. `attempt(key)` returns signed, unavailable or cancelled.

    A cancel or an unknown answer stops everything, so a person who cancels is never asked again.
    An attempt that raises counts as that key being unavailable. No key signing is a failure.
    """
    for key in keys:
        result = _attempt(attempt, key)
        if result == "signed":
            return key
        if result != "unavailable":
            return None
    return None


def sign_with_any(directory, handle_exists, attempt):
    """Load the roster and try every active key that is available; an unreadable roster raises."""
    return try_keys(key_roster.candidates(key_roster.load(directory), handle_exists), attempt)


def _confirm_lockout(label, tty, ask, err):
    if tty is not True:
        err.write("approval-keys: a terminal is needed to confirm losing the last key\n")
        return False
    answer = ask(
        f"Revoking {label} leaves no active key: every gated approval refuses until a new key is "
        f"enrolled. Type {CONFIRM_PHRASE} to continue: "
    )
    return answer == CONFIRM_PHRASE


def main(argv, environ, tty, ask, today, out, err, handle_exists, helper=None):
    try:
        command, values, opts = _parse(list(argv))
    except ValueError:
        err.write("approval-keys: usage error (see the module docstring)\n")
        return USAGE
    directory = opts.get("--dir") or environ.get(DIR_ENV)
    if not directory:
        err.write(f"approval-keys: give --dir or set {DIR_ENV}; there is no default\n")
        return USAGE
    try:
        if command == "list":
            for key in key_roster.load(directory).keys:
                handle = "none" if not key.handle else ("present" if _safe(handle_exists, key.handle) else "missing")
                dates = f"enrolled {key.enrolled}" + (f" revoked {key.revoked}" if key.revoked else "")
                out.write(f"{key.label}  {key.fingerprint}  {key.state}  {dates}  handle {handle}\n")
        elif command == "add":
            key = key_roster.add(
                directory, values[0], _read_public_key(opts["--pubkey"]), today=today, handle=opts.get("--handle", "")
            )
            out.write(f"enrolled {key.label} {key.fingerprint} (read back and verified)\n")
        elif command == "revoke":
            try:
                key_roster.revoke(directory, values[0], today=today)
            except key_roster.LockoutError as exc:
                err.write(f"approval-keys: {exc}\n")
                if opts.get("--confirm-lockout") is not True or not _confirm_lockout(values[0], tty, ask, err):
                    return FAILED_CLOSED
                key_roster.revoke(directory, values[0], today=today, confirm_lockout=True)
            out.write(f"revoked {values[0]} (read back and verified)\n")
        elif command == "remove":
            key_roster.remove(directory, values[0])
            out.write(f"removed {values[0]} (backup kept, read back and verified)\n")
        else:
            report = key_roster.check(directory, handle_exists)
            problems = list(report.problems)
            if not _helper_is_trusted(HELPER if helper is None else helper):
                problems.append(HELPER_PROBLEM)
            for text in problems:
                out.write(f"problem: {text}\n")
            for text in report.warnings:
                out.write(f"warning: {text}\n")
            for text in report.notes:
                out.write(f"note: {text}\n")
            out.write("not ok\n" if problems else "ok\n")
            return FAILED_CLOSED if problems else 0
    except key_roster.RosterError as exc:
        err.write(f"approval-keys: {exc}\n")
        return FAILED_CLOSED
    return 0


def _safe(probe, path):
    try:
        return probe(path) is True
    except Exception:  # noqa: BLE001
        return False


def run():
    return main(
        sys.argv[1:], os.environ, sys.stdin.isatty() and sys.stdout.isatty(), input, dt.datetime.now().astimezone().date(),
        sys.stdout, sys.stderr, os.path.isfile,
    )


if __name__ == "__main__":
    sys.exit(run())
