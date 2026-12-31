"""Commands for the local approval acknowledgement record."""

import datetime as dt
import json
import os
import select
import sys
import time

from . import approval, config, gate_preflight
from .errors import FAILED_CLOSED, USAGE, ContractError, ShitError
from .privacy import repo_root_identity
from .project import Project

try:
    import termios
except ImportError:
    termios = None


def clock():
    return dt.datetime.now(dt.UTC)


def terminals():
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, OSError, ValueError):
        return False


def _deny(handoff):
    print(json.dumps(handoff), file=sys.stderr)
    return USAGE


def _read_phrase(timeout):
    """Bound the entire line, even on a terminal delivering one byte at a time."""
    if termios is None:
        return False
    print(approval.ACK_TEXT)
    print(f"Type {PHRASE}: ", end="", flush=True)
    deadline = time.monotonic() + timeout
    fd = sys.stdin.fileno()
    blocking = os.get_blocking(fd)
    expected = (PHRASE + "\n").encode("ascii")
    data = bytearray()
    os.set_blocking(fd, False)
    try:
        while len(data) < len(expected):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise TimeoutError
            try:
                chunk = os.read(fd, len(expected) - len(data))
            except BlockingIOError:
                continue
            if time.monotonic() >= deadline:
                raise TimeoutError
            if not chunk:
                return False
            data.extend(chunk)
            if b"\n" in chunk:
                return data == expected
        return False
    finally:
        os.set_blocking(fd, blocking)
        # Do not leave a partial or overlong line queued for the shell.
        if b"\n" not in data and sys.stdin.isatty():
            termios.tcflush(fd, termios.TCIFLUSH)


PHRASE = "I HAVE NO HARDWARE KEY"
WARNING = "no hardware-key gate exists yet; Tier B is weaker and does not prove a human approved."


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or args[0] not in {
        "status",
        "acknowledge-no-key",
        "revoke-no-key",
        "enable-key",
    }:
        print("approval: usage error", file=sys.stderr)
        return USAGE
    command = args[0]
    if command == "enable-key":
        print("hardware-key support is not available yet")
        return FAILED_CLOSED
    if command == "acknowledge-no-key":
        handler = _read_phrase if termios is not None else None
        denial = gate_preflight.prompt_handoff(
            non_interactive=os.environ.get("SHIT_NON_INTERACTIVE") == "1",
            terminal=terminals(),
            handler=handler,
        )
        if denial:
            return _deny(denial)
    project = None
    try:
        root, identity = repo_root_identity(None)
        project = Project.open(root, identity)
        now = clock()
        if command == "acknowledge-no-key":
            settings = (config.read_in(project) or config.DEFAULTS)["approval"]
            denial = gate_preflight.prompt_handoff(
                non_interactive=settings["non_interactive"],
                terminal=terminals(),
                handler=handler,
            )
            if denial:
                return _deny(denial)
            try:
                accepted = handler(settings["prompt_timeout_seconds"])
            except TimeoutError:
                return _deny(gate_preflight.handoff("timeout"))
            except (OSError, ValueError, termios.error, KeyboardInterrupt):
                accepted = False
            if accepted is not True:
                return _deny(gate_preflight.handoff("refused"))
            days = settings["no_key_ack_days"]
            approval.record_acknowledgement(
                project._root,
                approval.ACK_TEXT,
                now,
                days,
                identity=(os.fstat(project._fd).st_dev, os.fstat(project._fd).st_ino),
            )
        elif command == "revoke-no-key":
            approval.record_revocation(
                project._root,
                now,
                identity=(os.fstat(project._fd).st_dev, os.fstat(project._fd).st_ino),
            )
        result = approval.current_tier(
            project._root,
            now,
            identity=(os.fstat(project._fd).st_dev, os.fstat(project._fd).st_ino),
        )
        print(approval.status_line(result))
        if command == "status":
            if result.reason not in ("none", "absent"):
                detail = ": " + ", ".join(result.problems) if result.problems else ""
                print("approval: " + result.reason + detail)
            print(WARNING)
        return 0
    except approval.ApprovalError as exc:
        print("approval: " + str(exc), file=sys.stderr)
        return FAILED_CLOSED
    except (ShitError, ContractError) as exc:
        print("approval: " + str(exc), file=sys.stderr)
        return exc.code
    finally:
        if project is not None:
            project.close()
