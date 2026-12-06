"""Commands for the local approval acknowledgement record."""

import datetime as dt
import os
import sys

from . import approval, config
from .errors import FAILED_CLOSED, USAGE, ContractError, ShitError
from .privacy import repo_root_identity
from .project import Project

clock = lambda: dt.datetime.now(dt.UTC)
terminals = lambda: sys.stdin.isatty() and sys.stdout.isatty()
PHRASE = "I HAVE NO HARDWARE KEY"
WARNING = "no hardware-key gate exists yet; Tier B is weaker and does not prove a human approved."


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or args[0] not in {"status", "acknowledge-no-key", "revoke-no-key", "enable-key"}:
        print("approval: usage error", file=sys.stderr)
        return USAGE
    command = args[0]
    if command == "enable-key":
        print("hardware-key support is not available yet")
        return FAILED_CLOSED
    if command == "acknowledge-no-key" and not terminals():
        print("approval: stdin and stdout must both be terminals", file=sys.stderr)
        return USAGE
    project = None
    try:
        root, identity = repo_root_identity(None)
        project = Project.open(root, identity)
        now = clock()
        if command == "acknowledge-no-key":
            settings = config.read_in(project)
            days = (settings or config.DEFAULTS)["approval"]["no_key_ack_days"]
            print(approval.ACK_TEXT)
            try:
                phrase = input(f"Type {PHRASE}: ")
            except EOFError:
                phrase = ""
            if phrase != PHRASE:
                print("approval: acknowledgement refused", file=sys.stderr)
                return USAGE
            approval.record_acknowledgement(project._root, approval.ACK_TEXT, now, days, identity=(os.fstat(project._fd).st_dev, os.fstat(project._fd).st_ino))
        elif command == "revoke-no-key":
            approval.record_revocation(project._root, now, identity=(os.fstat(project._fd).st_dev, os.fstat(project._fd).st_ino))
        result = approval.current_tier(project._root, now, identity=(os.fstat(project._fd).st_dev, os.fstat(project._fd).st_ino))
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
