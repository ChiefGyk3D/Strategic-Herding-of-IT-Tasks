"""The unified `shit` command: one entry point that dispatches to the existing command modules.

    shit [--help | --version]
    shit COMMAND [ARGUMENTS...]

Each command runs the module that already implements it, with the remaining arguments, and the exit
code of that module is returned unchanged (see docs/exit-codes.md). An unknown command or option is
exit code 2 with the fixed usage message; the rejected text is never echoed. The older entry points
(`python3 -m shit.cli_tasks`, `shit.check`, `shit.audit`, `shit.privacy`, `shit.threads`,
`shit.yardstick`) keep working.
"""

import sys

from . import (
    __version__,
    _cli,
    assets,
    cli_approval,
    cli_attach,
    cli_audit_chain,
    cli_dispatch,
    cli_dispatch_check,
    cli_doctor,
    cli_eval,
    cli_hooks,
    cli_lease,
    cli_mem,
    cli_merge_queue,
    cli_overflow,
    cli_pool_guard,
    cli_query,
    cli_queue,
    cli_registry,
    cli_revert_proof,
    cli_router,
    cli_store,
    cli_system_policy,
    cli_tasks,
    cli_tools,
    cli_trace,
    context_rot,
    digest,
    pace_guard,
    privacy,
    prune,
    quota,
    run,
    text_guard,
    threads,
    yardstick,
)
from .errors import OK, USAGE

# command -> (module, whether the module's main() expects the command name as its first argument).
# The task parser and `threads` take the command name as their first argument; privacy-scan and
# yardstick add or need none.
ROUTES = {
    "run": (run, False),
    "doctor": (cli_doctor, False),
    "dispatch": (cli_dispatch, False),
    "dispatch-check": (cli_dispatch_check, False),
    "queue": (cli_queue, False),
    "approval": (cli_approval, False),
    "lease": (cli_lease, False),
    "overflow": (cli_overflow, False),
    "store": (cli_store, False),
    "mem": (cli_mem, False),
    "system-policy": (cli_system_policy, False),
    "init": (cli_tasks, True),
    "attach": (cli_attach, False),
    "task": (cli_tasks, True),
    "evidence": (cli_tasks, True),
    "report": (cli_tasks, True),
    "review": (cli_tasks, True),
    "decision": (cli_tasks, True),
    "close": (cli_tasks, True),
    "check": (cli_tasks, True),
    "audit": (cli_tasks, True),
    "audit-chain": (cli_audit_chain, False),
    "ready": (cli_tasks, True),
    "idle": (cli_tasks, True),
    "router": (cli_router, True),
    "pace": (cli_router, True),
    "pace-guard": (pace_guard, False),
    "pool-guard": (cli_pool_guard, False),
    "quota": (quota, False),
    "context-rot": (context_rot, False),
    "text-guard": (text_guard, False),
    "digest": (digest, False),
    "trace": (cli_trace, False),
    "hooks": (cli_hooks, False),
    "query": (cli_query, False),
    "eval": (cli_eval, False),
    "privacy-scan": (privacy, False),
    "prune": (prune, False),
    "threads": (threads, True),
    "tools": (cli_tools, False),
    "registry": (cli_registry, False),
    "revert-proof": (cli_revert_proof, False),
    "merge-queue": (cli_merge_queue, False),
    "yardstick": (yardstick, False),
    "assets": (assets, True),
}

SUMMARY = {
    "run": "export a task plan through an adapter",
    "doctor": "check local project readiness",
    "dispatch": "run one bounded dispatch pass",
    "dispatch-check": "check a worker brief and client policy before launching a worker",
    "queue": "inspect the queue, hold tasks or retry failed tasks",
    "approval": "record or inspect the approval tier",
    "lease": "grant, list, revoke or use a bounded approval lease",
    "overflow": "send one prompt from stdin through the lease broker",
    "store": "migrate a verified store",
    "mem": "manage local memory by zone",
    "system-policy": "check the system directory or resolve a policy file by name",
    "init": "create the .shit store or manage the privacy hook",
    "attach": "record a work attachment",
    "task": "create, show or move a task",
    "evidence": "add or show an evidence record",
    "report": "add or show a report record",
    "review": "add or show a review record",
    "decision": "add or show a decision record",
    "close": "close an approved task",
    "check": "verify the records in .shit/ are complete and valid",
    "audit": "export and verify the hash-chained audit record",
    "audit-chain": "initialize, append, verify, checkpoint or export a local audit chain",
    "ready": "print the ready task ids",
    "idle": "the idle policy (idle check)",
    "router": "recommend a model, admit workers or measure outcomes",
    "pace": "read weekly pace or report router outcomes",
    "pace-guard": "advise on dispatch pace",
    "pool-guard": "deny work aimed at a quota pool far hotter than the coolest worker pool",
    "quota": "read weekly quota pace",
    "context-rot": "advise on context pressure and session handoff",
    "text-guard": "require local-model evidence for long issue and pull request text",
    "digest": "save big captured output and print a capped digest",
    "trace": "stitch local JSONL ledgers into a deterministic execution tree",
    "hooks": "inspect windowed local guard and hook telemetry",
    "query": "inspect virtual ledger tables and validate read-only SQL query plans",
    "eval": "seal immutable benchmark snapshots and compare experiments side-by-side",
    "privacy-scan": "scan the working tree for secrets and private terms",
    "prune": "preview the project store, or save and delete it",
    "threads": "print the request plan for pull request review threads",
    "tools": "read offline tool advisories, validate check plans, and verify binary pins",
    "registry": "verify installed skills, hooks, plugins, MCP definitions, and binaries against SHA-256 pins",
    "revert-proof": "print the plan for isolated revert-proof test verification",
    "merge-queue": "print the plan for sequential head-pinned pull request merge verification",
    "yardstick": "print measured counts and labeled estimates for the project",
    "assets": "list or copy the packaged role, pack, prompt and template files",
}


def help_text():
    width = max(len(name) for name in ROUTES)
    lines = [
        "usage: shit [--help] [--version] COMMAND [ARGUMENTS...]",
        "",
        "Run 'shit COMMAND --help' for the arguments of one command.",
        "",
        "commands:",
    ]
    lines += [f"  {name.ljust(width)}  {SUMMARY[name]}" for name in ROUTES]
    lines += ["", "Exit codes are listed in docs/exit-codes.md."]
    return "\n".join(lines)


def _usage_error():
    print(f"shit: {_cli.ALL_MESSAGES[USAGE]} (exit {USAGE})", file=sys.stderr)
    return USAGE


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print(help_text())
        return _usage_error()
    first = args[0]
    if first in ("-h", "--help"):
        print(help_text())
        return OK
    if first == "--version":
        print(f"shit {__version__}")
        return OK
    route = ROUTES.get(first)
    if route is None:
        return _usage_error()
    module, wants_name = route
    rest = args if wants_name else args[1:]
    return module.main(rest)


if __name__ == "__main__":
    raise SystemExit(main())
