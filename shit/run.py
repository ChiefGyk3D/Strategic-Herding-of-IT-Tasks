"""Export validated adapter plans without launching a process."""

import json

from . import _cli, adapters, backend, brief, config, project
from ._text import decode
from .errors import OK, USAGE, ContractError

BASE_ENV = ("PATH", "LANG", "LC_ALL", "TERM")


def resolve_plan(project, task_id, adapter, overrides):
    worker = adapters.get(adapter)
    if any(flag not in worker.safe_extra_args for flag in overrides):
        raise ContractError(USAGE, "unknown override")
    selected = backend.resolve(project)
    selected.tasks.get_task(project, task_id, busy_timeout_ms=selected.busy_timeout_ms)
    text = decode(project.read(f"briefs/{task_id}.md", limit=brief.MAX_BYTES))
    settings = config.read_in(project) or {}
    timeout = settings.get("run", {}).get("timeout", 600)
    plan = worker.prepare(
        text, config={"extra_args": list(overrides), "timeout": timeout}
    )
    return adapters.Plan(
        plan.adapter,
        plan.prompt,
        plan.argv,
        plan.stdin,
        plan.permissions,
        plan.files,
        plan.env_allow,
        plan.timeout,
        tuple(overrides),
    )


def show_plan(plan, root, as_json):
    data = {
        "argv": list(plan.argv) if plan.argv is not None else None,
        "environment": list(dict.fromkeys((*BASE_ENV, *plan.env_allow))),
        "cwd": str(root),
        "stdin": bool(plan.stdin),
        "stdin_bytes": len(plan.stdin.encode("utf-8")),
        "overrides": list(plan.overrides),
        "timeout": plan.timeout,
    }
    if as_json:
        print(json.dumps(data, ensure_ascii=False))
    else:
        print("argv:")
        for arg in plan.argv or ():
            print(json.dumps(arg, ensure_ascii=False))
        print("environment names: " + ", ".join(data["environment"]))
        print("working directory: " + json.dumps(data["cwd"], ensure_ascii=False))
        print(
            f"stdin: {'yes' if data['stdin'] else 'no'} ({data['stdin_bytes']} bytes)"
        )
        for override in plan.overrides:
            print("override: " + json.dumps(override, ensure_ascii=False))
        print(f"recommended timeout: {plan.timeout} seconds")


def _handle(ns):
    root, identity = project.discover_root_identity(".")
    proj = project.Project.open(root, identity)
    try:
        plan = resolve_plan(proj, ns.task_id, ns.adapter, ns.override)
        show_plan(plan, root, ns.json)
        return OK, []
    finally:
        proj.close()


def _parser():
    parser = _cli.SafeParser(
        prog="shit run", description="Export a task plan; never launches a process."
    )
    parser.add_argument("task_id")
    parser.add_argument("--adapter", required=True)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="compatibility no-op; every run exports only",
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--override", action="append", default=[])
    parser.set_defaults(func=_handle)
    return parser


def main(argv=None):
    return _cli.run(_parser, argv)
