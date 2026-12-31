"""Offline recommendations, hook admission and local outcome measurement."""

import json
import os
import sys

from . import (
    _cli,
    cli_pool_guard,
    config,
    lead_advice,
    pace_guard,
    pool_guard,
    router,
    router_guard,
    router_telemetry,
)
from ._text import read_bounded


def _reading(settings):
    cfg = settings["pace_guard"]
    try:
        raw = read_bounded(cfg.get("pace_file", ".shit/pace.json"), 1024)
        if len(raw) <= 1024:
            reading = pace_guard.weekly_reading(pool_guard.parse_json(raw), cfg)
            if reading:
                return reading
    except (ValueError, OSError, RecursionError, OverflowError):
        pass
    return None, None


def _json(value):
    return 0, [json.dumps(value, sort_keys=True, allow_nan=False)]


def _score(args, cfg):
    if args.task_class is not None:
        router._check_class(args.task_class)
    task_class = router.attest(
        cfg,
        os.environ.get("SHIT_TASK_CLASS"),
        None if args.task_class is None else f"class: {args.task_class}",
        None,
    )
    return router.route(
        task_class,
        args.effort,
        args.label,
        args.file_count,
        args.diff_lines,
        args.target_path,
        args.round_number,
        pool_guard.parse_json(args.escalation_proof.encode())
        if args.escalation_proof is not None
        else None,
        config=cfg,
        override=args.override,
    )


def _handle(args):
    if args.stop is not None:
        raise ValueError("use host stop")

    def binding_fd():
        fd = args.binding_fd
        if fd is None or fd < 3:
            raise ValueError("missing adapter descriptor")
        return fd

    def send_binding(reservation):
        fd = binding_fd()
        line = (reservation + "\n").encode("ascii")
        try:
            if os.write(fd, line) != len(line):
                raise ValueError("incomplete binding delivery")
        except (OSError, OverflowError):
            raise ValueError("binding delivery failed") from None

    settings = config.read_router(args.config)
    cfg = settings["router"]
    if args.host_stop:
        envelope = cli_pool_guard._read_event(sys.stdin)
        return _json(
            router_guard.admit(
                cfg, {"hook_event_name": "Stop"}, host_stop_event=envelope
            )
        )
    if args.report:
        return _json(router_telemetry.report(cfg["telemetry_path"]))
    if args.record_outcome:
        router_telemetry.record(
            cfg["telemetry_path"], cli_pool_guard._read_event(sys.stdin)
        )
        return 0, []
    used, pace = _reading(settings)
    if args.advice:
        event = cli_pool_guard._read_event(sys.stdin)
        message = lead_advice.advise(
            cfg,
            event,
            session=event.get("session_id"),
            task_class=event.get("task_class", cfg["default_class"]),
            pace=pace,
            tier=event.get("deterministic_tier"),
        )
        return 0, [message] if message else []
    if args.hook:
        slots = router_guard.admit(
            cfg,
            cli_pool_guard._read_event(sys.stdin),
            used_pct=used,
            pace=pace,
            on_reserve=send_binding,
        )
        return _json(slots) if slots else (0, [])
    if args.command == "pace" and not args.reserve:
        return _json({"used_percent": used, "pace": pace})
    decision = _score(args, cfg)
    if args.reserve:
        os.fstat(binding_fd())
        data = {
            "model": args.model if args.model is not None else decision["model"],
            "target_paths": args.target_path,
            "labels": args.label,
            "file_count": args.file_count,
            "diff_lines": args.diff_lines,
        }
        if args.worker is not None:
            data["worker"] = args.worker
        if args.effort is not None:
            data["effort"] = args.effort
        if args.task_class is not None:
            data["task_class"] = args.task_class
        event = {"tool_name": "Agent", "session_id": args.session, "tool_input": data}
        return _json(
            router_guard.admit(
                cfg, event, used_pct=used, pace=pace, on_reserve=send_binding
            )
        )
    if args.model is not None:
        raise ValueError("model only applies to reservations")
    return _json(decision)


def _run(args):
    try:
        return _handle(args)
    except _cli.EXPECTED + (pool_guard.EventError, OverflowError, AttributeError):
        if args.advice:
            return 0, []
        admission = args.hook or args.reserve or args.host_stop or args.stop is not None
        return (2 if admission else 3), []


def _parser(command):
    parser = _cli.SafeParser(prog=f"shit {command}", allow_abbrev=False)
    parser.set_defaults(command=command, func=_run)
    parser.add_argument("--config", default="shit.toml")
    modes = parser.add_mutually_exclusive_group()
    for name, help_text in (
        ("record-outcome", "append one outcome object from stdin"),
        ("report", "summarize local outcomes"),
        ("hook", "read a dispatch from stdin, reservations require --binding-fd"),
        ("reserve", "admit a standalone worker using --binding-fd"),
        ("host-stop", "read a trusted host stop envelope from stdin"),
        ("advice", "read a host event from stdin and advise on the lead model"),
    ):
        modes.add_argument("--" + name, action="store_true", help=help_text)
    modes.add_argument("--stop", metavar="UUID", help="disabled, use --host-stop")
    parser.add_argument(
        "--binding-fd",
        type=int,
        help="private adapter descriptor (>= 3) receiving one UUID per line",
    )
    for name in (
        "session",
        "worker",
        "model",
        "task-class",
        "effort",
        "escalation-proof",
    ):
        parser.add_argument("--" + name)
    for name in ("target-path", "label"):
        parser.add_argument("--" + name, action="append", default=[])
    for name in ("file-count", "diff-lines", "round-number"):
        parser.add_argument("--" + name, type=int, default=int(name == "round-number"))
    parser.add_argument(
        "--override", action="store_true", help="operator-approved high effort"
    )
    return parser


def main(argv=None):
    command, *rest = sys.argv[1:] if argv is None else argv
    code = _cli.run(lambda: _parser(command), rest)
    if any(
        flag in rest for flag in ("--hook", "--reserve", "--host-stop", "--stop")
    ) and any(flag in rest for flag in ("-h", "--help")):
        return 2
    return code
