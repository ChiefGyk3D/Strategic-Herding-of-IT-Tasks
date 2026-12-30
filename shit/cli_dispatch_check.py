"""CLI entry point for `shit dispatch-check` (issue #345).

Worker launchers run `shit dispatch-check` before starting a worker client.
Exit 0 means allow; exit 2 means deny (fail closed on every error, including --help).
"""

from __future__ import annotations

import json
import os
import sys

from . import _cli, config, dispatch_check, project
from ._text import decode
from .errors import PRECONDITION, ContractError, ShitError


def _build_parser():
    parser = _cli.SafeParser(
        prog="shit dispatch-check",
        add_help=False,
        description=(
            "Check a worker brief, client, model, and worker kind before launching a worker. "
            "Exits 0 on allow and 2 on deny (fail closed, including --help)."
        ),
    )
    parser.add_argument(
        "-h",
        "--help",
        action="store_true",
        help="show this help message and exit with status 2 (deny)",
    )
    parser.add_argument(
        "--client",
        required=True,
        help="configured worker client name (for example codex, claude, antigravity)",
    )
    parser.add_argument(
        "--brief-file",
        required=True,
        help="path to the worker brief file (regular single-link UTF-8 file, no symlinks)",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="model identifier the worker will run",
    )
    parser.add_argument(
        "--kind",
        default=None,
        help="configured worker kind (for example implementer, reviewer, security)",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="path to a SHIT config.toml file (regular single-link file, no symlinks)",
    )
    parser.add_argument(
        "--data-class",
        default=None,
        help="explicit trusted data classification (public, internal, private, sensitive)",
    )
    parser.add_argument(
        "--target-path",
        action="append",
        default=[],
        help="repo-relative target path to classify against [dlp] path policies (repeatable)",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="repository slug (owner/repo) for [dlp.repos] policy lookup",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="verified repository root directory for sub-repo path confinement checks",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="write a structured JSON verdict to standard output",
    )
    return parser


def _emit(result: dispatch_check.Result, *, as_json: bool, out, err) -> int:
    if as_json:
        payload: dict[str, object] = {
            "allowed": result.allowed,
            "reasons": list(result.reasons),
        }
        if result.brief_sha256:
            payload["brief_sha256"] = result.brief_sha256
        if result.warnings:
            payload["warnings"] = list(result.warnings)
        if result.effective_data_class:
            payload["effective_data_class"] = result.effective_data_class
        if result.target_path_sha256:
            payload["target_path_sha256"] = dict(result.target_path_sha256)
        print(json.dumps(payload, ensure_ascii=True), file=out)
    else:
        for warning in result.warnings:
            print(f"dispatch-check: warning: {warning}", file=err)
        if not result.allowed:
            for reason in result.reasons:
                print(f"dispatch-check: {reason}", file=err)
    return dispatch_check.ALLOW_EXIT if result.allowed else dispatch_check.DENY_EXIT


def _open_optional_project(base: str):
    """Open the `.shit` project at `base` if present; raise ShitError on unsafe/corrupt `.shit`."""
    try:
        root, identity = project.discover_root_identity(base)
        return project.Project.open(root, identity)
    except ShitError as exc:
        if exc.code == PRECONDITION:
            return None
        raise


def _load_config_file(path: str, *, cwd: str) -> dict:
    raw = dispatch_check.read_regular_bounded(
        path, config.MAX_BYTES, label="config", cwd=cwd
    )
    if b"\x00" in raw:
        raise dispatch_check.FileCheckError("config contains forbidden characters")
    try:
        text = decode(raw)
    except ContractError:
        raise dispatch_check.FileCheckError("config file is not valid UTF-8") from None
    return config.parse(text)


def _load_settings(config_path: str | None, proj, *, cwd: str) -> dict:
    if config_path is not None:
        return _load_config_file(config_path, cwd=cwd)
    if proj is not None:
        found = config.read_in(proj)
        return dispatch_check.default_settings() if found is None else found
    try:
        return _load_config_file("config.toml", cwd=cwd)
    except dispatch_check.FileCheckError as exc:
        if exc.missing:
            return dispatch_check.default_settings()
        raise


def main(argv=None, *, cwd=None, stdout=None, stderr=None) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_argv
    proj = None
    repo_root_fd: int | None = None
    try:
        parser = _build_parser()
        if any(arg in ("-h", "--help") for arg in raw_argv):
            if wants_json:
                return _emit(
                    dispatch_check.Result(False, ("help requested",)),
                    as_json=True,
                    out=out,
                    err=err,
                )
            print(parser.format_help(), end="", file=out)
            return dispatch_check.DENY_EXIT

        try:
            args = parser.parse_args(raw_argv)
        except (SystemExit, ShitError):
            return _emit(
                dispatch_check.Result(False, ("invalid command arguments",)),
                as_json=wants_json,
                out=out,
                err=err,
            )

        wants_json = bool(args.json)
        base = os.getcwd() if cwd is None else cwd
        try:
            dispatch_check.verify_dir_nofollow(base, label="working directory")
        except dispatch_check.FileCheckError as exc:
            return _emit(
                dispatch_check.Result(
                    False, (dispatch_check.sanitize_reason(exc.reason),)
                ),
                as_json=wants_json,
                out=out,
                err=err,
            )

        try:
            proj = _open_optional_project(base)
        except (ShitError, OSError):
            return _emit(
                dispatch_check.Result(False, ("project store could not be verified",)),
                as_json=wants_json,
                out=out,
                err=err,
            )

        try:
            settings = _load_settings(args.config, proj, cwd=base)
        except dispatch_check.FileCheckError as exc:
            return _emit(
                dispatch_check.Result(
                    False, (dispatch_check.sanitize_reason(exc.reason),)
                ),
                as_json=wants_json,
                out=out,
                err=err,
            )
        except (ContractError, ShitError) as exc:
            return _emit(
                dispatch_check.Result(
                    False, (dispatch_check.sanitize_reason(str(exc)),)
                ),
                as_json=wants_json,
                out=out,
                err=err,
            )

        if args.repo_root is not None:
            try:
                repo_root_fd = dispatch_check._open_dir_nofollow(
                    args.repo_root, label="repository root"
                )
            except dispatch_check.FileCheckError as exc:
                return _emit(
                    dispatch_check.Result(
                        False, (dispatch_check.sanitize_reason(exc.reason),)
                    ),
                    as_json=wants_json,
                    out=out,
                    err=err,
                )

        result = dispatch_check.check_brief_file(
            args.client,
            args.model,
            args.brief_file,
            kind=args.kind,
            settings=settings,
            project=proj,
            cwd=base,
            data_class=args.data_class,
            target_paths=tuple(args.target_path),
            repo_root_fd=repo_root_fd,
            repo=args.repo,
        )
        return _emit(result, as_json=wants_json, out=out, err=err)
    except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected error
        reason = dispatch_check.sanitize_reason(
            f"dispatch check failed closed ({type(exc).__name__})"
        )
        return _emit(
            dispatch_check.Result(False, (reason,)),
            as_json=wants_json,
            out=out,
            err=err,
        )
    finally:
        if repo_root_fd is not None:
            os.close(repo_root_fd)
        if proj is not None:
            proj.close()


if __name__ == "__main__":
    raise SystemExit(main())
