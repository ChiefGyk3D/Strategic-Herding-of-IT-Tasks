"""Read-only local installation diagnostics."""

import argparse
import os
import re
import shutil
import stat
import sys
import tomllib
import unicodedata
from pathlib import Path

from . import (
    _cli,
    adapters,
    config,
    dlp_policy,
    doctor_preflight,
    hooks_e2e,
    store,
    store_migrate,
)
from . import project as project_module
from ._text import check_text
from .errors import FAILED_CLOSED, OK, USAGE, ContractError, ShitError
from .privacy import repo_root_identity
from .project import Project


def _escape_repo_text(value):
    return "".join(ch if 32 <= ord(ch) < 127 else ascii(ch)[1:-1] for ch in str(value))


def _branch(root, identity):
    rootfd = project_module.open_root(root, identity)
    try:
        st = os.stat(".git", dir_fd=rootfd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            gitfd = os.open(
                ".git",
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=rootfd,
            )
        else:
            path = project_module._gitdir_pointer(root, rootfd)
            gitfd = os.open(
                path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
        try:
            head = project_module._read_admin_file("HEAD", gitfd)
        finally:
            os.close(gitfd)
    finally:
        os.close(rootfd)
    if re.fullmatch(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\n", head):
        return "detached"
    match = re.fullmatch(r"ref: refs/heads/([^\n]+)\n", head)
    if not match:
        raise ValueError("invalid HEAD")
    name = match.group(1)
    if (
        name == "@"
        or ".." in name
        or "@{" in name
        or name.endswith(".")
        or any(
            not part or part.startswith(".") or part.endswith(".lock")
            for part in name.split("/")
        )
        or any(
            ord(ch) <= 32
            or ord(ch) == 127
            or ch in "~^:?*[\\"
            or unicodedata.category(ch)
            in {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"}
            for ch in name
        )
    ):
        raise ValueError("invalid HEAD")
    return name


def _sidecars(project):
    state = []
    for suffix in ("-wal", "-shm"):
        try:
            info = os.stat(
                store.DB_NAME + suffix, dir_fd=project._fd, follow_symlinks=False
            )
        except FileNotFoundError:
            state.append(None)
            continue
        store._check_file(info)
        if suffix == "-wal" and info.st_size:
            raise ValueError("active WAL")
        state.append(
            (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        )
    return tuple(state)


def _configured_adapters(root, identity):
    if root is None:
        return set()
    fd = project_module.open_root(root, identity)
    try:
        try:
            config_fd = os.open(
                "config.toml",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=fd,
            )
        except FileNotFoundError:
            return set()
        try:
            info = os.fstat(config_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 8192:
                raise ValueError("invalid config")
            data = os.read(config_fd, 8193)
            if len(data) > 8192:
                raise ValueError("invalid config")
        finally:
            os.close(config_fd)
    finally:
        os.close(fd)
    raw = tomllib.loads(data.decode("utf-8"))
    providers = raw.get("providers", {})
    if not isinstance(providers, dict):
        raise TypeError("invalid providers")
    names = set()
    for provider in providers.values():
        if not isinstance(provider, dict):
            raise TypeError("invalid provider")
        name = provider.get("adapter")
        if name is not None:
            if not isinstance(name, str) or name not in adapters.names():
                raise ValueError("invalid adapter")
            names.add(name)
    return names


def _parse_expected_classes(
    items: list[str],
) -> tuple[dict[str, str] | None, bool]:
    """Parse repeatable `OWNER/REPO=CLASS` CLI entries offline; returns (mapping, invalid)."""
    if not items:
        return None, False
    out: dict[str, str] = {}
    seen: set[str] = set()
    for raw in items:
        if type(raw) is not str or "=" not in raw:
            return None, True
        repo_name, _, cls_name = raw.partition("=")
        repo_name = repo_name.strip()
        cls_name = cls_name.strip()
        key = repo_name.lower()
        if (
            not repo_name
            or not dlp_policy._REPO_SLUG.fullmatch(repo_name)
            or cls_name not in dlp_policy.DATA_CLASSES
            or key in seen
        ):
            return None, True
        seen.add(key)
        out[repo_name] = cls_name
    return out, False


def _load_dlp_policy_from_repo(
    root, identity
) -> tuple[dlp_policy.DlpPolicy | None, str | None, bool, bool]:
    """Read optional `[dlp]` and `[tracker]` sections from `<repo>/config.toml` offline.

    Returns `(policy, tracker_repo, present, invalid)`.
    `present` is True when `[dlp]` or `[tracker]` exists in `config.toml`.
    """
    if root is None:
        return None, None, False, False
    fd = project_module.open_root(root, identity)
    try:
        try:
            config_fd = os.open(
                "config.toml",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=fd,
            )
        except FileNotFoundError:
            return None, None, False, False
        try:
            info = os.fstat(config_fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_size > config.MAX_BYTES
            ):
                return None, None, True, True
            chunks: list[bytes] = []
            total = 0
            limit = config.MAX_BYTES + 1
            while total < limit:
                chunk = os.read(config_fd, limit - total)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            data = b"".join(chunks)
            if len(data) > config.MAX_BYTES:
                return None, None, True, True
        finally:
            os.close(config_fd)
    finally:
        os.close(fd)
    if b"\x00" in data:
        return None, None, True, True
    try:
        text = data.decode("utf-8")
        check_text(text)
        raw = tomllib.loads(text)
    except (UnicodeError, ContractError, tomllib.TOMLDecodeError):
        return None, None, True, True
    if not isinstance(raw, dict):
        return None, None, True, True
    has_dlp = "dlp" in raw
    has_tracker = "tracker" in raw
    if not has_dlp and not has_tracker:
        return None, None, False, False
    tracker_repo: str | None = None
    if has_tracker:
        tracker = raw.get("tracker")
        if (
            not isinstance(tracker, dict)
            or not set(tracker) <= {"repository", "host"}
            or not isinstance(tracker.get("repository"), str)
        ):
            return None, None, True, True
        if "host" in tracker:
            try:
                config.check_host(tracker["host"])
            except ContractError:
                return None, None, True, True
        repo_val = tracker["repository"]
        if not dlp_policy._REPO_SLUG.fullmatch(repo_val):
            return None, None, True, True
        tracker_repo = repo_val
    known_nodes: frozenset[str] | None = None
    local_cfg = raw.get("local_model")
    if isinstance(local_cfg, dict) and isinstance(local_cfg.get("nodes"), list):
        node_ids = [
            node["id"]
            for node in local_cfg["nodes"]
            if isinstance(node, dict) and isinstance(node.get("id"), str)
        ]
        if node_ids:
            known_nodes = frozenset(node_ids)
    try:
        policy = dlp_policy.validate_policy(
            raw.get("dlp"), known_local_nodes=known_nodes
        )
    except ContractError:
        return None, tracker_repo, True, True
    return policy, tracker_repo, True, False


def _load_dlp_policy_from_path(
    path: str,
) -> tuple[dlp_policy.DlpPolicy | None, str | None, bool]:
    """Read and validate an explicit `--config FILE` once (full config.toml or standalone DLP file).

    Opens the file a single time with `O_NOFOLLOW | O_NONBLOCK` (no double-open TOCTOU).
    Returns `(policy, tracker_repo, invalid)`.
    """
    try:
        data = dlp_policy._open_regular_bounded(
            path, dlp_policy.MAX_STANDALONE_CONFIG_BYTES
        )
    except ShitError:
        return None, None, True
    if b"\x00" in data:
        return None, None, True
    try:
        text = data.decode("utf-8")
        check_text(text)
    except (UnicodeDecodeError, ContractError):
        return None, None, True
    suffix = Path(path).suffix.lower()
    if suffix == ".json":
        try:
            doc = dlp_policy._load_json_strict(text)
        except (ContractError, ShitError):
            return None, None, True
    elif suffix in (".toml", ""):
        try:
            doc = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return None, None, True
    else:
        return None, None, True
    if type(doc) is not dict:
        return None, None, True

    standalone_keys = {"schema_version", "dlp", "tracker"}
    if set(doc) <= standalone_keys:
        if "schema_version" in doc and (
            type(doc["schema_version"]) is not int or doc["schema_version"] != 1
        ):
            return None, None, True
        tracker_repo: str | None = None
        if "tracker" in doc:
            tracker = doc["tracker"]
            if (
                type(tracker) is not dict
                or set(tracker) != {"repository"}
                or type(tracker.get("repository")) is not str
                or not dlp_policy._REPO_SLUG.fullmatch(tracker["repository"])
            ):
                return None, None, True
            tracker_repo = tracker["repository"]
        try:
            policy = dlp_policy.validate_policy(doc.get("dlp"))
        except ContractError:
            return None, tracker_repo, True
        return policy, tracker_repo, False

    if suffix == ".json" or len(data) > config.MAX_BYTES:
        return None, None, True
    try:
        parsed = config.parse(text)
    except (ContractError, ShitError):
        return None, None, True
    tracker_repo = parsed.get("tracker", {}).get("repository")
    try:
        policy = dlp_policy.policy_from_dict(parsed.get("dlp"))
    except ContractError:
        return None, tracker_repo, True
    return policy, tracker_repo, False


def _build_parser() -> argparse.ArgumentParser:
    parser = _cli.SafeParser(prog="shit doctor", add_help=False)
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("--strict-data-class", action="store_true")
    parser.add_argument(
        "--expect-data-class",
        action="append",
        default=[],
        metavar="OWNER/REPO=CLASS",
    )
    parser.add_argument("--config", default=None, metavar="FILE")
    parser.add_argument("--hook-binary", action="append", default=[], metavar="PATH")
    parser.add_argument("--clone-guard-config", metavar="FILE")
    parser.add_argument("--hooks-e2e", action="store_true")
    parser.add_argument("--json", dest="as_json", action="store_true")
    parser.add_argument(
        "--client",
        action="append",
        default=[],
        metavar="NAME",
    )
    parser.add_argument("--failclosed-config", default=None, metavar="FILE")
    parser.add_argument("--user-failclosed-config", default=None, metavar="FILE")
    return parser


_USAGE_LINE = (
    "usage: shit doctor [--strict-data-class] [--expect-data-class OWNER/REPO=CLASS] "
    "[--config FILE] [--hook-binary PATH ...] [--clone-guard-config FILE] "
    "[--failclosed-config FILE | --user-failclosed-config FILE] | shit doctor --hooks-e2e [--json] [--client NAME ...] "
    "[--failclosed-config FILE | --user-failclosed-config FILE]"
)


def main(argv=None):
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args in (["--help"], ["-h"]):
        print(_USAGE_LINE)
        return 0
    parser = _build_parser()
    try:
        parsed_args = parser.parse_args(raw_args)
    except (SystemExit, ShitError):
        print("shit: usage error", file=sys.stderr)
        return USAGE
    if parsed_args.help:
        print(_USAGE_LINE)
        return 0
    if parsed_args.hooks_e2e:
        if (
            parsed_args.strict_data_class
            or parsed_args.hook_binary
            or parsed_args.clone_guard_config is not None
            or parsed_args.expect_data_class
            or parsed_args.config is not None
            or (
                parsed_args.failclosed_config is not None
                and parsed_args.user_failclosed_config is not None
            )
        ):
            print("shit: usage error", file=sys.stderr)
            return USAGE

        def _emit_hooks_e2e_failure(detail: str) -> int:
            safe_detail = hooks_e2e.sanitize_excerpt(detail)
            if parsed_args.as_json:
                failed = hooks_e2e.summarize_report(
                    [
                        hooks_e2e.CaseResult(
                            name="hooks_e2e_setup",
                            stage="Preflight",
                            binary="shit doctor --hooks-e2e",
                            status="FAIL",
                            detail=safe_detail,
                        )
                    ],
                    mode="in-process",
                    clients=tuple(parsed_args.client or hooks_e2e.DEFAULT_CLIENTS),
                    cleaned_up=True,
                )
                print(hooks_e2e.format_json(failed))
            else:
                print(
                    f"FAIL [Preflight] hooks_e2e_setup (shit doctor --hooks-e2e) -- "
                    f"{safe_detail}"
                )
            return FAILED_CLOSED

        try:
            report = hooks_e2e.run_in_process(
                clients=parsed_args.client or None,
                failclosed_config=parsed_args.failclosed_config,
                user_failclosed_config=parsed_args.user_failclosed_config,
            )
        except hooks_e2e.HooksE2EError as exc:
            if exc.code == USAGE:
                print("shit: usage error", file=sys.stderr)
                return USAGE
            return _emit_hooks_e2e_failure(str(exc))
        except Exception as exc:  # noqa: BLE001 - fail closed with uniform report
            return _emit_hooks_e2e_failure(
                f"unexpected hooks-e2e failure ({type(exc).__name__})"
            )
        if parsed_args.as_json:
            print(hooks_e2e.format_json(report))
        else:
            for line in hooks_e2e.format_text(report):
                print(line)
        return OK if report.ok else FAILED_CLOSED
    if (
        parsed_args.as_json
        or parsed_args.client
        or (
            parsed_args.failclosed_config is not None
            and parsed_args.user_failclosed_config is not None
        )
    ):
        print("shit: usage error", file=sys.stderr)
        return USAGE
    expected_classes, expected_invalid = _parse_expected_classes(
        list(parsed_args.expect_data_class)
    )
    if expected_invalid:
        print("shit: usage error", file=sys.stderr)
        return USAGE
    ok = sys.version_info >= store.MIN_PYTHON
    print(
        f"python: {sys.version_info.major}.{sys.version_info.minor} "
        + ("supported" if ok else "unsupported")
    )
    for passed, diagnostic in (
        doctor_preflight.hooks(
            parsed_args.hook_binary,
            parsed_args.failclosed_config,
            parsed_args.user_failclosed_config,
        ),
        doctor_preflight.git(parsed_args.clone_guard_config),
    ):
        print(diagnostic)
        ok = ok and passed
    try:
        root, identity = repo_root_identity(None)
    except Exception:  # noqa: BLE001  # fixed diagnostic only
        root = None
        identity = None
    try:
        if root is None:
            raise ValueError("no project")
        branch = _branch(root, identity)
        print(
            f"git: branch {_escape_repo_text(branch)}; dirty working-tree state: not checked (doctor does not launch git)"
        )
    except Exception:  # noqa: BLE001  # fixed diagnostic only
        print(
            "git: unavailable; dirty working-tree state: not checked (doctor does not launch git)"
        )
    project = None
    try:
        if root is None:
            raise ValueError("no project")
        rootfd = project_module.open_root(root, identity)
        try:
            try:
                os.stat(project_module.STORE_NAME, dir_fd=rootfd, follow_symlinks=False)
            except FileNotFoundError:
                print("store: not initialized (run shit init)")
                raise StopIteration
        finally:
            os.close(rootfd)
        project = Project.open(root, identity)
        try:
            store._check_directory(project)
            print("store folder: owner-only")
        except Exception:  # noqa: BLE001  # fixed diagnostic only
            print("store folder: too open or inaccessible")
            ok = False
        if not project.exists(store.DB_NAME):
            print("store: unreadable or unsupported")
            ok = False
        else:
            print("store: present")
            try:
                before_sidecars = _sidecars(project)
                conn = store.connect_for_migration(
                    os.path.join(project._root, store.DB_NAME),
                    readonly=True,
                    immutable=True,
                )
                try:
                    store._check_directory(project)
                    if _sidecars(project) != before_sidecars:
                        raise ValueError("sidecars changed")
                    version = store_migrate.schema_version(conn)
                    print(f"store schema: {_escape_repo_text(version)}")
                    if version != store.SCHEMA_VERSION:
                        raise ValueError("unsupported schema")
                    store._check_header(conn)
                    if store.fingerprint(conn) != store.PINNED_FINGERPRINT:
                        raise ValueError
                    print("store: readable")
                finally:
                    store.close_database(conn)
            except Exception:  # noqa: BLE001  # fixed diagnostic only
                print("store: unreadable or unsupported")
                ok = False
    except StopIteration:
        pass
    except Exception:  # noqa: BLE001  # fixed diagnostic only
        print("store folder: missing or inaccessible")
        print("store: missing or inaccessible")
        ok = False
    finally:
        if project is not None:
            project.close()
    try:
        configured = _configured_adapters(root, identity)
        if not configured:
            print(
                "adapters optional: "
                + ", ".join(_escape_repo_text(name) for name in adapters.names())
            )
        for name in sorted(configured):
            cmd = adapters.get(name).executable if name in adapters.names() else name
            if cmd is None:
                print(f"adapter {_escape_repo_text(name)}: no command required")
            else:
                found = shutil.which(cmd) is not None
                print(
                    f"adapter {_escape_repo_text(name)}: "
                    + ("found" if found else "missing")
                )
    except Exception:  # noqa: BLE001  # fixed diagnostic only
        print("adapters: configuration unreadable or invalid")
        ok = False
    strict_data_class = bool(parsed_args.strict_data_class)
    explicit_config = parsed_args.config
    dlp_checked = (
        strict_data_class or bool(expected_classes) or explicit_config is not None
    )
    if explicit_config is not None:
        dlp_cfg, tracker_repo, dlp_invalid = _load_dlp_policy_from_path(explicit_config)
        dlp_present = True
    else:
        try:
            dlp_cfg, tracker_repo, dlp_present, dlp_invalid = (
                _load_dlp_policy_from_repo(root, identity)
            )
        except Exception:  # noqa: BLE001  # fixed diagnostic only
            dlp_cfg, tracker_repo, dlp_present, dlp_invalid = None, None, True, True
    if dlp_invalid:
        print("FAIL: data_class drift: dlp configuration unreadable or invalid")
        ok = False
    elif dlp_cfg is not None and (dlp_present or dlp_checked):
        try:
            findings = dlp_policy.check_data_class_drift(
                dlp_cfg,
                tracker_repo=tracker_repo,
                expected_classes=expected_classes,
            )
        except ContractError:
            print("FAIL: data_class drift: invalid expected data_class specification")
            ok = False
        else:
            if findings:
                for item in findings:
                    print(
                        f"WARN: data_class drift: {_escape_repo_text(item.repo)}: {_escape_repo_text(item.message)}"
                    )
                if strict_data_class:
                    print(
                        f"FAIL: data_class drift: {len(findings)} repository classification issue(s) found"
                    )
                    ok = False
            else:
                print("dlp data_class drift: ok")
    elif dlp_checked:
        print(
            "FAIL: data_class drift: configuration missing (cannot verify data_class)"
        )
        ok = False
    return 0 if ok else FAILED_CLOSED
