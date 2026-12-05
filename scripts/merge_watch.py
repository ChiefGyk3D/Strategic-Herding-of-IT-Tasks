# SPDX-License-Identifier: MIT
"""Watch a pinned pull request through a configured forge adapter; see docs/merge-watch.md."""
try:
    import json
    import os
    import posixpath
    import re
    import resource
    import signal
    import subprocess
    import sys
    import tempfile
    import time
    from collections import Counter
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.path.append(str(Path(__file__).resolve().parent.parent))
    import gate_grammar

    from shit import config
    from shit.errors import ShitError
except (Exception, SystemExit, KeyboardInterrupt):  # noqa: BLE001
    import sys
    print("needs a human", file=sys.stderr)
    raise SystemExit(10) from None

LIMIT = 65536
MAX_THREADS = 100000
merge_started = False
ENV_ALLOW = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")


EXIT_MESSAGES = {
    0: ("merged",),
    1: ("check failed",),
    2: ("usage or config error",),
    3: ("threads unresolved",),
    4: ("head moved",),
    5: ("timed out",),
    10: ("needs a human",),
    11: ("gate files changed, needs a human",),
    13: ("merge outcome unknown; check the forge, do not replay; needs a human",),
    12: ("gate workflow refused: workflow shape; needs a human",
         "gate workflow refused: expression; needs a human",
         "gate workflow refused: shell syntax; needs a human",
         "gate workflow refused: unprotected script; needs a human",
         "gate workflow refused: unsupported command; needs a human"),
}
NOTICE_MESSAGES = ("gate change allowance used", "setup line allowance used")
FIXED_MESSAGES = frozenset(message for messages in EXIT_MESSAGES.values() for message in messages) | frozenset(NOTICE_MESSAGES)
REFUSAL_MESSAGES = dict(zip(("workflow shape", "expression", "shell syntax", "unprotected script", "unsupported command"), EXIT_MESSAGES[12]))


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("invalid JSON constant")


class Stop(Exception):
    def __init__(self, code, message):
        self.code = code
        self.message = message


def limit_output():
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))


def call(argv, env, deadline):
    global merge_started
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise Stop(5, "timed out")
    try:
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            if len(argv) >= 3 and argv[-3] == "merge":
                merge_started = True
            try:
                process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                           shell=False, env=env, preexec_fn=limit_output, start_new_session=True)  # noqa: PLW1509
            except (OSError, subprocess.SubprocessError):
                merge_started = False
                raise Stop(10, "needs a human") from None
            timed_out = False
            try:
                while not os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        try:
                            os.killpg(process.pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        time.sleep(0.2)
                        break
                    time.sleep(min(0.01, remaining))
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    if not timed_out:
                        raise
            if timed_out:
                raise Stop(5, "timed out")
            if process.returncode or out.tell() >= LIMIT or err.tell() >= LIMIT:
                raise Stop(10, "needs a human")
            out.seek(0)
            return json.loads(out.read(LIMIT), object_pairs_hook=unique_object,
                              parse_constant=reject_constant)
    except (OSError, ValueError, UnicodeError, RecursionError, subprocess.SubprocessError):
        raise Stop(10, "needs a human") from None


def valid_change(change):
    if not isinstance(change, dict) or "status" not in change:
        return False
    status = change["status"]
    if not isinstance(status, str) or status not in ("added", "modified", "deleted", "renamed", "copied"):
        return False
    keys = {"status", "path", "previous_path"} if status in ("renamed", "copied") else {"status", "path"}
    return (set(change) == keys and config.valid_relative_path(change["path"], 300)
            and ("previous_path" not in change or config.valid_relative_path(change["previous_path"], 300)))


def run():
    args = sys.argv[1:]
    allowance = None
    notices = []
    setup = []
    if len(args) < 2:
        raise Stop(2, "usage or config error")
    pr, head = args[:2]
    options = args[2:]
    while options:
        if options[0] == "--allow-gate-change" and len(options) >= 2 and allowance is None:
            allowance = options[1]
            options = options[2:]
        elif options[0] == "--allow-setup-line" and len(options) >= 3:
            if options[1] != head:
                raise Stop(2, "usage or config error")
            setup.append(options[2])
            options = options[3:]
        else:
            raise Stop(2, "usage or config error")
    if (len(setup) > 8
            or (allowance is not None and allowance != head)
            or not re.fullmatch(r"[1-9][0-9]{0,19}", pr)
            or not re.fullmatch(r"[0-9a-f]{40}", head)):
        raise Stop(2, "usage or config error")
    try:
        settings = config.read("config.toml")
        watch = settings["merge_watch"]
        repo = settings["tracker"]["repository"]
        if not {"gate", "method", "forge_cli", "required_checks"} <= watch.keys():
            raise ValueError
    except (ValueError, OSError, KeyError, ShitError):
        raise Stop(2, "usage or config error") from None
    installers = watch.get("grammar_setup_installers", [])
    if setup and (not installers or any(gate_grammar.check_setup_line(line, installers) is not None for line in setup)):
        raise Stop(2, "usage or config error")
    attested = Counter(setup)
    env = {name: os.environ[name] for name in (*ENV_ALLOW, *watch.get("env_pass", ())) if name in os.environ}
    deadline = time.monotonic() + watch["wait_seconds"]
    base = [watch["forge_cli"], repo, pr]
    while True:
        state = call(base + ["status", head], env, deadline)
        if not isinstance(state, dict) or set(state) != {"head", "checks", "unresolved_threads"}:
            raise Stop(10, "needs a human")
        if not isinstance(state["head"], str) or not re.fullmatch(r"[0-9a-f]{40}", state["head"]):
            raise Stop(10, "needs a human")
        if state["head"] != head:
            raise Stop(4, "head moved")
        checks = state["checks"]
        threads = state["unresolved_threads"]
        if not isinstance(checks, dict) or type(threads) is not int or not 0 <= threads <= MAX_THREADS:
            raise Stop(10, "needs a human")
        values = [checks.get(name) for name in watch["required_checks"]]
        if any(value not in ("green", "red", "pending") for value in values):
            raise Stop(10, "needs a human")
        if "red" in values:
            raise Stop(1, "check failed")
        if watch["threads"] == "refuse" and threads:
            raise Stop(3, "threads unresolved")
        if "pending" not in values:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Stop(5, "timed out")
        time.sleep(min(1, remaining))
    # Re-read immediately before the atomic pinned merge. The adapter must enforce the pin too.
    latest = call(base + ["head"], env, deadline)
    if not isinstance(latest, dict) or set(latest) != {"head"} or not isinstance(latest["head"], str) or not re.fullmatch(r"[0-9a-f]{40}", latest["head"]):
        raise Stop(10, "needs a human")
    if latest["head"] != head:
        raise Stop(4, "head moved")
    protected = watch["protect_paths"]
    def normalize_entries(entries):
        return [(posixpath.normpath(item.rstrip("/")), item.endswith("/")) for item in entries]

    normalized = normalize_entries(protected)
    baseline = normalize_entries(["config.toml", "scripts/merge_watch.py", "scripts/gate_grammar.py",
                                  "scripts/gate_yaml.py", "scripts/gh_adapter.py"])

    def is_protected(path):
        path = posixpath.normpath(path)
        return any(path == item or (directory and (item == "." or path.startswith(item + "/")))
                   for item, directory in normalized + baseline)

    def is_dir_protected(path):
        path = posixpath.normpath(path)
        return any(directory and (item == "." or path == item or path.startswith(item + "/"))
                   for item, directory in normalized)

    def is_dir_entry(path):
        return any(directory and posixpath.normpath(path) == item for item, directory in normalized)

    if protected:
        changed = call(base + ["changed", head], env, deadline)
        if (not isinstance(changed, dict) or set(changed) != {"head", "changes"}
                or not isinstance(changed["head"], str)
                or not re.fullmatch(r"[0-9a-f]{40}", changed["head"])
                or changed["head"] != head or not isinstance(changed["changes"], list)
                or len(changed["changes"]) > 1000
                or any(not valid_change(change) for change in changed["changes"])):
            raise Stop(10, "needs a human")
        if any(is_protected(path) for change in changed["changes"]
               for path in (change["path"], change.get("previous_path", change["path"]))):
            if allowance is None:
                raise Stop(11, "gate files changed, needs a human")
            notices.append(NOTICE_MESSAGES[0])
    def read_gate_file(path):
        if not config.valid_relative_path(path, 200) or path.endswith("/"):
            raise Stop(10, "needs a human")
        try:
            item = call(base + ["gatefiles", path, head], env, deadline)
        except Stop as exc:
            if exc.code == 5:
                raise Stop(10, "needs a human") from None
            raise
        if (not isinstance(item, dict) or set(item) != {"head", "path", "content"}
                or item["head"] != head or item["path"] != path
                or not isinstance(item["content"], str)):
            raise Stop(10, "needs a human")
        content = item["content"]
        try:
            size = len(content.encode("utf-8"))
        except UnicodeError:
            raise Stop(10, "needs a human") from None
        if ("\x00" in content or size > watch["grammar_max_bytes"]
                or len(content.splitlines()) > watch["grammar_max_lines"]):
            raise Stop(10, "needs a human")
        return content

    contents = [read_gate_file(path) for path in watch["gate_files"]]
    scripts = []
    consumed = Counter()
    pending_refusal = None
    for content in contents:
        try:
            refusal, found, used = gate_grammar.scan_workflow(
                content, watch["grammar_interpreters"], watch["grammar_flags"],
                is_protected, is_dir_protected, is_dir_entry, watch["grammar_max_lines"], watch["grammar_max_bytes"], attested - consumed, installers)
        except Exception:  # noqa: BLE001 - Unexpected check failures must refuse
            refusal, found, used = ("workflow shape", "internal"), [], Counter()
        except (SystemExit, KeyboardInterrupt):
            raise Stop(10, "needs a human") from None
        consumed.update(used)
        if refusal is not None:
            klass = refusal[0] if refusal[0] in ("workflow shape", "expression", "shell syntax",
                                                  "unsupported command", "unprotected script") else "workflow shape"
            pending_refusal = klass
            continue
        for path in found:
            if path not in scripts:
                scripts.append(path)
                if len(scripts) > 16:
                    raise Stop(12, "gate workflow refused: unsupported command; needs a human")
    if pending_refusal is not None:
        raise Stop(12, REFUSAL_MESSAGES[pending_refusal])
    if consumed != attested:
        raise Stop(2, "usage or config error")
    for line in setup:
        if consumed[line]:
            notices.append(NOTICE_MESSAGES[1])
            consumed[line] -= 1
    for path in scripts:
        read_gate_file(path)
    result = call(base + ["merge", watch["method"], head], env, deadline)
    if not isinstance(result, dict) or set(result) != {"merged"} or result["merged"] is not True:
        raise Stop(10, "needs a human")
    sys.stdout.write("\n".join([*notices, "merged"]) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    try:
        run()
    except (Stop, Exception, SystemExit, KeyboardInterrupt) as exc:  # noqa: BLE001
        if merge_started:
            code, message = 13, EXIT_MESSAGES[13][0]
        elif isinstance(exc, Stop):
            code, message = exc.code, exc.message
        else:
            code, message = 10, EXIT_MESSAGES[10][0]
        print(message, file=sys.stderr)
        sys.exit(code)
