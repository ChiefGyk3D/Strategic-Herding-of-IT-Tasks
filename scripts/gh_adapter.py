#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""GitHub CLI adapter for the merge watcher."""
import base64
import binascii
import json
import os
import re
import resource
import signal
import subprocess
import sys
import tempfile
import time

TIMEOUT = 30
LIMIT = 1048576
HEAD = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}/(?!-{1}|\.{1,2}$)[A-Za-z0-9._-]{1,100}")
QUERY = 'query($o:String!,$n:String!,$p:Int!,$c:String){repository(owner:$o,name:$n){pullRequest(number:$p){headRefOid reviewThreads(first:100,after:$c){pageInfo{hasNextPage endCursor} nodes{isResolved isOutdated}}}}}'


def require(condition):
    if not condition:
        raise ValueError


def path_ok(path, limit):
    return (isinstance(path, str) and 1 <= len(path) <= limit
            and re.fullmatch(r"[A-Za-z0-9._/-]+", path) is not None
            and all(part not in ("", "..") for part in path.split("/")))


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def limit_file():
    _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    cap = LIMIT if hard == resource.RLIM_INFINITY else min(LIMIT, hard)
    resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap))


def gh(args, parse=True):
    env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR", "GH_PROMPT_DISABLED", "GH_NO_UPDATE_NOTIFIER", "GH_NO_EXTENSION_UPDATE_NOTIFIER") if key in os.environ}
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen(["gh", *args], stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                   env=env, shell=False, preexec_fn=limit_file, start_new_session=True)  # noqa: PLW1509
        deadline = time.monotonic() + TIMEOUT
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
            process.wait(timeout=1)
        require(not timed_out and process.returncode == 0 and out.tell() < LIMIT and err.tell() < LIMIT)
        out.seek(0)
        raw = out.read(LIMIT)
    if not parse:
        return None
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False))


def valid_head(value):
    return isinstance(value, str) and HEAD.fullmatch(value) is not None


def status(repo, pr, head):
    checks = {}
    ids = set()
    expected = None
    for page in range(1, 11):
        data = gh(["api", f"repos/{repo}/commits/{head}/check-runs?per_page=100&filter=latest&page={page}"])
        require(isinstance(data, dict) and type(data.get("total_count")) is int and data["total_count"] >= 0 and isinstance(data.get("check_runs"), list))
        if expected is None:
            expected = data["total_count"]
        require(data["total_count"] == expected)
        runs = data["check_runs"]
        require(len(runs) <= 100)
        for run in runs:
            require(isinstance(run, dict) and isinstance(run.get("name"), str) and len(run["name"]) <= 200 and isinstance(run.get("status"), str) and "conclusion" in run and (run["conclusion"] is None or isinstance(run["conclusion"], str)))
            require(type(run.get("id")) is int and run["id"] not in ids)
            ids.add(run["id"])
            state = "pending" if run["status"] != "completed" else "green" if run["conclusion"] == "success" else "red"
            name = run["name"]
            if name not in checks or {"green": 0, "pending": 1, "red": 2}[state] > {"green": 0, "pending": 1, "red": 2}[checks[name]]:
                checks[name] = state
            require(len(checks) <= 500)
        require(len(ids) <= expected)
        if len(ids) == expected:
            break
        require(len(runs) == 100)
    else:
        raise ValueError
    owner, name = repo.split("/")
    cursor = None
    seen = set()
    total = 0
    current = None
    for _ in range(20):
        args = ["api", "graphql", "-f", "query=" + QUERY, "-f", "o=" + owner, "-f", "n=" + name, "-F", "p=" + pr]
        if cursor is not None:
            args += ["-f", "c=" + cursor]
        data = gh(args)
        require(isinstance(data, dict) and "errors" not in data)
        pull = data["data"]["repository"]["pullRequest"]
        require(isinstance(pull, dict) and valid_head(pull["headRefOid"]))
        if current is None:
            current = pull["headRefOid"]
        require(current == pull["headRefOid"])
        threads = pull["reviewThreads"]
        info, nodes = threads["pageInfo"], threads["nodes"]
        require(isinstance(nodes, list) and len(nodes) <= 100 and isinstance(info, dict) and type(info["hasNextPage"]) is bool and (info["endCursor"] is None or isinstance(info["endCursor"], str)))
        for node in nodes:
            require(isinstance(node, dict) and type(node["isResolved"]) is bool and type(node["isOutdated"]) is bool)
            total += not node["isResolved"]
        if not info["hasNextPage"]:
            return {"head": current, "checks": checks, "unresolved_threads": total}
        cursor = info["endCursor"]
        require(isinstance(cursor, str) and cursor and cursor not in seen)
        seen.add(cursor)
    raise ValueError


def changed(repo, pr, head):
    def view():
        data = gh(["pr", "view", pr, "--repo", repo, "--json", "headRefOid,baseRefOid"])
        require(isinstance(data, dict) and valid_head(data.get("headRefOid")) and valid_head(data.get("baseRefOid")))
        return data["headRefOid"], data["baseRefOid"]

    first_head, base = view()
    require(first_head == head)
    data = gh(["api", f"repos/{repo}/compare/{base}...{head}?per_page=100"])
    require(isinstance(data, dict) and data.get("status") in ("ahead", "diverged", "identical", "behind") and type(data.get("total_commits")) is int and 0 <= data["total_commits"] <= 250 and isinstance(data.get("files"), list))
    rows = data["files"]
    require(len(rows) < 300)
    changes = []
    for row in rows:
        require(isinstance(row, dict) and path_ok(row.get("filename"), 300))
        kind = row.get("status")
        require(kind in ("added", "removed", "modified", "changed", "renamed", "copied"))
        item = {"status": {"removed": "deleted", "changed": "modified"}.get(kind, kind), "path": row["filename"]}
        if kind in ("renamed", "copied"):
            require(path_ok(row.get("previous_filename"), 300))
            item["previous_path"] = row["previous_filename"]
        changes.append(item)
    require(view() == (first_head, base))
    return {"head": head, "changes": changes}


def gatefile(repo, path, head):
    data = gh(["api", f"repos/{repo}/contents/{path}?ref={head}"])
    require(isinstance(data, dict) and data.get("type") == "file" and data.get("encoding") == "base64" and type(data.get("size")) is int and 0 <= data["size"] <= 262144 and isinstance(data.get("content"), str))
    raw = base64.b64decode(data["content"].replace("\n", ""), validate=True)
    require(len(raw) == data["size"] and b"\0" not in raw)
    return {"head": head, "path": path, "content": raw.decode("utf-8")}


def run(args):
    require(len(args) >= 3)
    repo, pr, command, *rest = args
    require(REPO.fullmatch(repo) and re.fullmatch(r"[1-9][0-9]{0,19}", pr))
    require(command in ("head", "status", "changed", "gatefiles", "merge"))
    require(len(rest) == {"head": 0, "status": 1, "changed": 1, "gatefiles": 2, "merge": 2}[command])
    if command != "head":
        require(valid_head(rest[-1]))
    if command == "gatefiles":
        require(path_ok(rest[0], 200))
    if command == "merge":
        require(rest[0] in ("merge", "squash", "rebase"))
    if command == "head":
        data = gh(["pr", "view", pr, "--repo", repo, "--json", "headRefOid"])
        require(isinstance(data, dict) and valid_head(data.get("headRefOid")))
        return {"head": data["headRefOid"]}
    if command == "status":
        return status(repo, pr, rest[0])
    if command == "changed":
        return changed(repo, pr, rest[0])
    if command == "gatefiles":
        return gatefile(repo, *rest)
    gh(["pr", "merge", pr, "--repo", repo, "--" + rest[0], "--match-head-commit", rest[1]], parse=False)
    data = gh(["pr", "view", pr, "--repo", repo, "--json", "state,headRefOid,mergeCommit"])
    require(isinstance(data, dict) and data.get("state") == "MERGED" and data.get("headRefOid") == rest[1] and isinstance(data.get("mergeCommit"), dict) and valid_head(data["mergeCommit"].get("oid")))
    return {"merged": True}


if __name__ == "__main__":
    try:
        require(sum(bool(os.environ.get(key)) for key in ("GH_TOKEN", "GITHUB_TOKEN")) == 1 and not ("GH_TOKEN" in os.environ and "GITHUB_TOKEN" in os.environ))
        with tempfile.TemporaryDirectory() as config:
            os.chmod(config, 0o700)
            os.environ.update(GH_CONFIG_DIR=config, GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1", GH_NO_EXTENSION_UPDATE_NOTIFIER="1")
            answer = json.dumps(run(sys.argv[1:]), ensure_ascii=True, separators=(",", ":"))
        require(len(answer.encode()) < 65536)
        print(answer)
    except (ValueError, KeyError, TypeError, IndexError, OSError, UnicodeError, RecursionError, subprocess.SubprocessError, binascii.Error):
        print("needs a human", file=sys.stderr)
        sys.exit(1)
