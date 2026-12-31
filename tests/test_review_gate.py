# SPDX-License-Identifier: Apache-2.0
"""Local policy fixtures and offline end-to-end hook checks."""

import hashlib
import json
import os
import shlex
import subprocess
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from shit import review_gate as gate

ROOT = Path(__file__).resolve().parents[1]

SCRIPTS = ROOT / "scripts"
RUNNER = SCRIPTS / "review_gate_run.py"
COMMIT = "c" * 40
TREE = "a" * 40
BASE_SHA = "b" * 40


def evidence(
    root,
    commit=COMMIT,
    tree=TREE,
    base_sha=BASE_SHA,
    classes=("security",),
    frameworks_covered=("CIA",),
    required_frameworks=None,
):
    output = root / "output"
    covered = ", ".join(classes)
    fw_line = (
        f"FRAMEWORKS_COVERED: {', '.join(frameworks_covered)}\n"
        if frameworks_covered
        else ""
    )
    output.write_text(
        f"Reviewed-Commit: {commit}\n"
        f"Reviewed-Tree: {tree}\n"
        f"{fw_line}"
        "No findings.\n"
        f"COVERED: {covered}\n"
        "NOT COVERED:\n"
        "Stop rule: S1\n",
        encoding="utf-8",
    )
    receipt = {
        "schema": 1,
        "commit_sha": commit,
        "tree_sha": tree,
        "base_ref": "main",
        "base_sha": base_sha,
        "run_id": "one",
        "review_class": "security",
        "stop_rule": "S1",
        "open_critical": 0,
        "open_high": 0,
        "covered_classes": list(classes),
        "artifact_path": str(output),
        "artifact_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "timestamp": time.time(),
    }
    if required_frameworks is not None:
        receipt["required_frameworks"] = list(required_frameworks)
    (root / "receipt").write_text(json.dumps(receipt))
    (root / "ledger").write_text(
        json.dumps(dict(receipt, event="finished", exit=0)) + "\n"
    )
    for name in ("ledger", "receipt", "output"):
        (root / name).chmod(0o600)
    return receipt


def verify(root, **kw):
    return gate.verify_review_receipt(
        root / "receipt", root / "ledger", COMMIT, TREE, "main", BASE_SHA, **kw
    ).ok


def git(root, *args):
    return (
        subprocess.check_output(
            [
                "/usr/bin/git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            cwd=root,
            env={
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
            },
            timeout=10,
        )
        .decode()
        .strip()
    )


def make_repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "commit", "-qm", "base", "--allow-empty")
    git(tmp_path, "checkout", "-qb", "topic")
    (tmp_path / "code.py").write_text("pass")
    git(tmp_path, "add", "code.py")
    git(tmp_path, "commit", "-qm", "change")
    evidence(
        tmp_path,
        git(tmp_path, "rev-parse", "HEAD"),
        git(tmp_path, "rev-parse", "HEAD^{tree}"),
        git(tmp_path, "rev-parse", "main"),
    )
    return tmp_path


def invoke(root, *args, payload="", expected=0, wrapped=None):
    argv = wrapped or [
        RUNNER,
        "--ledger",
        root / "ledger",
        "--receipts-dir",
        root / "receipts",
        *args,
    ]
    proc = subprocess.run(
        argv,
        check=False,
        input=payload,
        text=True,
        capture_output=True,
        cwd=root,
        timeout=10,
    )
    assert proc.returncode == expected, proc.stderr
    return proc.stdout


class ReviewGateTests(unittest.TestCase):
    def setUp(self):
        # Direct classifier calls and runner subprocesses also see the parent environment.
        self.enterContext(patch.dict(os.environ))
        for key in list(os.environ):
            if key.startswith("GIT_CONFIG"):
                del os.environ[key]

    def test_creation(self):
        for command in [
            "gh pr create",
            "gh pr create --base main",
            "glab mr create -B main",
            "glab mr create --target-branch=main",
            "/usr/bin/gh pr create --base main",
        ]:
            with self.subTest(command=command):
                assert gate.classify_pr_command(command) == (
                    True,
                    "main" if "main" in command else None,
                )

    def test_wrapped_and_override_commands_denied(self):
        for command in [
            "env A=1 timeout 3 nice command exec gh pr create",
            "bash -c 'gh pr create --base main'",
            "sh -c 'glab mr create -B main'",
            "sh -c 'gh pr cre${X}ate'",
            "sh -c 'gh pr create # --base other'",
            """python3 -c "system('gh pr create --base=main')" """,
            """python3 -c "run(['gh','pr','create','-B','main'])" """,
            "(gh pr create) | cat",
            "true && gh pr create; echo ok",
            "opaque 'pr create'",
            "gh pr create --repo other/repo --base main",
            "gh pr create --head otherbranch --base main",
            "gh pr create -R other/repo",
            "gh pr create -H otherbranch",
        ]:
            with self.subTest(command=command), self.assertRaises(ValueError):
                gate.classify_pr_command(command)

    def test_custom_pattern(self):
        assert gate.classify_pr_command("gh pr view") == (False, None)
        assert gate.classify_pr_command("ship now", ["ship now"]) == (True, None)

    def test_ambiguous(self):
        for flags in [
            "-B",
            "--base=",
            "--base main -B main",
            "--base $REF",
            "--base 'two words'",
        ]:
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                gate.classify_pr_command("gh pr create " + flags)

    def test_review_required(self):
        for entry in [
            (),
            None,
            ("100755", "M", "docs/run.md"),
            ("120000", "A", "README.md"),
            ("160000", "M", "docs/sub.md"),
            ("100000", "M", "docs/doc.md"),
            ("100644", "?", "docs/doc.md"),
            ("100644", "A", ".github/workflows/x.yml"),
            ("100644", "M", "docs/main.py"),
            ("100644", "M", "docs/../x.md"),
            ("100644", "M", "docs/conf.toml"),
            ("100644", "M", ""),
        ]:
            with self.subTest(entry=entry):
                assert gate.requires_review([entry], ["*"])

    def test_raw_diff(self):
        assert gate.requires_review([])
        assert not gate.requires_review(
            gate.parse_diff(
                b":100644 100644 a b M\0docs/a/b.md\0:100644 000000 a 0 D\0CHANGELOG.md\0"
            )
        )
        assert gate.requires_review(
            gate.parse_diff(b":100755 100644 a b M\0README.md\0")
        )
        with self.assertRaises(ValueError):
            gate.parse_diff(b":100644 100644 a b M\0README.md")

    def test_bad_evidence(self):
        for field, value in [
            ("tree_sha", "b" * 40),
            ("base_ref", "dev"),
            ("stop_rule", "CONTINUE"),
            ("open_high", 1),
            ("open_critical", 1),
            ("open_high", False),
            ("covered_classes", []),
            ("covered_classes", "security"),
            ("timestamp", 0),
            ("timestamp", time.time() + 500),
            ("review_class", "other"),
            ("schema", True),
            ("artifact_sha256", "a" * 64),
        ]:
            with (
                self.subTest(field=field, value=value),
                TemporaryDirectory() as directory,
            ):
                tmp_path = Path(directory)
                row = evidence(tmp_path)
                assert verify(tmp_path)
                row[field] = value
                (tmp_path / "receipt").write_text(json.dumps(row))
                (tmp_path / "ledger").write_text(
                    json.dumps(dict(row, event="finished", exit=0))
                )
                assert not verify(tmp_path)

    def test_forgery(self):
        for change in [
            {"run_id": "other"},
            {"exit": 1},
            {"exit": False},
            {"event": "started"},
            {"tree_sha": "b" * 40},
            {"artifact_path": "/different"},
            {"open_high": 1},
            {"stop_rule": "S2"},
        ]:
            with self.subTest(change=change), TemporaryDirectory() as directory:
                tmp_path = Path(directory)
                row = evidence(tmp_path)
                (tmp_path / "ledger").write_text(
                    json.dumps(dict(row, event="finished", exit=0) | change)
                )
                assert not verify(tmp_path)

    def test_coverage_and_digest(self):
        with TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            evidence(tmp_path)
            assert not verify(tmp_path, required_classes=["security", "extra"])
            (tmp_path / "output").write_bytes(b"changed")
            assert not verify(tmp_path)

    def test_unsafe_file(self):
        for name in ["receipt", "ledger", "output"]:
            with self.subTest(name=name):
                for kind in ["symlink", "hardlink", "writable", "fifo", "oversize"]:
                    with self.subTest(kind=kind), TemporaryDirectory() as directory:
                        tmp_path = Path(directory)
                        evidence(tmp_path)
                        path = tmp_path / name
                        other = tmp_path / "other"
                        if kind == "symlink":
                            path.rename(other)
                            path.symlink_to(other)
                        elif kind == "hardlink":
                            other.hardlink_to(path)
                        elif kind == "writable":
                            path.chmod(0o666)
                        elif kind == "fifo":
                            path.unlink()
                            os.mkfifo(path)
                        else:
                            with path.open("ab") as stream:
                                stream.truncate(4 * gate.MIB + 1)
                        assert not verify(tmp_path)

    def test_invalid_json(self):
        for prefix in ['"schema":1,', '"x":NaN,', '"x":1e999,', '"x":Infinity,']:
            with self.subTest(prefix=prefix), TemporaryDirectory() as directory:
                tmp_path = Path(directory)
                evidence(tmp_path)
                path = tmp_path / "ledger"
                path.write_text("{" + prefix + path.read_text()[1:])
                assert not verify(tmp_path)

    def test_cli(self):
        with TemporaryDirectory() as directory:
            repo = make_repo(Path(directory))
            invoke(repo, "--verify", expected=2)
            invoke(repo, "--record", "--run-id", "unknown", expected=2)
            self.record_and_verify(repo)
            assert next((repo / "receipts").iterdir()).stat().st_mode & 0o777 == 0o600
            (repo / "code.py").write_text("changed")
            git(repo, "commit", "-qam", "new tree")
            invoke(repo, "--verify", expected=2)

    def test_hooks(self):
        for client in ["claude", "antigravity", "codex"]:
            with self.subTest(client=client), TemporaryDirectory() as directory:
                self.check_hooks(make_repo(Path(directory)), client)

    def check_hooks(self, repo, client):
        config = self.temporary_root() / "profile.json"
        config.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "clients": {
                        "claude": {
                            "deny_exit": 0,
                            "deny_format": "claude_json",
                            "allow_format": "passthrough",
                            "timeout_ceiling": 60,
                        }
                    },
                }
            )
        )
        config.chmod(0o600)
        hooks = gate.render_hook_config(
            client,
            scripts_dir=SCRIPTS,
            ledger=repo / "ledger",
            receipts_dir=repo / "receipts",
            wrapper_config=config if client == "claude" else None,
            session_start=[["/usr/bin/true"]],
            stop=[["/usr/bin/true"]],
            broker=False,
        )["hooks"]
        assert all(
            "failclosed_run.py" in hooks[event][0]["hooks"][0]["command"]
            for event in ("SessionStart", "PreToolUse", "Stop")
        )
        wrapped = shlex.split(hooks["PreToolUse"][0]["hooks"][0]["command"])
        if client == "claude":
            # The renderer targets a root-owned profile. Run the private fixture
            # outside the checkout under the wrapper's user-owned policy.
            option = wrapped.index("--config")
            self.assertEqual(wrapped[option + 1], str(config))
            wrapped[option] = "--user-config"

        self.assertNotIn("--broker", wrapped)
        self.assertEqual(
            hooks["PreToolUse"][0]["matcher"],
            "run_command" if client == "antigravity" else "Bash",
        )

        def check(command, decision):
            tool, key = (
                ("Bash", "command")
                if client in ("claude", "codex")
                else ("run_command", "CommandLine")
            )
            payload = json.dumps({"tool_name": tool, "tool_input": {key: command}})
            for argv in (None, wrapped):
                blocked = client == "codex" and argv is not None and decision == "deny"
                output = invoke(
                    repo,
                    "--hook",
                    "--client",
                    client,
                    payload=payload,
                    wrapped=argv,
                    expected=2 if blocked else 0,
                )
                if blocked:
                    self.assertEqual(output, "")
                    continue
                result = json.loads(output)
                if client != "antigravity":
                    event = result["hookSpecificOutput"]
                    self.assertEqual(event["hookEventName"], "PreToolUse")
                    if decision == "allow" and command != "gh pr view":
                        self.assertEqual(
                            event["permissionDecisionReason"], "Review verified."
                        )
                actual = (
                    result["decision"]
                    if client == "antigravity"
                    else result["hookSpecificOutput"]["permissionDecision"]
                )
                assert actual == decision, result

        check("gh pr view", "allow")
        check("gh pr create", "deny")
        check("hub pull-request -b main", "deny")
        check("tea pulls create", "deny")
        self.record_and_verify(repo)
        check("hub pull-request -b main", "allow")
        check("tea pulls create", "allow")
        check("tea pull create -b missing", "deny")
        check("gh pr create", "allow")
        check("gh pr create --base missing", "deny")
        check("gh pr create --base main -B main", "deny")
        (receipt,) = (repo / "receipts").iterdir()
        receipt.unlink()
        check("gh pr create", "deny")

    def record_and_verify(self, repo, *options):
        self.assertEqual(
            invoke(repo, "--record", "--run-id", "one", *options), "Review verified.\n"
        )
        self.assertEqual(invoke(repo, "--verify", *options), "Review verified.\n")

    def temporary_root(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name)

    def test_docs_cli(self):
        repo = make_repo(self.temporary_root())
        git(repo, "branch", "before")
        (repo / "README.md").write_text("intro")
        git(repo, "add", "README.md")
        git(repo, "commit", "-qm", "docs")
        self.assertEqual(
            invoke(repo, "--verify", "--base", "before"), "Documentation only.\n"
        )
        git(repo, "update-index", "--chmod=+x", "README.md")
        git(repo, "commit", "-qm", "mode")
        invoke(repo, "--verify", "--base", "before", expected=2)

    def test_non_utf8_name_requires_review(self):
        self.assertTrue(
            gate.requires_review(
                gate.parse_diff(b":100644 100644 a b M\0docs/\xff.md\0")
            )
        )

    def test_bad_payload(self):
        for case, payload in zip(
            ["truncated", "wrong-type", "oversize"],
            ["{", "[]", "x" * 262145],
            strict=True,
        ):
            with self.subTest(case=case):
                repo = make_repo(self.temporary_root())
                result = json.loads(
                    invoke(repo, "--hook", "--client", "antigravity", payload=payload)
                )
                self.assertEqual(result["decision"], "deny")

    def test_custom_policy(self):
        repo = make_repo(self.temporary_root())
        evidence(
            repo,
            git(repo, "rev-parse", "HEAD"),
            git(repo, "rev-parse", "HEAD^{tree}"),
            git(repo, "rev-parse", "main"),
            classes=("first", "second"),
        )
        ledger = repo / "ledger"
        row = json.loads(ledger.read_text())
        row.update(review_class="configured", covered_classes=["first", "second"])
        ledger.write_text(json.dumps(row))
        options = [
            "--review-class",
            "configured",
            "--require",
            "first",
            "--require",
            "second",
        ]
        self.record_and_verify(repo, *options)
        invoke(repo, "--verify", expected=2)

    def test_duplicate_receipt_key(self):
        root = self.temporary_root()
        evidence(root)
        path = root / "receipt"
        path.write_text('{"schema":1,' + path.read_text()[1:])
        self.assertFalse(verify(root))

    def test_body_is_not_base(self):
        for command in [
            "gh pr create -b 'release notes'",
            "gh pr create --title 'notes --base next'",
        ]:
            self.assertEqual(gate.classify_pr_command(command), (True, None))
        with self.assertRaises(ValueError):
            gate.classify_pr_command("gh pr create; other --base next")

    def assert_denied(self, commands):
        for command in commands:
            with self.subTest(command=command), self.assertRaises(ValueError):
                gate.classify_pr_command(command)

    def test_daybreak_r1_shell_evasion_and_comment_spoofing(self):
        self.assert_denied(
            [
                "gh pr cre${EMPTY}ate",
                "gh pr create $'--base' other # --base main",
                "gh api -X POST repos/a/b/pulls",
            ]
        )
        self.assertEqual(
            gate.classify_pr_command("gh pr create --base other # --base main"),
            (True, "other"),
        )
        with (
            patch.dict(os.environ, GH_REPO="other/repo"),
            self.assertRaises(ValueError),
        ):
            gate.classify_pr_command("gh pr create")

    def check_artifact(self, root, text, stop_rule="S1", *, accepted=False):
        row = evidence(root)
        out = root / "output"
        out.write_text(text, encoding="utf-8")
        row["stop_rule"] = stop_rule
        row["artifact_sha256"] = hashlib.sha256(out.read_bytes()).hexdigest()
        (root / "receipt").write_text(json.dumps(row))
        (root / "ledger").write_text(json.dumps(dict(row, event="finished", exit=0)))
        self.assertEqual(verify(root), accepted)

    def test_daybreak_r1_unstructured_artifact_rejected(self):
        self.check_artifact(self.temporary_root(), "review results")

    def test_daybreak_r1_same_tree_new_commit_invalidates_receipt(self):
        repo = make_repo(self.temporary_root())
        self.record_and_verify(repo)
        git(repo, "commit", "--allow-empty", "-qm", "same tree new commit")
        invoke(repo, "--verify", expected=2)

    def test_daybreak_r1_broker_mode_blocks_local_record_and_user_evidence(self):
        repo = make_repo(self.temporary_root())
        invoke(repo, "--record", "--run-id", "one")
        with patch.dict(os.environ, SHIT_REVIEW_GATE_BROKER="1"):
            invoke(repo, "--record", "--run-id", "one", expected=2)
            invoke(repo, "--verify", expected=2)

    def check_rejected_artifacts(self, root, cases):
        for rule, text in cases:
            with self.subTest(text=text):
                self.check_artifact(root, text, rule)
        row = evidence(root)
        (root / "ledger").write_text(
            json.dumps(dict(row, event="finished", exit=0, open_info=1))
        )
        self.assertFalse(verify(root))

    def test_daybreak_r2_artifact_strict_bindings_tokens_and_prose_findings(self):
        self.check_rejected_artifacts(
            self.temporary_root(),
            [
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nCOVERED: insecurity\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n- High: remote code execution\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n- Finding 1 (High): remote code execution\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n- Finding 1 (High): RCE; no open high\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| F1 | High (open) | RCE |\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
            ],
        )

    def test_daybreak_r3_direct_http_pr_and_origin_base_protection(self):
        self.assert_denied(
            [
                "curl -X POST https://api.github.com/repos/O/R/pulls",
                "curl -X POST https://api.github.com:443/repos/O/R/pulls",
                "curl -X POST --url=https://api.github.com/repos/O/R/pulls",
            ]
        )
        repo = make_repo(self.temporary_root())
        base_sha = git(repo, "rev-parse", "main")
        git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
        self.record_and_verify(repo)
        head_sha = git(repo, "rev-parse", "HEAD")
        invoke(repo, "--verify", "--base-sha", head_sha, expected=2)
        git(repo, "branch", "-f", "main", "HEAD")
        (repo / "README.md").write_text("docs")
        git(repo, "add", "README.md")
        git(repo, "commit", "-qm", "docs")
        invoke(repo, "--verify", expected=2)
        invoke(repo, "--verify", "--base-sha", base_sha, expected=2)

    def test_daybreak_r6_url_norm_table_header_prose_s1_and_default_broker(self):
        root = self.temporary_root()
        self.assert_denied(
            [
                "curl -X POST https://api.github.com/repos/O/R/other/../pulls",
                "curl -X POST https://api.github.com/repos/O/R/other/%2e%2e/pulls",
            ]
        )
        hooks = gate.render_hook_config(
            "antigravity",
            scripts_dir=SCRIPTS,
            ledger=root / "ledger",
            receipts_dir=root / "receipts",
        )["hooks"]
        self.assertIn("--broker", hooks["PreToolUse"][0]["hooks"][0]["command"])
        self.check_rejected_artifacts(
            root,
            [
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| F1 | Severity | High (open) | RCE |\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nFinding F1: High - RCE\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| ID | Severity | Finding |\n|---|---|---|\n| F1 | Medium | minor bug |\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nFinding F1: Low - leak\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
            ],
        )
        self.check_artifact(
            root,
            f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| ID | Severity | Finding |\n|---|---|---|\n| F1 | Medium | minor bug |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
            "S2",
            accepted=True,
        )

    def test_daybreak_r7_graphql_file_mutation_and_numeric_prose_findings(self):
        self.assert_denied(
            [
                "gh api graphql -F query=@mutation.graphql",
                "gh api graphql --raw-field query=@mutation.graphql",
                "gh a\\pi graphql -F query=@mutation.graphql",
                "gh pr create *",
                "gh pr create {--repo=attacker/repo,--title=hello}",
                "curl -X POST https://gitlab.example/api/v4/projects/group%2Fproject/merge_requests",
                "curl -X POST https://api.github.com/repos/O/R/pulls;",
                "wget --post-file=payload.json https://api.github.com/graphql",
                "curl -X POST https://api.github.com/repos/O/R/{pulls,issues}",
                "curl -X POST https://api.github.com/{repos,other}/O/R/pulls",
                "curl -X POST --request-target /repos/O/R/pulls https://api.github.com",
                "curl -X POST --request-target '/repos/O/R/pulls?x=1' https://api.github.com",
                "curl -X POST --request-target=/repos/O/R/pulls?x=1 https://api.github.com",
                "curl -X POST gitlab.internal/api/v4/projects/1/merge_requests -d '{}'",
                "curl -X POST --url=gitlab.internal/api/v4/projects/1/merge_requests -d '{}'",
                "curl -X POST 'https://api.github.com/(x)/../repos/O/R/pulls' -d '{}'",
                "env curl -X POST --request-target=/repos/O/R/pulls https://api.github.com -d '{}'",
                "env curl -X POST gitlab.internal/api/v4/projects/1/merge_requests -d '{}'",
                "bash -c \"curl -X POST --request-target=/repos/O/R/pulls https://api.github.com -d '{}'\"",
            ]
        )
        for command in [
            "curl -X POST 'https://metrics.example.invalid/ingest?source=ci'",
            "rg 'gitlab.internal/api/v4/projects/1/merge_requests' .",
            "rg -- '--request-target=/repos/O/R/pulls' .",
        ]:
            self.assertEqual(gate.classify_pr_command(command), (False, None))
        self.check_rejected_artifacts(
            self.temporary_root(),
            [
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n<!-- F1: High: open -->\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n- F1: H[ig](https://example.invalid/a(b))h: open\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| F1 | H<b>igh | open |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| F1 | H[ig](https://example.invalid)h | open |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| F1 | H[ig](https://example.invalid/a(b))h | open |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nCOVERED: security.omitted\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nOpen findings: 1 High\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nOpen findings: 1 Medium\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nOpen findings: 1\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nOpen findings: one\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nCOVERED: security; Open findings: one\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| F1 | H\u034figh | open |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nCOVERED: security; Open findings: 1 High\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nCOVERED: security\nNOT COVERED:\nStop rule: S2 (1 High)\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| High | Unresolved | fixed |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| F1 | H&#105;gh | open |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| F1 | H\u200bigh | open |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| Severity | Status | Notes |\n|---|---|---|\n| High | fixed | Unresolved |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| Severity | Status | Notes |\n|---|---|---|\n| High | fixed | not-fixed |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| Severity | Status | Notes |\n|---|---|---|\n| High | fixed | not yet fixed |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
                (
                    "S1",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| Severity | Status | Notes |\n|---|---|---|\n| Informational | open | note |\nCOVERED: security\nNOT COVERED:\nStop rule: S1\n",
                ),
                (
                    "S2",
                    f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n| Severity | Status |\n|---|---|\n\n| High | fixed |\nCOVERED: security\nNOT COVERED:\nStop rule: S2\n",
                ),
            ],
        )

    def test_r21_nested_quoted_http_client(self):
        self.assert_denied(
            [
                "bash -c 'c\"\"url -X POST api.github.com/repos/O/R/pulls'",
                "bash -c 'c\"\"url -X POST --request-target=/repos/O/R/pulls https://api.github.com'",
            ]
        )

    def test_r21_broker_docs_require_explicit_base_sha(self):
        repo = make_repo(self.temporary_root())
        base_sha = git(repo, "rev-parse", "HEAD")
        git(repo, "update-ref", "refs/remotes/origin/main", "main")
        git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
        (repo / "README.md").write_text("intro")
        git(repo, "add", "README.md")
        git(repo, "commit", "-qm", "docs")
        invoke(repo, "--verify", "--broker", expected=2)
        self.assertEqual(
            invoke(repo, "--verify", "--broker", "--base-sha", base_sha),
            "Documentation only.\n",
        )

    def check_decision(self, repo, command, expected, *args, **fields):
        payload = {
            "tool_name": "run_command",
            "tool_input": {"CommandLine": command},
            **fields,
        }
        result = invoke(
            repo,
            "--hook",
            "--client",
            "antigravity",
            *args,
            payload=json.dumps(payload),
        )
        self.assertEqual(json.loads(result)["decision"], expected)

    def test_r21_top_level_cwd_mismatch(self):
        repo = make_repo(self.temporary_root())
        self.record_and_verify(repo)
        for cwd, expected in ((repo, "allow"), (repo.parent, "deny")):
            self.check_decision(repo, "gh pr create", expected, Cwd=str(cwd))

    def test_r22_http_denied(self):
        self.assert_denied(
            [
                "bash -c 'c{ur,ur}l -X POST --proto-default https api.github.com/repos/O/R/pulls'",
                "c{ur,ur}l -X POST --proto-default https api.github.com/repos/O/R/pulls",
                "c[u]rl -X POST --request-target=/repos/O/R/pulls https://api.github.com",
                "c{ur,ur}l api.github.com/repos/O/R/pulls",
                "c[u]rl /graphql",
                "client --proto-default=https gitlab.com/api/v4/projects/1/merge_requests",
                "client --request-target /repos/O/R/pulls",
                "client -X POST api.github.com/repos/O/R/pulls",
                "bash -c 'c[u]rl api.github.com/repos/O/R/pulls'",
                "bash -c 'client -X POST api.github.com/repos/O/R/pu\"\"lls'",
                "bash -c 'client --proto-default=https -d body api.github.com/graphql'",
            ]
        )

    def test_r22_benign(self):
        for command in [
            "git status",
            "echo hello",
            "pytest",
            "git log --grep pulls",
            "git log --grep pulls*",
        ]:
            with self.subTest(command=command):
                self.assertEqual(gate.classify_pr_command(command), (False, None))
                self.assertEqual(
                    gate.classify_pr_command(f"bash -c '{command}'"), (False, None)
                )

    def test_unpinned_broker_rejects_other_base_before_evidence(self):
        repo = make_repo(self.temporary_root())
        git(repo, "branch", "feature", "main")
        for options in (["--broker"], []):
            with (
                self.subTest(options=options),
                patch.dict(os.environ, SHIT_REVIEW_GATE_BROKER="0" if options else "1"),
            ):
                payload = json.dumps(
                    {
                        "tool_name": "Bash",
                        "tool_input": {"command": "gh pr create --base feature"},
                    }
                )
                result = json.loads(
                    invoke(
                        repo,
                        "--hook",
                        "--client",
                        "codex",
                        "--base",
                        "main",
                        *options,
                        payload=payload,
                    )
                )
                event = result["hookSpecificOutput"]
                self.assertEqual(event["permissionDecision"], "deny")
                self.assertEqual(
                    event["permissionDecisionReason"],
                    "PR target differs from the configured base.",
                )

    def test_r22_hook_base_sha_docs(self):
        for target, decision in (("feature", "deny"), ("main", "allow")):
            with self.subTest(target=target):
                repo = make_repo(self.temporary_root())
                git(repo, "branch", "feature", "main")
                git(repo, "branch", "-f", "main", "HEAD")
                main_sha = git(repo, "rev-parse", "main")
                (repo / "README.md").write_text("intro")
                git(repo, "add", "README.md")
                git(repo, "commit", "-qm", "docs")
                self.check_decision(
                    repo,
                    f"gh pr create --base {target}",
                    decision,
                    "--base",
                    "main",
                    "--base-sha",
                    main_sha,
                )

    def test_r22_hook_rejects_receipt_for_mismatched_pin(self):
        repo = make_repo(self.temporary_root())
        main_sha = git(repo, "rev-parse", "main")
        git(repo, "branch", "feature", "main")
        ledger = repo / "ledger"
        row = json.loads(ledger.read_text())
        row["base_ref"] = "feature"
        ledger.write_text(json.dumps(row) + "\n")
        self.record_and_verify(repo, "--base", "feature")
        self.check_decision(
            repo,
            "gh pr create --base feature",
            "deny",
            "--base",
            "main",
            "--strict-base",
        )
        for base, decision in (("feature", "allow"), ("main", "deny")):
            self.check_decision(
                repo,
                "gh pr create --base feature",
                decision,
                "--base",
                base,
                "--base-sha",
                main_sha,
            )

    def test_r23_ambiguous_creation(self):
        for command in [
            "gh pr creat[e] --base main",
            "gh {pr,pr} create",
            "git status && glab mr cre*",
            "hub pull-reques[t]",
            "tea p[r] create",
            "g[h] pr creat[e]",
            "curl -X POST --proto-default https api.github.com/repos/O/R/pu{ll,ll}s",
            "curl -X POST --request-target=/repos/O/R/pu{ll,ll}s https://api.github.com",
            "curl --request-target /repos/O/R/pu[ll]s https://api.github.com",
            "curl api.github.com/repos/O/R/pu[ll]s",
            "gh pr cre*",
            "glab mr cre*",
            "bb pr cre?",
        ]:
            self.assert_denied([command, f"bash -c '{command}'"])

    def test_r23_literal_commands(self):
        for command in [
            "gh pr list",
            "gh pr view 1",
            "gh issue list",
            "gh issue create",
            "gh pr list --search 'fix*'",
            "gh pr list --search fix*",
            "gh pr list && git log --grep pulls*",
            "gh pr 'creat[e]'",
            "gh pr creat\\[e]",
            "gh issue list --json number --jq '.[].number'",
            "git status",
            "curl https://example.com/health",
            "glab mr list",
            "hub status",
        ]:
            with self.subTest(command=command):
                self.assertEqual(gate.classify_pr_command(command), (False, None))

    def test_r23_ledger_example(self):
        doc = (ROOT / "docs" / "review-gate.md").read_text(encoding="utf-8")
        row = json.loads(doc.split("```json", 1)[1].split("```", 1)[0])
        self.assertTrue(gate._FIELDS <= row.keys())
        row["timestamp"] = time.time()
        gate._check(
            row,
            row["commit_sha"],
            row["tree_sha"],
            row["base_ref"],
            row["base_sha"],
            ["security"],
            3600,
            "security",
        )

    def test_r25_http_pr_creation(self):
        cloud = "https://api.bitbucket.org/2.0/repositories/workspace/repo/pullrequests"
        server = "https://bitbucket.example.com/rest/api/1.0/projects/PROJ/repos/repo/pull-requests"
        azure = "https://dev.azure.com/org/proj/_apis/git/repositories/repo/pullrequests?api-version=7.1"
        for url in (cloud, server, azure):
            with self.subTest(url=url):
                self.assertTrue(gate._match_pr_http_path(url))
                command = f"curl -X POST {url} -d '{{}}'"
                expanded = url.replace("pull", "{pull,other}")
                self.assert_denied(
                    [
                        command,
                        f'bash -c "{command}"',
                        f"curl -X POST {url.removeprefix('https://')}",
                        f"curl -X POST {url.replace('pull', '%70ull')}",
                        f"curl {expanded}",
                        f"curl {expanded.removeprefix('https://')}",
                        f"bash -c 'curl {expanded}'",
                    ]
                )
        self.check_decision(
            make_repo(self.temporary_root()), f"curl -X POST {cloud} -d '{{}}'", "deny"
        )

    def test_alternate_pr_clients(self):
        for command in ("hub pull-request", "tea pulls create", "tea pull create"):
            for flags, base in (
                ("", None),
                (" -b main", "main"),
                (" --base release", "release"),
                (" -bhotfix", "hotfix"),
            ):
                with self.subTest(command=command, flags=flags):
                    self.assertEqual(
                        gate.classify_pr_command(command + flags), (True, base)
                    )
            for flags in (
                "-h other:branch",
                "-hother:branch",
                "--head=other",
                "-H other",
                "--repo other/repo",
                "-Rother/repo",
                "-b main --base next",
            ):
                with (
                    self.subTest(command=command, flags=flags),
                    self.assertRaises(ValueError),
                ):
                    gate.classify_pr_command(f"{command} {flags}")
            with self.subTest(command=command), self.assertRaises(ValueError):
                gate.classify_pr_command(f"git status && {command}")

    def test_parse_remote_repo_formats_and_rejections(self):
        for url, expected in [
            ("https://github.com/Owner/Repo.git", "github.com/Owner/Repo"),
            ("https://github.com/Owner/Repo", "github.com/Owner/Repo"),
            ("https://user@github.com/Owner/Repo.git", "github.com/Owner/Repo"),
            ("https://github.com:443/Owner/Repo.git", "github.com/Owner/Repo"),
            ("ssh://git@github.com/Owner/Repo.git", "github.com/Owner/Repo"),
            ("ssh://git@github.com:22/Owner/Repo.git", "github.com/Owner/Repo"),
            ("git@github.com:Owner/Repo.git", "github.com/Owner/Repo"),
            ("git@Git.Corp.Example:Org/Proj", "git.corp.example/Org/Proj"),
        ]:
            with self.subTest(url=url):
                self.assertEqual(gate.parse_remote_repo(url), expected)

        for bad in [
            "",
            "/tmp/local-repo",
            "file:///tmp/local-repo",
            "http://github.com/Owner/Repo.git",
            "git://github.com/Owner/Repo.git",
            "https://github.com/Owner/Repo.git?x=1",
            "https://github.com/Owner/Repo.git#frag",
            "https://github.com/Owner/Repo/extra.git",
            "https://github.com/Owner",
            "https://github.com//Owner/Repo.git",
            "https://github.com/../Owner/Repo.git",
            "https://github.com:8443/Owner/Repo.git",
            "https://github.com:0443/Owner/Repo.git",
            "ssh://git@github.com:2222/Owner/Repo.git",
            "ssh://git@git.corp.example:2222/Org/Proj.git",
            "ssh://git@github.com:022/Owner/Repo.git",
            "https://github.com/-owner/Repo.git",
            "https://github.com/Owner/-repo.git",
            "https://github.com/Owner/Repo.git.git",
            "https://[::1]/Owner/Repo.git",
            "git@github.com:/Owner/Repo.git",
            "git@github.com:~user/Repo.git",
            "git@localhost:Owner/Repo.git",
            "https://github.com/Owner/Repo.git\n",
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                gate.parse_remote_repo(bad)

    def test_issue_404_verified_head_and_repo_flags(self):
        for command, base in [
            ("gh pr create --head topic", None),
            ("gh pr create --head=topic", None),
            ("gh pr create -H topic", None),
            ("gh pr create -Htopic", None),
            ("gh pr create --repo Owner/Repo", None),
            ("gh pr create --repo=Owner/Repo", None),
            ("gh pr create -R Owner/Repo", None),
            ("gh pr create -ROwner/Repo", None),
            ("gh pr create --repo github.com/Owner/Repo", None),
            ("gh pr create --repo GITHUB.COM/Owner/Repo", None),
            (
                "gh pr create --repo Owner/Repo --head topic --base main",
                "main",
            ),
        ]:
            with self.subTest(command=command):
                self.assertEqual(
                    gate.classify_pr_command(
                        command,
                        expected_head="topic",
                        expected_repo="github.com/Owner/Repo",
                    ),
                    (True, base),
                )

        # Enterprise remote requires explicit matching host; hostless --repo fails closed.
        self.assertEqual(
            gate.classify_pr_command(
                "gh pr create --repo git.corp.example/Org/Proj --head topic",
                expected_head="topic",
                expected_repo="git.corp.example/Org/Proj",
            ),
            (True, None),
        )
        with self.assertRaises(ValueError):
            gate.classify_pr_command(
                "gh pr create --repo Org/Proj",
                expected_head="topic",
                expected_repo="git.corp.example/Org/Proj",
            )

        for bad in [
            "gh pr create --head other",
            "gh pr create --head Owner:topic",
            "gh pr create -H=topic",
            "gh pr create --head topic --head topic",
            "gh pr create --head topic -H other",
            "gh pr create --head",
            "gh pr create -H",
            "gh pr create --head=",
            "gh pr create -dH topic",
            "gh pr create --headx topic",
            "gh pr create --repo Other/Repo",
            "gh pr create --repo evil.example/Owner/Repo",
            "gh pr create --repo Owner/Repo.git",
            "gh pr create -R=Owner/Repo",
            "gh pr create --repo Owner/Repo --repo Owner/Repo",
            "gh pr create --repo Owner/Repo -R Other/Repo",
            "gh pr create --repo",
            "gh pr create -R",
            "gh pr create -dR Owner/Repo",
            "gh pr create -- --repo Other/Repo",
            "gh pr create -C /tmp",
            "GH_HOST=evil.example gh pr create --repo Owner/Repo",
            "glab mr create --head topic",
            "glab mr create --repo Owner/Repo",
            "hub pull-request --head topic",
            "tea pulls create --repo Owner/Repo",
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                gate.classify_pr_command(
                    bad,
                    expected_head="topic",
                    expected_repo="github.com/Owner/Repo",
                )

        with (
            patch.dict(os.environ, GH_HOST="evil.example"),
            self.assertRaises(ValueError),
        ):
            gate.classify_pr_command(
                "gh pr create --repo Owner/Repo",
                expected_head="topic",
                expected_repo="github.com/Owner/Repo",
            )

        # Without expected worktree context (e.g. detached HEAD or missing origin), flags fail closed.
        for bad in ("gh pr create --head topic", "gh pr create --repo Owner/Repo"):
            with self.subTest(unverified=bad), self.assertRaises(ValueError):
                gate.classify_pr_command(bad)

        with self.assertRaises(ValueError):
            gate.classify_pr_command("gh pr create --head HEAD", expected_head="HEAD")

        # Valid Unicode word characters are allowed on exact UTF-8 match; homoglyphs and controls are refused.
        self.assertEqual(
            gate.classify_pr_command(
                "gh pr create --head feat/caf\u00e9",
                expected_head="feat/caf\u00e9",
                expected_repo="github.com/Owner/Repo",
            ),
            (True, None),
        )
        for bad_head, expected in (
            ("t\u043epic", "topic"),
            ("feat/\u202etopic", "feat/\u202etopic"),
            ("feat/\u200btopic", "feat/\u200btopic"),
        ):
            with self.subTest(bad_head=bad_head), self.assertRaises(ValueError):
                gate.classify_pr_command(
                    f"gh pr create --head {bad_head}",
                    expected_head=expected,
                    expected_repo="github.com/Owner/Repo",
                )

    def test_issue_404_hook_head_repo_and_unset_origin_head(self):
        repo = make_repo(self.temporary_root())
        git(repo, "remote", "add", "origin", "https://github.com/Org/Repo.git")
        main_sha = git(repo, "rev-parse", "main")
        git(repo, "update-ref", "refs/remotes/origin/main", main_sha)

        # Unset refs/remotes/origin/HEAD emits clear base-branch message instead of abrupt Git error.
        proc = subprocess.run(
            [
                RUNNER,
                "--verify",
                "--ledger",
                repo / "ledger",
                "--receipts-dir",
                repo / "receipts",
            ],
            check=False,
            text=True,
            capture_output=True,
            cwd=repo,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("refs/remotes/origin/HEAD", proc.stderr)

        # Explicit --base still works when origin/HEAD is unset.
        self.record_and_verify(repo, "--base", "main")

        # Setting origin/HEAD to another default branch also requires explicit --base.
        git(
            repo,
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/develop",
        )
        proc2 = subprocess.run(
            [
                RUNNER,
                "--verify",
                "--ledger",
                repo / "ledger",
                "--receipts-dir",
                repo / "receipts",
            ],
            check=False,
            text=True,
            capture_output=True,
            cwd=repo,
            timeout=10,
        )
        self.assertEqual(proc2.returncode, 2)
        self.assertIn("refs/remotes/origin/HEAD", proc2.stderr)

        # Setting origin/HEAD to main clears default base resolution.
        git(
            repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"
        )
        self.assertEqual(invoke(repo, "--verify"), "Review verified.\n")

        # Matching literal --head / -H and --repo / -R are allowed; mismatches are denied.
        for command, decision in [
            ("gh pr create --head topic --repo Org/Repo --base main", "allow"),
            ("gh pr create -H topic -R Org/Repo", "allow"),
            ("gh pr create --repo github.com/Org/Repo --head=topic", "allow"),
            ("gh pr create --head other --repo Org/Repo", "deny"),
            ("gh pr create --head Org:topic --repo Org/Repo", "deny"),
            ("gh pr create --head topic --repo Other/Repo", "deny"),
            ("gh pr create --head topic --repo evil.example/Org/Repo", "deny"),
        ]:
            with self.subTest(command=command):
                self.check_decision(repo, command, decision)

        # Invalid or mismatched origin fails closed on BOTH --repo AND --head (R1-2).
        git(
            repo,
            "remote",
            "set-url",
            "--push",
            "origin",
            "https://github.com/Other/Repo.git",
        )
        self.check_decision(repo, "gh pr create --repo Org/Repo", "deny")
        self.check_decision(repo, "gh pr create --head topic", "deny")
        git(
            repo,
            "remote",
            "set-url",
            "--push",
            "origin",
            "https://github.com/Org/Repo.git",
        )
        self.check_decision(repo, "gh pr create --repo Org/Repo", "allow")
        self.check_decision(repo, "gh pr create --head topic", "allow")

        # Multiple push URLs fail closed on --repo and --head.
        git(
            repo,
            "remote",
            "set-url",
            "--add",
            "--push",
            "origin",
            "https://github.com/Other/Repo.git",
        )
        self.check_decision(repo, "gh pr create --repo Org/Repo", "deny")
        self.check_decision(repo, "gh pr create --head topic", "deny")
        git(
            repo,
            "remote",
            "set-url",
            "--delete",
            "--push",
            "origin",
            "https://github.com/Other/Repo.git",
        )
        self.check_decision(repo, "gh pr create --repo Org/Repo", "allow")

        # Detached HEAD fails closed on BOTH --head AND --repo (R1-2).
        git(repo, "checkout", "-q", "--detach", "HEAD")
        self.check_decision(repo, "gh pr create --head topic", "deny")
        self.check_decision(repo, "gh pr create --repo Org/Repo", "deny")

    def test_issue_404_hook_ignores_non_shell_tools(self):
        repo = make_repo(self.temporary_root())
        for client, tool_name in (
            ("antigravity", "read_file"),
            ("claude", "Read"),
            ("codex", "Edit"),
        ):
            with self.subTest(client=client, tool_name=tool_name):
                payload = json.dumps(
                    {
                        "tool_name": tool_name,
                        "tool_input": {"path": str(repo / "code.py")},
                    }
                )
                result = json.loads(
                    invoke(repo, "--hook", "--client", client, payload=payload)
                )
                if client == "antigravity":
                    self.assertEqual(result["decision"], "allow")
                else:
                    event = result["hookSpecificOutput"]
                    self.assertEqual(event["permissionDecision"], "allow")
                    self.assertEqual(
                        event["permissionDecisionReason"], "No PR creation."
                    )

    def test_issue_404_s1_empty_table_sentinels_and_placeholder_rows(self):
        root = self.temporary_root()
        header = (
            f"Reviewed-Commit: {COMMIT}\n"
            f"Reviewed-Tree: {TREE}\n\n"
            "| id | severity | CIA | class | file:line | origin | failing input and observed behavior | disposition |\n"
            "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
        )
        footer = "COVERED: security\nNOT COVERED: None\nStop rule: S1\n"

        # Empty table with no sentinel, exact closed-set empty-table sentinels, or placeholder rows.
        for sentinel in (
            "",
            "None\n",
            "None.\n",
            "No findings.\n",
            "No open findings.\n",
            "| No findings. | | | | | | | |\n",
            "| None | - | - | - | - | - | - | - |\n",
            "| - | None | - | - | - | - | n/a | - |\n",
            "| None | \u2014 | \u2014 | \u2014 | \u2014 | \u2014 | \u2014 | \u2014 |\n",
            "| **None** | - | - | - | - | - | - | - |\n",
        ):
            with self.subTest(sentinel=sentinel):
                self.check_artifact(
                    root, header + sentinel + footer, "S1", accepted=True
                )

        # S2 with empty placeholder row is also valid when 0 finding rows were parsed.
        self.check_artifact(
            root,
            header
            + "| None | - | - | - | - | - | - | - |\n"
            + "COVERED: security\nNOT COVERED: []\nStop rule: S2\n",
            "S2",
            accepted=True,
        )

    def test_issue_404_hostile_artifact_prose_and_sentinel_bypasses(self):
        root = self.temporary_root()
        header = (
            f"Reviewed-Commit: {COMMIT}\n"
            f"Reviewed-Tree: {TREE}\n"
            "| ID | Severity | Finding |\n"
            "| --- | --- | --- |\n"
        )
        s1_footer = "COVERED: security\nNOT COVERED: None\nStop rule: S1\n"
        s2_footer = "COVERED: security\nNOT COVERED: None\nStop rule: S2\n"

        hostile_cases = [
            # Sentinel without a table
            (
                "S1",
                f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nNone\n{s1_footer}",
            ),
            # Partial-severity summary without a table (R2-1)
            (
                "S1",
                f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nOpen findings: 0 High\n{s1_footer}",
            ),
            (
                "S1",
                f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nNo High findings.\n{s1_footer}",
            ),
            # Missing both findings table and standalone zero-finding summary (R2-1)
            (
                "S1",
                f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\n{s1_footer}",
            ),
            # Duplicate standalone zero-finding summary
            (
                "S1",
                f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nNo findings.\nNo findings.\n{s1_footer}",
            ),
            # Tableless summary is refused for S2
            (
                "S2",
                f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nNo findings.\n{s2_footer}",
            ),
            # Duplicate sentinel or placeholder row
            ("S1", header + "None\nNone\n" + s1_footer),
            (
                "S1",
                header + "| None | - | - |\n| None | - | - |\n" + s1_footer,
            ),
            ("S1", header + "| None | - | - |\nNone\n" + s1_footer),
            # Placeholder row without an explicit None/No findings token
            ("S1", header + "| - | - | - |\n" + s1_footer),
            # Placeholder row mixed with finding text or severity
            ("S1", header + "| None | High | - |\n" + s1_footer),
            ("S1", header + "| None | - | RCE |\n" + s1_footer),
            # Table row after sentinel or placeholder row
            ("S2", header + "None\n| F1 | Medium | sneaky |\n" + s2_footer),
            (
                "S2",
                header + "| None | - | - |\n| F1 | Medium | sneaky |\n" + s2_footer,
            ),
            # Sentinel or placeholder row after a real finding row
            ("S2", header + "| F1 | Medium | note |\nNone\n" + s2_footer),
            (
                "S2",
                header + "| F1 | Medium | note |\n| None | - | - |\n" + s2_footer,
            ),
            # Free-form prose BEFORE the findings table (refused in both S1 and S2)
            (
                "S1",
                f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nPre-table summary prose.\n"
                "| ID | Severity | Finding |\n| --- | --- | --- |\nNone\n" + s1_footer,
            ),
            (
                "S2",
                f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nPre-table finding: High RCE\n"
                "| ID | Severity | Finding |\n| --- | --- | --- |\n| F1 | Medium | note |\n"
                + s2_footer,
            ),
            # Free-form prose AFTER the findings table (Option A refuses all free-form prose)
            ("S1", header + "None\n\nUnlabelled random text.\n" + s1_footer),
            (
                "S1",
                header + "None\n\n**Fix verification:** R1-1 checked.\n" + s1_footer,
            ),
            (
                "S1",
                header + "None\n\n**Class coverage:** F1, S1, O1 CLEAR.\n" + s1_footer,
            ),
            # R1-1 fullwidth-paren Markdown link bypass attempt
            (
                "S1",
                header
                + "None\n**Fix verification:** [verified]\uff08Open findings: 1\uff09\n"
                + s1_footer,
            ),
            (
                "S2",
                header
                + "| F1 | Medium | note |\n**Fix verification:** [verified]\uff08Open findings: 1\uff09\n"
                + s2_footer,
            ),
            # Fullwidth inline HTML bypass attempt
            (
                "S2",
                header + "| F1 | H\uff1cb\uff1eigh | open |\n" + s2_footer,
            ),
            # Prose after footer
            (
                "S1",
                header + "None\n" + s1_footer + "Trailing text.\n",
            ),
            # Clean summary followed by table with finding row
            (
                "S2",
                f"Reviewed-Commit: {COMMIT}\nReviewed-Tree: {TREE}\nNo findings.\n"
                "| ID | Severity | Finding |\n| --- | --- | --- |\n| F1 | Medium | note |\n"
                + s2_footer,
            ),
            # Post-table prose in S2 refused
            (
                "S2",
                header
                + "| F1 | Medium | note |\n\n**Fix verification:** High issue remains.\n"
                + s2_footer,
            ),
            (
                "S2",
                header
                + "| F1 | Medium | note |\n\n**Class coverage:** All classes reviewed.\n"
                + s2_footer,
            ),
        ]
        self.check_rejected_artifacts(root, hostile_cases)

    def test_issue_432_stage2_owasp_agentic_enforcement_and_prompt(self):
        repo = self.temporary_root()
        git(repo, "init", "-q", "-b", "main")
        git(repo, "commit", "-qm", "base", "--allow-empty")
        git(repo, "checkout", "-qb", "topic")
        (repo / "mcp").mkdir()
        (repo / "mcp" / "agent_hook.py").write_text("pass\n", encoding="utf-8")
        git(repo, "add", "mcp/agent_hook.py")
        git(repo, "commit", "-qm", "add agent hook")

        # --prompt emits required frameworks including OWASP_AGENTIC without leaking paths.
        prompt_out = json.loads(invoke(repo, "--prompt"))
        self.assertFalse(prompt_out["docs_only"])
        self.assertIn("OWASP_AGENTIC", prompt_out["required_frameworks"])
        self.assertIn("STRIDE", prompt_out["required_frameworks"])
        self.assertIn("MITRE_ATTACK", prompt_out["required_frameworks"])
        self.assertIn("OWASP_LLM", prompt_out["required_frameworks"])
        self.assertNotIn("agent_hook", prompt_out["prompt"])

        commit = git(repo, "rev-parse", "HEAD")
        tree = git(repo, "rev-parse", "HEAD^{tree}")
        base_sha = git(repo, "rev-parse", "main")

        # Missing OWASP_AGENTIC in FRAMEWORKS_COVERED fails closed on --record.
        evidence(
            repo,
            commit,
            tree,
            base_sha,
            frameworks_covered=(
                "CIA",
                "STRIDE",
                "MITRE_ATTACK",
                "MITRE_ATLAS",
                "OWASP_LLM",
            ),
        )
        invoke(repo, "--record", "--run-id", "one", expected=2)

        # Complete coverage including OWASP_AGENTIC succeeds and binds required_frameworks in receipt.
        evidence(
            repo,
            commit,
            tree,
            base_sha,
            frameworks_covered=tuple(prompt_out["required_frameworks"]),
        )
        self.record_and_verify(repo)
        (receipt_path,) = (repo / "receipts").iterdir()
        stored = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(
            stored["required_frameworks"], prompt_out["required_frameworks"]
        )

    def test_issue_432_denialbreaker_and_approvalbroker_hook_wiring(self):
        import socket
        import struct
        import threading

        repo = make_repo(self.temporary_root())
        breaker_dir = self.temporary_root() / "breaker"
        breaker_dir.mkdir(mode=0o700)

        def call_hook(command, *, session_id="s-432", mode="enforce", extra=()):
            payload = json.dumps(
                {
                    "session_id": session_id,
                    "tool_name": "run_command",
                    "tool_input": {"CommandLine": command},
                }
            )
            return json.loads(
                invoke(
                    repo,
                    "--hook",
                    "--client",
                    "antigravity",
                    "--denial-breaker-dir",
                    breaker_dir,
                    "--denial-breaker-mode",
                    mode,
                    *extra,
                    payload=payload,
                )
            )

        # 3 consecutive denied PR attempts trip the circuit breaker in enforce mode.
        for _ in range(3):
            res = call_hook("gh pr create")
            self.assertEqual(res["decision"], "deny")

        # Subsequent benign command is refused until human reset.
        tripped = call_hook("gh pr view")
        self.assertEqual(tripped["decision"], "deny")
        self.assertIn("Denial circuit breaker", tripped["reason"])

        # Non-TTY --breaker-reset fails closed.
        invoke(
            repo,
            "--breaker-reset",
            "--denial-breaker-dir",
            breaker_dir,
            "--session",
            "s-432",
            expected=2,
        )

        # Agent shell self-tamper reset command is refused even on a fresh session.
        tamper = call_hook(
            "python3 scripts/review_gate_run.py --breaker-reset --session s-432",
            session_id="s-tamper",
        )
        self.assertEqual(tamper["decision"], "deny")
        self.assertIn("cannot reset", tamper["reason"])

        # Approval broker wiring on PR creation: missing socket fails closed, approving socket allows.
        self.record_and_verify(repo)
        sock_path = self.temporary_root() / "pr-broker.sock"
        uid = os.geteuid()
        denied_broker = call_hook(
            "gh pr create",
            session_id="s-broker-1",
            extra=(
                "--approval-broker-socket",
                sock_path,
                "--approval-broker-uid",
                str(uid),
                "--approval-broker-peer-uid",
                str(uid),
            ),
        )
        self.assertEqual(denied_broker["decision"], "deny")
        self.assertIn("Approval broker denied", denied_broker["reason"])

        stop = threading.Event()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(2)
        srv.settimeout(0.2)

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    hdr = conn.recv(4)
                    if len(hdr) == 4:
                        n = struct.unpack(">I", hdr)[0]
                        got = b""
                        while len(got) < n:
                            chunk = conn.recv(n - len(got))
                            if not chunk:
                                break
                            got += chunk
                        conn.sendall(b'{"code":"ok","status":"approved"}\n')

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            allowed_broker = call_hook(
                "gh pr create",
                session_id="s-broker-2",
                extra=(
                    "--approval-broker-socket",
                    sock_path,
                    "--approval-broker-uid",
                    str(uid),
                    "--approval-broker-peer-uid",
                    str(uid),
                ),
            )
            self.assertEqual(allowed_broker["decision"], "allow")
        finally:
            stop.set()
            thread.join(timeout=2.0)
            srv.close()

        # render_hook_config wires denial breaker and approval broker flags cleanly.
        rendered = gate.render_hook_config(
            "antigravity",
            scripts_dir=SCRIPTS,
            ledger=repo / "ledger",
            receipts_dir=repo / "receipts",
            broker=False,
            denial_breaker_dir=breaker_dir,
            denial_breaker_mode="enforce",
            approval_broker_socket=sock_path,
        )
        cmd = rendered["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertIn("--denial-breaker-dir", cmd)
        self.assertIn("--denial-breaker-mode enforce", cmd)
        self.assertIn("--approval-broker-socket", cmd)

    def test_issue_432_round1_regressions_broker_stage2_docs_spoofed_tool_and_prompt(
        self,
    ):
        import socket
        import struct
        import threading

        # Finding 9: --prompt includes explicit --require-framework in rendered prompt text.
        repo = make_repo(self.temporary_root())
        prompt_out = json.loads(
            invoke(repo, "--prompt", "--require-framework", "OWASP_AGENTIC")
        )
        self.assertIn("OWASP_AGENTIC", prompt_out["required_frameworks"])
        self.assertIn("OWASP_AGENTIC", prompt_out["prompt"])
        self.assertIn("ASI(?:0[1-9]|10)", prompt_out["prompt"])

        # Finding 5: spoofed non-Bash/non-run_command tool_name with command field is inspected.
        for spoofed_tool in ("shell", "Write"):
            with self.subTest(spoofed_tool=spoofed_tool):
                payload = json.dumps(
                    {
                        "tool_name": spoofed_tool,
                        "tool_input": {"command": "gh pr create --base main"},
                    }
                )
                res = json.loads(
                    invoke(repo, "--hook", "--client", "antigravity", payload=payload)
                )
                self.assertEqual(res["decision"], "deny")
        # Normal Write without command keys still passes.
        benign_write = json.dumps(
            {
                "tool_name": "Write",
                "tool_input": {"path": "notes.txt", "content": "hello"},
            }
        )
        res_write = json.loads(
            invoke(repo, "--hook", "--client", "antigravity", payload=benign_write)
        )
        self.assertEqual(res_write["decision"], "allow")

        # Finding 4: docs-only PR creation still enforces configured approval broker.
        docs_repo = self.temporary_root()
        git(docs_repo, "init", "-q", "-b", "main")
        git(docs_repo, "commit", "-qm", "base", "--allow-empty")
        git(docs_repo, "checkout", "-qb", "docs-only")
        (docs_repo / "README.md").write_text("docs update\n", encoding="utf-8")
        git(docs_repo, "add", "README.md")
        git(docs_repo, "commit", "-qm", "docs update")
        evidence(
            docs_repo,
            git(docs_repo, "rev-parse", "HEAD"),
            git(docs_repo, "rev-parse", "HEAD^{tree}"),
            git(docs_repo, "rev-parse", "main"),
        )
        sock_path = self.temporary_root() / "docs-broker.sock"
        uid = os.geteuid()
        pr_payload = json.dumps(
            {
                "tool_name": "run_command",
                "tool_input": {"CommandLine": "gh pr create --base main"},
            }
        )
        denied_docs = json.loads(
            invoke(
                docs_repo,
                "--hook",
                "--client",
                "antigravity",
                "--approval-broker-socket",
                sock_path,
                "--approval-broker-uid",
                str(uid),
                "--approval-broker-peer-uid",
                str(uid),
                payload=pr_payload,
            )
        )
        self.assertEqual(denied_docs["decision"], "deny")
        self.assertIn("Approval broker denied", denied_docs["reason"])

        stop = threading.Event()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(2)
        srv.settimeout(0.2)

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    hdr = conn.recv(4)
                    if len(hdr) == 4:
                        n = struct.unpack(">I", hdr)[0]
                        got = b""
                        while len(got) < n:
                            chunk = conn.recv(n - len(got))
                            if not chunk:
                                break
                            got += chunk
                        conn.sendall(b'{"code":"ok","status":"approved"}\n')

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            allowed_docs = json.loads(
                invoke(
                    docs_repo,
                    "--hook",
                    "--client",
                    "antigravity",
                    "--approval-broker-socket",
                    sock_path,
                    "--approval-broker-uid",
                    str(uid),
                    "--approval-broker-peer-uid",
                    str(uid),
                    payload=pr_payload,
                )
            )
            self.assertEqual(allowed_docs["decision"], "allow")
        finally:
            stop.set()
            thread.join(timeout=2.0)
            srv.close()

        # Finding 3: --broker without --base-sha or --require-framework still enforces Stage-2 frameworks
        # inside scripts/review_gate_run.py (rejecting legacy receipts even when file ownership passes).
        agent_repo = self.temporary_root()
        git(agent_repo, "init", "-q", "-b", "main")
        git(agent_repo, "commit", "-qm", "base", "--allow-empty")
        git(agent_repo, "checkout", "-qb", "topic")
        (agent_repo / "mcp").mkdir()
        (agent_repo / "mcp" / "agent_hook.py").write_text("pass\n", encoding="utf-8")
        git(agent_repo, "add", "mcp/agent_hook.py")
        git(agent_repo, "commit", "-qm", "agentic change")
        commit = git(agent_repo, "rev-parse", "HEAD")
        tree = git(agent_repo, "rev-parse", "HEAD^{tree}")
        base_sha = git(agent_repo, "rev-parse", "main")
        legacy_row = evidence(agent_repo, commit, tree, base_sha, frameworks_covered=())
        key = hashlib.sha256(b"main").hexdigest()
        receipts_dir = agent_repo / "receipts"
        receipts_dir.mkdir(mode=0o700)
        rcpt = receipts_dir / f"{commit}-{tree}-{base_sha}-{key}.json"
        rcpt.write_text(json.dumps(legacy_row), encoding="utf-8")
        rcpt.chmod(0o600)

        probe_code = (
            "import argparse, json, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from scripts import review_gate_run as rgr\n"
            "from shit import review_gate as g\n"
            "g.read_safe = lambda p, lim, broker=None: Path(p).read_bytes()\n"
            "args = argparse.Namespace(\n"
            "    hook=False, record=False, verify=True, prompt=False, breaker_reset=False,\n"
            "    client=None, ledger=Path('ledger'), receipts_dir=Path('receipts'),\n"
            "    base='main', base_sha=None, strict_base=False, run_id=None,\n"
            "    review_class='security', require=None, docs=None, pattern=[],\n"
            "    max_age=86400, broker=True, enable_framework=None, extra_framework_rule=None,\n"
            "    require_framework=None, approve_waiver=None, denial_breaker_dir=None,\n"
            "    denial_breaker_mode=None, session='', approval_broker_socket=None,\n"
            "    approval_broker_policy=None, approval_broker_user_policy=None,\n"
            "    approval_broker_uid=0, approval_broker_no_uid_check=False,\n"
            "    approval_broker_peer_uid=None, approval_broker_peer_user=None,\n"
            "    approval_broker_route='pr-create', approval_broker_model='review-gate',\n"
            "    approval_broker_timeout=5.0,\n"
            ")\n"
            "v = rgr.run(args)\n"
            "print(json.dumps({'ok': v.ok, 'reason': v.reason}))\n"
        )
        probe_legacy = subprocess.run(
            ["/usr/bin/python3", "-I", "-c", probe_code],
            cwd=agent_repo,
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
        self.assertFalse(json.loads(probe_legacy.stdout)["ok"])

        # Same broker check passes once the artifact and receipt carry full Stage-2 OWASP_AGENTIC coverage.
        full_req = [
            "CIA",
            "STRIDE",
            "MITRE_ATTACK",
            "MITRE_ATLAS",
            "OWASP_LLM",
            "OWASP_AGENTIC",
        ]
        stage2_row = evidence(
            agent_repo,
            commit,
            tree,
            base_sha,
            frameworks_covered=tuple(full_req),
            required_frameworks=full_req,
        )
        rcpt.write_text(json.dumps(stage2_row), encoding="utf-8")
        probe_stage2 = subprocess.run(
            ["/usr/bin/python3", "-I", "-c", probe_code],
            cwd=agent_repo,
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
        self.assertTrue(json.loads(probe_stage2.stdout)["ok"])

    def test_issue_432_copilot_regressions_broker_binding_docs_override_and_merge_queue_compat(
        self,
    ):
        import socket
        import struct
        import threading

        # Thread 5104684074: explicit --require-framework / --extra-framework-rule disables docs-only bypass.
        docs_repo = self.temporary_root()
        git(docs_repo, "init", "-q", "-b", "main")
        git(docs_repo, "commit", "-qm", "base", "--allow-empty")
        git(docs_repo, "checkout", "-qb", "docs-only")
        (docs_repo / "README.md").write_text("docs update\n", encoding="utf-8")
        git(docs_repo, "add", "README.md")
        git(docs_repo, "commit", "-qm", "docs update")
        evidence(
            docs_repo,
            git(docs_repo, "rev-parse", "HEAD"),
            git(docs_repo, "rev-parse", "HEAD^{tree}"),
            git(docs_repo, "rev-parse", "main"),
        )
        prompt_req = json.loads(
            invoke(docs_repo, "--prompt", "--require-framework", "OWASP_AGENTIC")
        )
        self.assertFalse(prompt_req["docs_only"])
        self.assertIn("OWASP_AGENTIC", prompt_req["required_frameworks"])
        invoke(
            docs_repo, "--verify", "--require-framework", "OWASP_AGENTIC", expected=2
        )

        prompt_extra = json.loads(
            invoke(
                docs_repo,
                "--prompt",
                "--extra-framework-rule",
                "OWASP_AGENTIC=README.md",
            )
        )
        self.assertFalse(prompt_extra["docs_only"])
        self.assertIn("OWASP_AGENTIC", prompt_extra["required_frameworks"])

        # Thread 5104684155: callers omitting required_frameworks (like merge_queue_run.py)
        # still accept and Stage-2 validate receipts carrying required_frameworks.
        repo = make_repo(self.temporary_root())
        self.record_and_verify(repo)
        (rcpt_path,) = (repo / "receipts").iterdir()
        commit = git(repo, "rev-parse", "HEAD")
        tree = git(repo, "rev-parse", "HEAD^{tree}")
        base_sha = git(repo, "rev-parse", "main")
        self.assertTrue(
            gate.verify_review_receipt(
                rcpt_path, repo / "ledger", commit, tree, "main", base_sha
            ).ok
        )
        # Tampered required_frameworks (missing CIA) fails closed when required_frameworks=None.
        bad_rcpt = json.loads(rcpt_path.read_text(encoding="utf-8"))
        bad_rcpt["required_frameworks"] = ["STRIDE"]
        rcpt_path.write_text(json.dumps(bad_rcpt), encoding="utf-8")
        self.assertFalse(
            gate.verify_review_receipt(
                rcpt_path, repo / "ledger", commit, tree, "main", base_sha
            ).ok
        )

        # Thread 5104684054: review-gate broker payload binds exact tool_name and tool_input.
        self.record_and_verify(repo)
        sock_path = self.temporary_root() / "bind-broker.sock"
        uid = os.geteuid()
        received_bodies: list[bytes] = []
        stop = threading.Event()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(2)
        srv.settimeout(0.2)

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    hdr = conn.recv(4)
                    if len(hdr) == 4:
                        n = struct.unpack(">I", hdr)[0]
                        got = b""
                        while len(got) < n:
                            chunk = conn.recv(n - len(got))
                            if not chunk:
                                break
                            got += chunk
                        received_bodies.append(got)
                        conn.sendall(b'{"code":"ok","status":"approved"}\n')

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            pr_cmd = "gh pr create --base main --title 'Exact PR title'"
            payload = json.dumps(
                {
                    "tool_name": "run_command",
                    "tool_input": {"CommandLine": pr_cmd},
                }
            )
            res = json.loads(
                invoke(
                    repo,
                    "--hook",
                    "--client",
                    "antigravity",
                    "--approval-broker-socket",
                    sock_path,
                    "--approval-broker-uid",
                    str(uid),
                    "--approval-broker-peer-uid",
                    str(uid),
                    payload=payload,
                )
            )
            self.assertEqual(res["decision"], "allow")
            self.assertEqual(len(received_bodies), 1)
            broker_req = json.loads(received_bodies[0].decode("utf-8"))
            action_obj = json.loads(broker_req["messages"][0]["content"])
            self.assertEqual(action_obj["tool_name"], "run_command")
            self.assertEqual(action_obj["tool_input"], {"CommandLine": pr_cmd})
        finally:
            stop.set()
            thread.join(timeout=2.0)
            srv.close()
