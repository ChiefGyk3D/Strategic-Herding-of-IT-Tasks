# SPDX-License-Identifier: Apache-2.0
"""Unit, adversarial, and end-to-end tests for `shit merge-queue` and `scripts/merge_queue_run.py` (#433)."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

import _bootstrap  # noqa: F401

from shit import cli, cli_merge_queue
from shit import merge_queue as mq

ROOT = Path(__file__).resolve().parent.parent
HEAD1 = "1" * 40
HEAD2 = "2" * 40
HEAD3 = "3" * 40
BASE1 = "b" * 40
TREE1 = "a" * 40
TREE2 = "c" * 40
MERGE1 = "e" * 40


def _load_runner():
    spec = importlib.util.spec_from_file_location(
        "merge_queue_run_under_test", ROOT / "scripts" / "merge_queue_run.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


runner_mod = _load_runner()


def _pr_payload(
    number: int = 10,
    *,
    repo: str = "org/repo",
    head: str = HEAD1,
    base_sha: str = BASE1,
    base_ref: str = "main",
    default_branch: str = "main",
    head_repo: str | None = "org/repo",
    private: bool = False,
    state: str = "open",
    merged: bool = False,
    draft: bool = False,
    mergeable: bool | None = True,
    mergeable_state: str = "clean",
    merge_commit_sha: str | None = None,
    changed_files: int = 2,
) -> dict[str, Any]:
    return {
        "number": number,
        "state": state,
        "merged": merged,
        "draft": draft,
        "title": f"PR #{number}",
        "mergeable": mergeable,
        "mergeable_state": mergeable_state,
        "merge_commit_sha": merge_commit_sha,
        "changed_files": changed_files,
        "head": {
            "sha": head,
            "ref": f"feat/{number}",
            "repo": None if head_repo is None else {"full_name": head_repo},
        },
        "base": {
            "sha": base_sha,
            "ref": base_ref,
            "repo": {
                "full_name": repo,
                "default_branch": default_branch,
                "private": private,
            },
        },
    }


def _check_run(
    name: str = "CI green",
    *,
    head: str = HEAD1,
    status: str = "completed",
    conclusion: str | None = "success",
    app_id: int | None = 15368,
) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "head_sha": head,
        "app": None if app_id is None else {"id": app_id},
    }


def _threads_response(
    nodes: list[dict[str, Any]], *, has_next: bool = False, cursor: str | None = None
):
    return {
        "data": {
            "repository": {
                "pullRequest": {
                    "reviewThreads": {
                        "pageInfo": {"hasNextPage": has_next, "endCursor": cursor},
                        "nodes": nodes,
                    }
                }
            }
        }
    }


class FakeGh:
    """Deterministic stub for `scripts/merge_queue_run.py` tests."""

    def __init__(self, handler, call_handler=None):
        self.handler = handler
        self.call_handler = call_handler
        self.api_calls: list[tuple[str, ...]] = []
        self.cli_calls: list[tuple[str, ...]] = []
        self.timeout_for = None

    def api_json(self, *args: str) -> Any:
        self.api_calls.append(args)
        return self.handler(args)

    def call(self, *args: str) -> tuple[int, bytes]:
        self.cli_calls.append(args)
        if self.call_handler is None:
            return 0, b""
        return self.call_handler(args)


def _write_valid_receipt(
    base_dir: Path,
    *,
    commit: str = HEAD1,
    tree: str = TREE1,
    base_ref: str = "main",
    base_sha: str = BASE1,
    run_id: str = "rev-1",
    review_class: str = "security",
    stop_rule: str = "S1",
) -> tuple[Path, Path]:
    receipts_dir = base_dir / "receipts"
    receipts_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(receipts_dir, 0o700)
    artifact = base_dir / f"report-{run_id}.md"
    artifact_body = (
        f"Reviewed-Commit: {commit}\n"
        f"Reviewed-Tree: {tree}\n"
        "No findings.\n"
        f"COVERED: {review_class}\n"
        "NOT COVERED: none\n"
        f"Stop rule: {stop_rule}\n"
    ).encode()
    artifact.write_bytes(artifact_body)
    os.chmod(artifact, 0o600)
    artifact_sha = hashlib.sha256(artifact_body).hexdigest()
    now = int(time.time())
    row = {
        "event": "finished",
        "exit": 0,
        "run_id": run_id,
        "commit_sha": commit,
        "tree_sha": tree,
        "base_ref": base_ref,
        "base_sha": base_sha,
        "review_class": review_class,
        "stop_rule": stop_rule,
        "open_critical": 0,
        "open_high": 0,
        "covered_classes": [review_class],
        "artifact_path": str(artifact),
        "artifact_sha256": artifact_sha,
        "timestamp": now,
    }
    ledger = base_dir / "runs.jsonl"
    existing = ledger.read_text(encoding="utf-8") if ledger.exists() else ""
    ledger.write_text(existing + json.dumps(row) + "\n", encoding="utf-8")
    os.chmod(ledger, 0o600)

    receipt = {k: v for k, v in row.items() if k not in ("event", "exit")}
    receipt["schema"] = 1
    rpath = mq.receipt_path_for(
        receipts_dir,
        commit_sha=commit,
        tree_sha=tree,
        base_ref=base_ref,
        base_sha=base_sha,
    )
    rpath.write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")
    os.chmod(rpath, 0o600)
    return receipts_dir, ledger


class PureMergeQueueTests(unittest.TestCase):
    def test_repo_sha_and_policy_validation(self):
        self.assertEqual(mq.validate_repo("org/repo-1"), "org/repo-1")
        for bad in ("", "no-slash", "../escape", "a/..", ".hidden/repo", "a/b\nc"):
            with self.subTest(bad=bad), self.assertRaises(mq.MergeQueueError):
                mq.validate_repo(bad)
        for bad_sha in ("", "abc", "g" * 40, "A" * 40):
            with self.subTest(bad_sha=bad_sha), self.assertRaises(mq.MergeQueueError):
                mq.validate_sha40(bad_sha)
        for bad_pr in (0, -1, True):
            with self.subTest(bad_pr=bad_pr), self.assertRaises(mq.MergeQueueError):
                mq.validate_pr_number(bad_pr)

    def test_owner_merge_command_is_head_pinned_and_never_admin_or_auto(self):
        cmd = mq.format_owner_merge_command("org/repo", 42, HEAD1, method="squash")
        self.assertEqual(
            cmd,
            f"gh pr merge 42 -R org/repo --squash --match-head-commit {HEAD1}",
        )
        self.assertNotIn("--admin", cmd)
        self.assertNotIn("--auto", cmd)
        ghe = mq.format_owner_merge_command(
            "org/repo", 42, HEAD1, method="rebase", host="git.example.com"
        )
        self.assertIn("-R git.example.com/org/repo --rebase", ghe)

    def test_non_auto_merge_guard_refuses_public_and_production(self):
        pub_dev = mq.validate_policy(
            repo="org/pub", stage="development", data_class="public"
        )
        ok, reason, _ = mq.can_merge_dev(pub_dev)
        self.assertFalse(ok)
        self.assertEqual(reason, "public-repo")

        priv_prod = mq.validate_policy(
            repo="org/priv", stage="production", data_class="private"
        )
        ok, reason, _ = mq.can_merge_dev(priv_prod)
        self.assertFalse(ok)
        self.assertEqual(reason, "production")

        priv_dev = mq.validate_policy(
            repo="org/priv", stage="development", data_class="private"
        )
        self.assertEqual(mq.can_merge_dev(priv_dev)[0], True)
        # Dry-run blocks --merge-dev too.
        self.assertEqual(
            mq.can_merge_dev(priv_dev, dry_run=True)[:2], (False, "policy-override")
        )
        # Live GitHub private=False blocks --merge-dev even if config claims private.
        live_pub = mq.parse_pr_response(
            _pr_payload(repo="org/priv", private=False),
            expected_repo="org/priv",
            expected_number=10,
        )
        self.assertEqual(
            mq.can_merge_dev(priv_dev, live_pub)[:2], (False, "public-repo")
        )

    def test_judge_required_checks_app_pin_and_priority(self):
        runs = [
            mq.CheckRun("CI green", "completed", "success", HEAD1, 15368),
            mq.CheckRun("security", "completed", "failure", HEAD1, 15368),
        ]
        verdict = mq.judge_required_checks(runs, ("CI green", "security"), HEAD1, 15368)
        self.assertIsNotNone(verdict)
        assert verdict is not None
        self.assertEqual(verdict.reason, "gate-failed")

        # Foreign app failure on same check name still refuses.
        runs_foreign_fail = [
            mq.CheckRun("CI green", "completed", "success", HEAD1, 15368),
            mq.CheckRun("CI green", "completed", "failure", HEAD1, 99999),
        ]
        v2 = mq.judge_single_gate(runs_foreign_fail, "CI green", HEAD1, 15368)
        self.assertIsNotNone(v2)
        assert v2 is not None
        self.assertEqual(v2.reason, "gate-failed")

        # Foreign app success alone cannot satisfy pinned app_id.
        runs_foreign_only = [
            mq.CheckRun("CI green", "completed", "success", HEAD1, 99999)
        ]
        v3 = mq.judge_single_gate(runs_foreign_only, "CI green", HEAD1, 15368)
        self.assertIsNotNone(v3)
        assert v3 is not None
        self.assertEqual(v3.reason, "gate-missing")

    def test_docs_only_rejects_symlink_executable_rename_and_truncated_tree(self):
        compare_ok = {
            "total_commits": 1,
            "merge_base_commit": {"sha": BASE1},
            "files": [{"filename": "docs/guide.md", "status": "modified"}],
        }
        ok, live, base_chk, mb = mq.judge_docs_only_compare(
            compare_ok, expected_changed_files=1
        )
        self.assertTrue(ok)
        self.assertEqual(live, ["docs/guide.md"])
        self.assertEqual(base_chk, ["docs/guide.md"])
        self.assertEqual(mb, BASE1)

        # Rename status refused.
        compare_rename = {
            "total_commits": 1,
            "files": [
                {
                    "filename": "docs/new.md",
                    "previous_filename": "docs/old.md",
                    "status": "renamed",
                }
            ],
        }
        self.assertFalse(
            mq.judge_docs_only_compare(compare_rename, expected_changed_files=1)[0]
        )

        # Symlink (120000) or executable (100755) or truncated tree refused.
        self.assertFalse(
            mq.tree_modes_are_100644(
                {
                    "truncated": False,
                    "tree": [
                        {"path": "docs/guide.md", "mode": "120000", "type": "blob"}
                    ],
                },
                ["docs/guide.md"],
            )
        )
        self.assertFalse(
            mq.tree_modes_are_100644(
                {
                    "truncated": True,
                    "tree": [
                        {"path": "docs/guide.md", "mode": "100644", "type": "blob"}
                    ],
                },
                ["docs/guide.md"],
            )
        )
        self.assertTrue(
            mq.tree_modes_are_100644(
                {
                    "truncated": False,
                    "tree": [
                        {"path": "docs/guide.md", "mode": "100644", "type": "blob"}
                    ],
                },
                ["docs/guide.md"],
            )
        )
        # Duplicate tree path entries refused (prevents shadowing a non-100644 entry).
        self.assertFalse(
            mq.tree_modes_are_100644(
                {
                    "truncated": False,
                    "tree": [
                        {"path": "docs/guide.md", "mode": "120000", "type": "blob"},
                        {"path": "docs/guide.md", "mode": "100644", "type": "blob"},
                    ],
                },
                ["docs/guide.md"],
            )
        )
        # Missing PR number in pull request response fails closed.
        missing_num = _pr_payload(10)
        del missing_num["number"]
        with self.assertRaises(mq.UnreadableAnswer):
            mq.parse_pr_response(
                missing_num, expected_repo="org/repo", expected_number=10
            )

    def test_plan_roundtrip_host_pin_and_cli_routing(self):
        self.assertIn("merge-queue", cli.ROUTES)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(
                ["merge-queue", "--repo", "org/repo", "12", "13", "--update-behind"]
            )
        self.assertEqual(code, 0, err.getvalue())
        policy, plan = mq.parse_plan(
            out.getvalue().encode("utf-8"), trusted_host="github.com"
        )
        self.assertEqual(policy.repo, "org/repo")
        self.assertEqual(plan["prs"], [12, 13])

        # Plan targeting another host is refused when trusted_host differs.
        with self.assertRaises(mq.MergeQueueError):
            mq.parse_plan(
                out.getvalue().encode("utf-8"), trusted_host="git.example.com"
            )

        # --admin and --auto are never accepted.
        for bad_flag in ("--admin", "--auto"):
            out2, err2 = io.StringIO(), io.StringIO()
            rc = cli_merge_queue.main(
                ["--repo", "org/repo", "12", bad_flag], out=out2, err=err2
            )
            self.assertEqual(rc, 2, bad_flag)

        # --merge-dev on public repo refused by CLI before runner even starts.
        out3, err3 = io.StringIO(), io.StringIO()
        rc3 = cli_merge_queue.main(
            [
                "--repo",
                "org/repo",
                "12",
                "--stage",
                "development",
                "--data-class",
                "public",
                "--merge-dev",
            ],
            out=out3,
            err=err3,
        )
        self.assertEqual(rc3, mq.EXIT["public-repo"])

    def test_load_queue_config_from_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg_file = base / "mq.toml"
            cfg_file.write_text(
                '[tracker]\nhost = "git.example.com"\nrepository = "team/app"\n'
                '[merge_queue]\nstage = "development"\ndata_class = "private"\n'
                'required_checks = ["CI green", "security"]\ngate_app_id = 15368\n',
                encoding="utf-8",
            )
            loaded = mq.load_queue_config(cfg_file, base)
            self.assertEqual(loaded["host"], "git.example.com")
            self.assertEqual(loaded["repo"], "team/app")
            self.assertEqual(loaded["required_checks"], ["CI green", "security"])

            bad_file = base / "bad.toml"
            bad_file.write_text("[merge_queue]\nunknown_key = 1\n", encoding="utf-8")
            with self.assertRaises(mq.MergeQueueError):
                mq.load_queue_config(bad_file, base)

    def test_bare_string_rejected_for_sequence_policy_fields(self):
        with self.assertRaises(mq.MergeQueueError):
            mq.validate_required_checks("CI")
        with self.assertRaises(mq.MergeQueueError):
            mq.validate_policy(repo="org/repo", required_checks="CI")
        with self.assertRaises(mq.MergeQueueError):
            mq.validate_policy(repo="org/repo", docs_globs="README.md")
        with self.assertRaises(mq.MergeQueueError):
            mq.validate_policy(repo="org/repo", required_review_classes="security")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg_file = base / "bad_checks.toml"
            cfg_file.write_text(
                '[merge_queue]\nrepo = "org/repo"\nrequired_checks = "CI"\n',
                encoding="utf-8",
            )
            out, err = io.StringIO(), io.StringIO()
            rc = runner_mod.main(
                ["--config", "bad_checks.toml", "10"],
                cwd=base,
                env={"PATH": "/usr/bin:/bin"},
                out=out,
                err=err,
            )
            self.assertEqual(rc, 2)


class MergeQueueRunnerTests(unittest.TestCase):
    def test_default_mode_skips_merged_and_prints_head_pinned_handoff_never_merges(
        self,
    ):
        policy = mq.validate_policy(
            repo="org/repo", stage="production", data_class="public"
        )

        def api(args):
            path = args[0]
            if path == "repos/org/repo/pulls/10":
                return _pr_payload(
                    10, merged=True, state="closed", merge_commit_sha=MERGE1
                )
            if path == "repos/org/repo/pulls/11":
                return _pr_payload(
                    11, head=HEAD1, mergeable=True, mergeable_state="clean"
                )
            if path.startswith(f"repos/org/repo/commits/{HEAD1}/check-runs"):
                return {"check_runs": [_check_run("CI green", head=HEAD1)]}
            if path == "graphql":
                return _threads_response(
                    [{"id": "T1", "isResolved": True, "isOutdated": False}]
                )
            raise AssertionError(f"unexpected api call: {args}")

        gh = FakeGh(api)
        report = runner_mod.run_queue(gh, policy, [10, 11, 12])
        self.assertEqual(report.code, 0)
        self.assertEqual(report.result, "ready")
        self.assertEqual(
            [i.status for i in report.items], ["already-merged", "ready", "queued"]
        )
        self.assertEqual(
            report.items[1].merge_command,
            f"gh pr merge 11 -R org/repo --squash --match-head-commit {HEAD1}",
        )
        # Never invokes `gh pr merge`!
        self.assertEqual(gh.cli_calls, [])

    def test_discover_orders_oldest_non_draft_default_branch_and_empty_exits_34(self):
        policy = mq.validate_policy(repo="org/repo")
        prs_list = [
            {
                "number": 30,
                "draft": False,
                "created_at": "2026-12-02T00:00:00Z",
                "base": {
                    "ref": "main",
                    "repo": {"full_name": "org/repo", "default_branch": "main"},
                },
            },
            {
                "number": 20,
                "draft": True,
                "created_at": "2026-12-01T00:00:00Z",
                "base": {
                    "ref": "main",
                    "repo": {"full_name": "org/repo", "default_branch": "main"},
                },
            },
            {
                "number": 25,
                "draft": False,
                "created_at": "2026-12-01T12:00:00Z",
                "base": {
                    "ref": "release",
                    "repo": {"full_name": "org/repo", "default_branch": "main"},
                },
            },
            {
                "number": 21,
                "draft": False,
                "created_at": "2026-12-01T06:00:00Z",
                "base": {
                    "ref": "main",
                    "repo": {"full_name": "org/repo", "default_branch": "main"},
                },
            },
        ]
        self.assertEqual(
            mq.parse_open_prs_response(prs_list, expected_repo="org/repo"),
            [21, 30],
        )

        gh_empty = FakeGh(lambda args: [])
        rep = runner_mod.run_queue(gh_empty, policy, discover=True)
        self.assertEqual(rep.code, mq.EXIT["empty-queue"])
        self.assertEqual(rep.result, "empty")

    def test_update_behind_once_and_dry_run_never_updates(self):
        policy = mq.validate_policy(repo="org/repo")
        state = {"updated": False}

        def api(args):
            path = args[0]
            if path == "repos/org/repo/pulls/11":
                if not state["updated"]:
                    return _pr_payload(
                        11, head=HEAD1, mergeable=True, mergeable_state="behind"
                    )
                return _pr_payload(
                    11, head=HEAD2, mergeable=True, mergeable_state="clean"
                )
            if path.startswith(f"repos/org/repo/commits/{HEAD2}/check-runs"):
                return {"check_runs": [_check_run("CI green", head=HEAD2)]}
            if path == "graphql":
                return _threads_response([])
            raise AssertionError(f"unexpected api call: {args}")

        def cli_call(args):
            if args[:3] == ("pr", "update-branch", "11"):
                state["updated"] = True
                return 0, b""
            raise AssertionError(f"unexpected cli call: {args}")

        # Dry-run MUST NOT call update-branch.
        gh_dry = FakeGh(api, cli_call)
        dry_rep = runner_mod.run_queue(
            gh_dry, policy, [11], update_behind=True, dry_run=True
        )
        self.assertEqual(dry_rep.code, mq.EXIT["behind"])
        self.assertEqual(gh_dry.cli_calls, [])

        # Live update-behind updates once and pins handoff to new HEAD2.
        gh = FakeGh(api, cli_call)
        rep = runner_mod.run_queue(gh, policy, [11], update_behind=True, wait=30)
        self.assertEqual(rep.code, 0)
        self.assertTrue(rep.items[0].updated_branch)
        self.assertEqual(rep.items[0].head, HEAD2)
        self.assertEqual(
            gh.cli_calls, [("pr", "update-branch", "11", "-R", "org/repo")]
        )

    def test_unresolved_outdated_thread_refuses_exit_17(self):
        policy = mq.validate_policy(repo="org/repo")

        def api(args):
            path = args[0]
            if path == "repos/org/repo/pulls/11":
                return _pr_payload(11, head=HEAD1)
            if path.startswith(f"repos/org/repo/commits/{HEAD1}/check-runs"):
                return {"check_runs": [_check_run("CI green", head=HEAD1)]}
            if path == "graphql":
                return _threads_response(
                    [{"id": "T_OUTDATED", "isResolved": False, "isOutdated": True}]
                )
            raise AssertionError(f"unexpected api call: {args}")

        rep = runner_mod.run_queue(FakeGh(api), policy, [11])
        self.assertEqual(rep.code, mq.EXIT["threads"])
        self.assertEqual(rep.items[0].unresolved_threads, 1)

    def test_review_gate_verified_missing_and_docs_only_rules(self):
        with tempfile.TemporaryDirectory(prefix="shit-mq-rg-") as tmp:
            tmp_dir = Path(tmp)
            os.chmod(tmp_dir, 0o700)
            receipts_dir, ledger = _write_valid_receipt(
                tmp_dir, commit=HEAD1, tree=TREE1
            )

            def make_api(
                head: str, tree: str, *, private: bool = True, docs_only: bool = False
            ):
                def api(args):
                    path = args[0]
                    if path == "repos/org/priv/pulls/11":
                        return _pr_payload(
                            11,
                            repo="org/priv",
                            head=head,
                            head_repo="org/priv",
                            private=private,
                            changed_files=1,
                        )
                    if path.startswith(f"repos/org/priv/commits/{head}/check-runs"):
                        return {"check_runs": [_check_run("CI green", head=head)]}
                    if path == "graphql":
                        return _threads_response([])
                    if path == f"repos/org/priv/commits/{head}":
                        return {"commit": {"tree": {"sha": tree}}}
                    if path.startswith(f"repos/org/priv/compare/{BASE1}...{head}"):
                        fname = "docs/notes.md" if docs_only else "src/app.py"
                        return {
                            "total_commits": 1,
                            "merge_base_commit": {"sha": BASE1},
                            "files": [{"filename": fname, "status": "added"}],
                        }
                    if path == f"repos/org/priv/git/trees/{tree}?recursive=1":
                        return {
                            "truncated": False,
                            "tree": [
                                {
                                    "path": "docs/notes.md",
                                    "mode": "100644",
                                    "type": "blob",
                                }
                            ],
                        }
                    raise AssertionError(f"unexpected api call: {args}")

                return api

            # Valid receipt passes.
            policy = mq.validate_policy(
                repo="org/priv",
                stage="development",
                data_class="private",
                require_review_gate=True,
            )
            rep_ok = runner_mod.run_queue(
                FakeGh(make_api(HEAD1, TREE1)),
                policy,
                [11],
                receipts_dir=receipts_dir,
                ledger_path=ledger,
            )
            self.assertEqual(rep_ok.code, 0)
            self.assertEqual(rep_ok.items[0].review_gate, "verified")

            # Missing receipt for HEAD2 refuses exit 31.
            rep_miss = runner_mod.run_queue(
                FakeGh(make_api(HEAD2, TREE2)),
                policy,
                [11],
                receipts_dir=receipts_dir,
                ledger_path=ledger,
            )
            self.assertEqual(rep_miss.code, mq.EXIT["review-gate"])

            # Docs-only PR clears in read-only human handoff mode...
            rep_docs = runner_mod.run_queue(
                FakeGh(make_api(HEAD2, TREE2, docs_only=True)),
                policy,
                [11],
                receipts_dir=receipts_dir,
                ledger_path=ledger,
            )
            self.assertEqual(rep_docs.code, 0)
            self.assertEqual(rep_docs.items[0].review_gate, "docs-only")

            # ...but --merge-dev NEVER allows docs-only bypass without a receipt!
            rep_dev_docs = runner_mod.run_queue(
                FakeGh(make_api(HEAD2, TREE2, docs_only=True)),
                policy,
                [11],
                merge_dev=True,
                receipts_dir=receipts_dir,
                ledger_path=ledger,
            )
            self.assertEqual(rep_dev_docs.code, mq.EXIT["review-gate"])

    def test_merge_dev_sequential_merges_private_dev_and_blocks_toctou(self):
        policy = mq.validate_policy(
            repo="org/priv",
            stage="development",
            data_class="private",
        )
        merged_prs: set[int] = set()

        def api(args):
            path = args[0]
            if path == "repos/org/priv/pulls/10":
                m = 10 in merged_prs
                return _pr_payload(
                    10,
                    repo="org/priv",
                    head=HEAD1,
                    head_repo="org/priv",
                    private=True,
                    state="closed" if m else "open",
                    merged=m,
                    merge_commit_sha=MERGE1 if m else None,
                )
            if path == "repos/org/priv/pulls/11":
                m = 11 in merged_prs
                return _pr_payload(
                    11,
                    repo="org/priv",
                    head=HEAD2,
                    head_repo="org/priv",
                    private=True,
                    state="closed" if m else "open",
                    merged=m,
                    merge_commit_sha=MERGE1 if m else None,
                )
            if path.startswith("repos/org/priv/commits/"):
                sha = path.split("/")[4]
                return {"check_runs": [_check_run("CI green", head=sha)]}
            if path == "graphql":
                return _threads_response([])
            raise AssertionError(f"unexpected api call: {args}")

        def cli_call(args):
            self.assertNotIn("--admin", args)
            self.assertNotIn("--auto", args)
            self.assertIn("--match-head-commit", args)
            if args[:2] == ("pr", "merge"):
                merged_prs.add(int(args[2]))
                return 0, b""
            raise AssertionError(f"unexpected cli call: {args}")

        gh = FakeGh(api, cli_call)
        rep = runner_mod.run_queue(
            gh, policy, [10, 11], merge_dev=True, delete_branch=True
        )
        self.assertEqual(rep.code, 0)
        self.assertEqual(rep.result, "completed")
        self.assertEqual([i.status for i in rep.items], ["merged", "merged"])
        self.assertEqual(len(gh.cli_calls), 2)
        self.assertIn("--delete-branch", gh.cli_calls[0])

        # TOCTOU: head moves right before merge -> refused exit 16, zero merge calls.
        reads = {"n": 0}

        def toctou_api(args):
            path = args[0]
            if path == "repos/org/priv/pulls/10":
                reads["n"] += 1
                sha = HEAD1 if reads["n"] == 1 else HEAD3
                return _pr_payload(
                    10, repo="org/priv", head=sha, head_repo="org/priv", private=True
                )
            if path.startswith(f"repos/org/priv/commits/{HEAD1}/check-runs"):
                return {"check_runs": [_check_run("CI green", head=HEAD1)]}
            if path == "graphql":
                return _threads_response([])
            raise AssertionError(f"unexpected api call: {args}")

        gh_toctou = FakeGh(toctou_api, cli_call)
        rep_toctou = runner_mod.run_queue(gh_toctou, policy, [10], merge_dev=True)
        self.assertEqual(rep_toctou.code, mq.EXIT["head-moved"])
        self.assertEqual(gh_toctou.cli_calls, [])

    def test_runner_main_refuses_risky_env_and_executes_plan_file(self):
        out, err = io.StringIO(), io.StringIO()
        rc = runner_mod.main(
            ["--repo", "org/repo", "10"],
            env={"HTTPS_PROXY": "http://evil.invalid:8080"},
            out=out,
            err=err,
        )
        self.assertEqual(rc, 3)
        self.assertIn("HTTPS_PROXY", err.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            plan_out = io.StringIO()
            with contextlib.redirect_stdout(plan_out):
                self.assertEqual(
                    cli.main(["merge-queue", "--repo", "org/repo", "10"]), 0
                )
            (base / "mq.json").write_text(plan_out.getvalue(), encoding="utf-8")

            gh = FakeGh(
                lambda args: (
                    _pr_payload(10, head=HEAD1)
                    if args[0] == "repos/org/repo/pulls/10"
                    else {"check_runs": [_check_run("CI green", head=HEAD1)]}
                    if args[0].startswith("repos/org/repo/commits/")
                    else _threads_response([])
                )
            )
            out2, err2 = io.StringIO(), io.StringIO()
            rc2 = runner_mod.main(
                ["--plan", "mq.json", "--json"],
                cwd=base,
                env={"PATH": "/usr/bin:/bin"},
                gh_client=gh,
                out=out2,
                err=err2,
            )
            self.assertEqual(rc2, 0, err2.getvalue())
            doc = json.loads(out2.getvalue())
            self.assertEqual(doc["schema"], mq.REPORT_SCHEMA)
            self.assertEqual(doc["result"], "ready")
            self.assertEqual(doc["items"][0]["head"], HEAD1)

    def test_gh_client_subprocess_and_env_isolation_end_to_end(self):
        with tempfile.TemporaryDirectory(prefix="shit-mq-gh-") as tmp:
            tmp_dir = Path(tmp)
            os.chmod(tmp_dir, 0o700)
            fake_gh = tmp_dir / "fake-gh"
            fake_gh.write_text(
                "#!/bin/sh\n"
                'if [ -n "$GH_ENTERPRISE_TOKEN" ]; then exit 99; fi\n'
                "printf '{\"ok\":true}'\n",
                encoding="utf-8",
            )
            os.chmod(fake_gh, 0o700)
            priv = tmp_dir / "priv"
            os.mkdir(priv, 0o700)
            env = runner_mod.build_gh_env(
                {
                    "PATH": "/usr/bin:/bin",
                    "GH_TOKEN": "tok_dotcom",
                    "GH_ENTERPRISE_TOKEN": "tok_other_must_drop",
                },
                host="github.com",
                private_root=priv,
            )
            self.assertIn("GH_TOKEN", env)
            self.assertNotIn("GH_ENTERPRISE_TOKEN", env)
            # Fixed trusted PATH is always used, never caller PATH.
            self.assertEqual(env["PATH"], runner_mod.TRUSTED_CHILD_PATH)
            env_evil_path = runner_mod.build_gh_env(
                {"PATH": "/tmp/attacker-bin", "GH_TOKEN": "tok"},
                host="github.com",
                private_root=priv,
            )
            self.assertEqual(env_evil_path["PATH"], runner_mod.TRUSTED_CHILD_PATH)
            # --gh-config-dir / is refused.
            with self.assertRaises(mq.MergeQueueError) as root_ctx:
                runner_mod._open_gh_config_dir("/")
            self.assertEqual(root_ctx.exception.code, 5)
            # _sanitize_sys_path puts repo_root first and excludes site-packages/PYTHONPATH/script-dir.
            import sys as _sys

            fake_site = os.path.join(
                _sys.base_prefix, "lib", "python3.13", "site-packages"
            )
            cleaned = runner_mod._sanitize_sys_path(
                str(ROOT),
                raw_sys_path=["", fake_site, "/tmp/evil", str(ROOT / "scripts")],
                raw_pythonpath="/tmp/evil",
            )
            self.assertEqual(cleaned[0], os.path.realpath(str(ROOT)))
            self.assertNotIn(os.path.realpath(fake_site), cleaned)
            self.assertNotIn("/tmp/evil", cleaned)
            self.assertNotIn(str(ROOT / "scripts"), cleaned)

            # Cleanup failure during MergeQueueError still surfaces CONFINEMENT (exit 5).
            from unittest import mock as _mock

            out_c, err_c = io.StringIO(), io.StringIO()
            with (
                _mock.patch.object(
                    runner_mod, "_pick_private_base", return_value=tmp_dir
                ),
                _mock.patch.object(
                    runner_mod,
                    "build_gh_env",
                    side_effect=mq.MergeQueueError("boom", code=25),
                ),
                _mock.patch.object(
                    runner_mod.shutil, "rmtree", side_effect=OSError("perm")
                ),
            ):
                rc_c = runner_mod.main(
                    ["--repo", "org/repo", "10", "--gh", str(fake_gh)],
                    env={"PATH": "/usr/bin:/bin"},
                    out=out_c,
                    err=err_c,
                )
            self.assertEqual(rc_c, 5)
            self.assertIn("failed to clean up", err_c.getvalue())
            client = runner_mod.GhClient(str(fake_gh), env, host="github.com")
            data = client.api_json("repos/org/repo/pulls/1")
            self.assertEqual(data, {"ok": True})

    def test_path_discovered_gh_in_writable_dir_refused(self):
        with tempfile.TemporaryDirectory(prefix="shit-mq-path-") as tmp:
            base = Path(tmp)
            os.chmod(base, 0o700)
            bad_bin = base / "world-bin"
            bad_bin.mkdir()
            os.chmod(bad_bin, 0o777)
            bad_gh = bad_bin / "gh"
            bad_gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(bad_gh, 0o755)
            with self.assertRaises(mq.MergeQueueError) as ctx:
                runner_mod._open_trusted_gh(None, path_env=str(bad_bin))
            self.assertEqual(ctx.exception.code, 5)

            # Safe 0700 user-owned directory and executable passes.
            good_bin = base / "safe-bin"
            os.mkdir(good_bin, 0o700)
            good_gh = good_bin / "gh"
            good_gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(good_gh, 0o700)
            exe, fd = runner_mod._open_trusted_gh(None, path_env=str(good_bin))
            try:
                self.assertTrue(exe.startswith("/proc/self/fd/") or exe == str(good_gh))
            finally:
                if fd is not None:
                    os.close(fd)

    def test_discover_paginates_past_drafts_and_fails_closed_at_page_cap(self):
        policy = mq.validate_policy(repo="org/repo")
        draft_page = [
            {
                "number": idx,
                "draft": True,
                "created_at": f"2026-12-01T00:00:{idx % 60:02d}Z",
                "base": {
                    "ref": "main",
                    "repo": {"full_name": "org/repo", "default_branch": "main"},
                },
            }
            for idx in range(1, 101)
        ]
        page2 = [
            {
                "number": 201,
                "draft": False,
                "created_at": "2026-12-02T00:00:00Z",
                "base": {
                    "ref": "main",
                    "repo": {"full_name": "org/repo", "default_branch": "main"},
                },
            },
            {
                "number": 202,
                "draft": False,
                "created_at": "2026-12-03T00:00:00Z",
                "base": {
                    "ref": "main",
                    "repo": {"full_name": "org/repo", "default_branch": "main"},
                },
            },
        ]

        def paged_api(args):
            if args[0].endswith("&page=1"):
                return draft_page
            if args[0].endswith("&page=2"):
                return page2
            raise AssertionError(f"unexpected api call: {args}")

        found = runner_mod._discover_open_prs(FakeGh(paged_api), policy, limit=5)
        self.assertEqual(found, [201, 202])

        # Hitting MAX_DISCOVER_PAGES of full draft pages fails closed (cannot-tell), never empty-queue.
        gh_full = FakeGh(lambda args: draft_page)
        rep = runner_mod.run_queue(gh_full, policy, discover=True, limit=5)
        self.assertEqual(rep.code, mq.EXIT["cannot-tell"])
        self.assertEqual(rep.result, "refused")

    def test_merge_dev_pre_merge_toctou_rechecks_base_sha_draft_checks_and_threads(
        self,
    ):
        policy = mq.validate_policy(
            repo="org/priv", stage="development", data_class="private"
        )
        base2 = "d" * 40
        scenarios = [
            (
                "base_sha",
                mq.EXIT["base-branch"],
                {"base_sha": base2},
                [_check_run("CI green", head=HEAD1)],
                [],
            ),
            (
                "draft",
                mq.EXIT["draft"],
                {"draft": True},
                [_check_run("CI green", head=HEAD1)],
                [],
            ),
            (
                "blocked",
                mq.EXIT["blocked"],
                {"mergeable_state": "blocked"},
                [_check_run("CI green", head=HEAD1)],
                [],
            ),
            (
                "failed_check",
                mq.EXIT["gate-failed"],
                {},
                [_check_run("CI green", head=HEAD1, conclusion="failure")],
                [],
            ),
            (
                "new_thread",
                mq.EXIT["threads"],
                {},
                [_check_run("CI green", head=HEAD1)],
                [{"id": "T9", "isResolved": False, "isOutdated": False}],
            ),
        ]
        for (
            label,
            expected_code,
            pr_overrides,
            second_runs,
            second_threads,
        ) in scenarios:
            with self.subTest(label=label):
                counts = {"pr": 0, "runs": 0, "threads": 0}

                def api(
                    args,
                    counts=counts,
                    pr_overrides=pr_overrides,
                    second_runs=second_runs,
                    second_threads=second_threads,
                ):
                    path = args[0]
                    if path == "repos/org/priv/pulls/10":
                        counts["pr"] += 1
                        kw = pr_overrides if counts["pr"] >= 2 else {}
                        return _pr_payload(
                            10,
                            repo="org/priv",
                            head=HEAD1,
                            head_repo="org/priv",
                            private=True,
                            **kw,
                        )
                    if path.startswith(f"repos/org/priv/commits/{HEAD1}/check-runs"):
                        counts["runs"] += 1
                        return {
                            "check_runs": (
                                second_runs
                                if counts["runs"] >= 2
                                else [_check_run("CI green", head=HEAD1)]
                            )
                        }
                    if path == "graphql":
                        counts["threads"] += 1
                        return _threads_response(
                            second_threads if counts["threads"] >= 2 else []
                        )
                    raise AssertionError(f"unexpected api call: {args}")

                gh = FakeGh(api)
                rep = runner_mod.run_queue(gh, policy, [10], merge_dev=True)
                self.assertEqual(rep.code, expected_code, label)
                self.assertEqual(gh.cli_calls, [], label)

        # Gate 5 receipt removed between initial evaluation and pre-merge TOCTOU re-check -> refused exit 31!
        with tempfile.TemporaryDirectory(prefix="shit-mq-rg-toctou-") as tmp:
            tmp_dir = Path(tmp)
            os.chmod(tmp_dir, 0o700)
            receipts_dir, ledger = _write_valid_receipt(
                tmp_dir, commit=HEAD1, tree=TREE1
            )
            rpath = mq.receipt_path_for(
                receipts_dir,
                commit_sha=HEAD1,
                tree_sha=TREE1,
                base_ref="main",
                base_sha=BASE1,
            )
            commit_reads = {"n": 0}

            def rg_toctou_api(args):
                path = args[0]
                if path == "repos/org/priv/pulls/10":
                    return _pr_payload(
                        10,
                        repo="org/priv",
                        head=HEAD1,
                        head_repo="org/priv",
                        private=True,
                    )
                if path.startswith(f"repos/org/priv/commits/{HEAD1}/check-runs"):
                    return {"check_runs": [_check_run("CI green", head=HEAD1)]}
                if path == "graphql":
                    return _threads_response([])
                if path == f"repos/org/priv/commits/{HEAD1}":
                    commit_reads["n"] += 1
                    if commit_reads["n"] == 2:
                        rpath.unlink()
                    return {"commit": {"tree": {"sha": TREE1}}}
                raise AssertionError(f"unexpected api call: {args}")

            policy_rg = mq.validate_policy(
                repo="org/priv",
                stage="development",
                data_class="private",
                require_review_gate=True,
            )
            gh_rg = FakeGh(rg_toctou_api)
            rep_rg = runner_mod.run_queue(
                gh_rg,
                policy_rg,
                [10],
                merge_dev=True,
                receipts_dir=receipts_dir,
                ledger_path=ledger,
            )
            self.assertEqual(rep_rg.code, mq.EXIT["review-gate"])
            self.assertEqual(gh_rg.cli_calls, [])


if __name__ == "__main__":
    unittest.main()
