# SPDX-License-Identifier: Apache-2.0
"""Unit, adversarial, and revert-proof tests for SHIT#440 diff_pack and handoff_envelope."""

from __future__ import annotations

import contextlib
import copy
import datetime as dt
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import _bootstrap  # noqa: F401
import _netguard

from shit import diff_pack, eval_diff, handoff_envelope

FIXED_NOW = dt.datetime(2026, 12, 30, 5, 0, 0, tzinfo=dt.UTC)
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
GUARD = _netguard.NetGuard()


def setUpModule() -> None:
    GUARD.install()


def tearDownModule() -> None:
    GUARD.uninstall()


SAMPLE_DIFF = """diff --git a/package-lock.json b/package-lock.json
index 1111111..2222222 100644
--- a/package-lock.json
+++ b/package-lock.json
@@ -1,2 +1,4 @@
 {
+  "lockfileVersion": 3,
+  "packages": {"huge": "generated"}
 }
diff --git a/docs/notes.md b/docs/notes.md
index 1111111..2222222 100644
--- a/docs/notes.md
+++ b/docs/notes.md
@@ -1,1 +1,2 @@
 # Notes
+Added one line.
diff --git a/shit/auth_guard.py b/shit/auth_guard.py
index 1111111..2222222 100644
--- a/shit/auth_guard.py
+++ b/shit/auth_guard.py
@@ -10,3 +10,5 @@ def verify_token(token: str) -> bool:
     if not token:
         return False
+    if len(token) > 256:
+        return False
     return True
"""


def _write_private(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)


def _run_cli(fn, argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(argv)
    return rc, out.getvalue(), err.getvalue()


def _build_valid_envelope(**overrides: Any) -> handoff_envelope.HandoffEnvelope:
    kwargs: dict[str, Any] = {
        "stage": "implementer",
        "target_stage": "reviewer",
        "issue": "example/repo#440",
        "commit_sha": COMMIT_A,
        "changed_files": ["shit/eval_loop.py", "tests/test_eval_loop_440.py"],
        "test_results": [
            handoff_envelope.TestResult(
                command="python3 -m unittest tests/test_eval_loop_440.py",
                exit_code=0,
                passed=True,
            )
        ],
        "cleanup": handoff_envelope.CleanupReport(
            removed=("tmp-run.log",), kept=("shit/eval_loop.py",)
        ),
        "cia_impact": handoff_envelope.CiaImpact(
            confidentiality="DLP scrubbing fails closed on unredactable fixtures",
            integrity="SHA-256 sealed envelopes and replay reports",
            availability="100% offline Tier-0 execution with bounded caps",
            hardening_level="Tier-0 fail-closed baseline",
        ),
        "local_llm": "n/a - code and implementation work",
        "attempt": 1,
        "now": FIXED_NOW,
    }
    kwargs.update(overrides)
    return handoff_envelope.build_handoff_envelope(**kwargs)


class TempDirCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp_path = Path(self._tmp.name).resolve()
        os.chmod(self.tmp_path, 0o700)
        self.attempts_before = len(GUARD.attempts)

    def tearDown(self) -> None:
        self.assertEqual(GUARD.attempts[self.attempts_before :], [])


class DiffPackTests(TempDirCase):
    def test_diff_pack_orders_security_first_and_compresses_lockfiles(self) -> None:
        packed = diff_pack.pack_diff(SAMPLE_DIFF, token_budget=4000)
        paths = [f["path"] for f in packed["files"]]
        self.assertEqual(
            paths, ["shit/auth_guard.py", "docs/notes.md", "package-lock.json"]
        )
        self.assertEqual(packed["files"][0]["risk_tier"], 0)
        self.assertIn("STRIDE", packed["files"][0]["frameworks"])
        self.assertEqual(packed["files"][0]["symbols"], ["verify_token"])
        self.assertIs(packed["files"][2]["compressed"], True)
        self.assertEqual(packed["compressed_count"], 1)
        self.assertIs(packed["within_budget"], True)
        self.assertIs(packed["security_truncated"], False)
        self.assertIn(
            "[COMPRESSED:generated-or-lockfile] package-lock.json", packed["rendered"]
        )

    def test_diff_pack_strict_budget_refuses_security_truncation(self) -> None:
        big_sec = (
            "diff --git a/shit/auth_guard.py b/shit/auth_guard.py\n"
            "@@ -1,0 +1,180 @@ def check_auth():\n"
            + "".join(f"+    check_line_{i} = True\n" for i in range(180))
        )
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "security-critical diff hunk truncated"
        ):
            diff_pack.pack_diff(big_sec, token_budget=128, strict_security_budget=True)

        non_strict = diff_pack.pack_diff(
            big_sec, token_budget=128, strict_security_budget=False
        )
        self.assertIs(non_strict["security_truncated"], True)
        self.assertIs(non_strict["within_budget"], True)

    def test_diff_pack_rejects_traversal_nul_and_bad_budget(self) -> None:
        traversal = "diff --git a/../etc/passwd b/../etc/passwd\n@@ -1,1 +1,1 @@\n+x\n"
        with self.assertRaisesRegex(diff_pack.DiffPackError, r"\.\."):
            diff_pack.pack_diff(traversal)
        with self.assertRaisesRegex(diff_pack.DiffPackError, "NUL"):
            diff_pack.pack_diff(SAMPLE_DIFF + "\x00")
        with self.assertRaisesRegex(diff_pack.DiffPackError, "token_budget"):
            diff_pack.pack_diff(SAMPLE_DIFF, token_budget=10)

    def test_diff_pack_never_compresses_security_paths_under_generated_or_dist(
        self,
    ) -> None:
        sec_diff = """diff --git a/shit/generated/policy.py b/shit/generated/policy.py
--- a/shit/generated/policy.py
+++ b/shit/generated/policy.py
@@ -1,1 +1,2 @@ def check_policy():
     return False
+    return True
diff --git a/.github/workflows/dist/deploy.yml b/.github/workflows/dist/deploy.yml
--- a/.github/workflows/dist/deploy.yml
+++ b/.github/workflows/dist/deploy.yml
@@ -1,1 +1,2 @@
 name: deploy
+permissions: write-all
diff --git a/shit/generated/requirements.txt b/shit/generated/requirements.txt
--- a/shit/generated/requirements.txt
+++ b/shit/generated/requirements.txt
@@ -1,1 +1,2 @@
 PyYAML==6.0.4
+requests==2.32.3
diff --git a/docs/requirements.txt b/docs/requirements.txt
--- a/docs/requirements.txt
+++ b/docs/requirements.txt
@@ -1,1 +1,2 @@
 mkdocs==1.6.1
+PyYAML==6.0.4
diff --git a/assets/dist/bundle.min.js b/assets/dist/bundle.min.js
--- a/assets/dist/bundle.min.js
+++ b/assets/dist/bundle.min.js
@@ -1,1 +1,2 @@
 console.log(1);
+console.log(2);
"""
        packed = diff_pack.pack_diff(sec_diff, token_budget=4000)
        by_path = {f["path"]: f for f in packed["files"]}
        self.assertEqual(by_path["shit/generated/policy.py"]["risk_tier"], 0)
        self.assertIs(by_path["shit/generated/policy.py"]["compressed"], False)
        self.assertEqual(by_path[".github/workflows/dist/deploy.yml"]["risk_tier"], 0)
        self.assertIs(by_path[".github/workflows/dist/deploy.yml"]["compressed"], False)
        self.assertEqual(by_path["shit/generated/requirements.txt"]["risk_tier"], 0)
        self.assertIs(by_path["shit/generated/requirements.txt"]["compressed"], False)
        self.assertEqual(by_path["docs/requirements.txt"]["risk_tier"], 0)
        self.assertIs(by_path["docs/requirements.txt"]["compressed"], False)
        self.assertEqual(by_path["assets/dist/bundle.min.js"]["risk_tier"], 4)
        self.assertIs(by_path["assets/dist/bundle.min.js"]["compressed"], True)

    def test_hunk_accepts_triple_plus_and_triple_minus_body_lines(self) -> None:
        frontmatter_and_inc = (
            "diff --git a/shit/counter.py b/shit/counter.py\n"
            "--- a/shit/counter.py\n"
            "+++ b/shit/counter.py\n"
            "@@ -1,2 +1,2 @@\n"
            "----\n"
            " keep\n"
            "+++counter;\n"
        )
        packed = diff_pack.pack_diff(frontmatter_and_inc, token_budget=4000)
        self.assertEqual(packed["file_count"], 1)
        self.assertEqual(packed["files"][0]["added"], 1)
        self.assertEqual(packed["files"][0]["removed"], 1)

    def test_diff_pack_fails_closed_on_malformed_hunks_and_headers(self) -> None:
        with self.assertRaisesRegex(diff_pack.DiffPackError, "malformed or quoted"):
            diff_pack.pack_diff(
                'diff --git "a/shit/auth.py" "b/shit/auth.py"\n@@ -1,0 +1,1 @@\n+x\n'
            )
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "malformed unified diff hunk"
        ):
            diff_pack.pack_diff(
                "diff --git a/shit/auth.py b/shit/auth.py\n@@ bogus header @@\n+x\n"
            )
        with self.assertRaisesRegex(diff_pack.DiffPackError, "zero parsed hunks"):
            diff_pack.pack_diff(
                "diff --git a/shit/auth.py b/shit/auth.py\n--- a/shit/auth.py\n+++ b/shit/auth.py\n"
            )
        spoofed = (
            "diff --git a/docs/readme.md b/docs/readme.md\n"
            "--- a/shit/auth.py\n"
            "+++ b/shit/auth.py\n"
            "@@ -1,0 +1,1 @@\n"
            "+x\n"
        )
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "disagrees with 'diff --git'"
        ):
            diff_pack.pack_diff(spoofed)

        truncated_hunk = (
            "diff --git a/shit/auth.py b/shit/auth.py\n"
            "--- a/shit/auth.py\n"
            "+++ b/shit/auth.py\n"
            "@@ -1,2 +1,4 @@\n"
            " line1\n"
            "+added1\n"
        )
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "hunk line count mismatch"
        ):
            diff_pack.pack_diff(truncated_hunk)

    def test_estimate_tokens_and_additive_separator_budget(self) -> None:
        self.assertEqual(diff_pack.estimate_tokens("a[b].c(d,e);"), 12)

        multi_diff = "".join(
            f"diff --git a/docs/file_{i}.md b/docs/file_{i}.md\n"
            f"--- a/docs/file_{i}.md\n"
            f"+++ b/docs/file_{i}.md\n"
            "@@ -1,1 +1,2 @@\n"
            " alpha\n"
            f"+beta_{i}\n"
            for i in range(6)
        )
        full = diff_pack.pack_diff(multi_diff, token_budget=4000)
        full_tokens = diff_pack.estimate_tokens(full["rendered"])
        self.assertEqual(full["used_tokens"], full_tokens)

        for budget in range(diff_pack.MIN_TOKEN_BUDGET, full_tokens + 5):
            packed = diff_pack.pack_diff(
                multi_diff, token_budget=budget, strict_security_budget=False
            )
            actual_rendered_tokens = diff_pack.estimate_tokens(packed["rendered"])
            self.assertEqual(actual_rendered_tokens, packed["used_tokens"])
            self.assertLessEqual(actual_rendered_tokens, budget)
            self.assertIs(packed["within_budget"], True)

    def test_metadata_only_binary_and_git_binary_patch_validation(self) -> None:
        meta_diff = """diff --git a/shit/auth_guard.py b/shit/auth_guard.py
old mode 100644
new mode 100755
diff --git a/docs/old-name.md b/docs/new-name.md
similarity index 100%
rename from docs/old-name.md
rename to docs/new-name.md
diff --git a/assets/icon.bin b/assets/icon.bin
Binary files a/assets/icon.bin and b/assets/icon.bin differ
"""
        packed = diff_pack.pack_diff(meta_diff, token_budget=4000)
        by_path = {f["path"]: f for f in packed["files"]}
        self.assertEqual(
            by_path["shit/auth_guard.py"]["metadata"],
            ["old mode 100644", "new mode 100755"],
        )
        self.assertIn("old mode 100644\nnew mode 100755", packed["rendered"])
        self.assertEqual(
            by_path["docs/new-name.md"]["metadata"],
            [
                "similarity index 100%",
                "rename from docs/old-name.md",
                "rename to docs/new-name.md",
            ],
        )
        self.assertEqual(
            by_path["assets/icon.bin"]["metadata"],
            ["Binary files a/assets/icon.bin and b/assets/icon.bin differ"],
        )

        # Valid GIT binary patch parses cleanly.
        valid_bin = (
            "diff --git a/assets/blob.bin b/assets/blob.bin\n"
            "GIT binary patch\n"
            "literal 4\n"
            "LcmZQz0000100000\n"
        )
        self.assertEqual(
            diff_pack.pack_diff(valid_bin, token_budget=4000)["files"][0]["metadata"],
            ["GIT binary patch"],
        )

        # Zero-byte literal 0 remains valid.
        zero_bin = (
            "diff --git a/assets/empty.bin b/assets/empty.bin\n"
            "GIT binary patch\n"
            "literal 0\n"
        )
        self.assertEqual(
            diff_pack.pack_diff(zero_bin, token_budget=4000)["files"][0]["metadata"],
            ["GIT binary patch"],
        )

        # Smuggled hunk after GIT binary patch -> fail closed.
        smuggled = (
            "diff --git a/shit/auth_guard.py b/shit/auth_guard.py\n"
            "GIT binary patch\n"
            "@@ -1,1 +1,2 @@\n"
            " return False\n"
            "+return True\n"
        )
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "malformed line inside 'GIT binary patch'"
        ):
            diff_pack.pack_diff(smuggled)

        # Conflicting text headers + GIT binary patch -> fail closed.
        mixed_text = (
            "diff --git a/shit/auth_guard.py b/shit/auth_guard.py\n"
            "--- a/shit/auth_guard.py\n"
            "+++ b/shit/auth_guard.py\n"
            "GIT binary patch\n"
            "literal 4\n"
            "LcmZQz0000100000\n"
        )
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "conflicting 'GIT binary patch'"
        ):
            diff_pack.pack_diff(mixed_text)

        # Binary files marker + text hunk -> fail closed.
        mixed_bin = (
            "diff --git a/shit/auth_guard.py b/shit/auth_guard.py\n"
            "Binary files a/shit/auth_guard.py and b/shit/auth_guard.py differ\n"
            "@@ -1,1 +1,2 @@\n"
            " x\n"
            "+y\n"
        )
        with self.assertRaisesRegex(diff_pack.DiffPackError, "mixed binary and text"):
            diff_pack.pack_diff(mixed_bin)

        # Empty or truncated non-zero binary patch -> fail closed.
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "missing literal/delta payload"
        ):
            diff_pack.pack_diff(
                "diff --git a/assets/blob.bin b/assets/blob.bin\nGIT binary patch\n"
            )
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "missing literal/delta payload"
        ):
            diff_pack.pack_diff(
                "diff --git a/assets/blob.bin b/assets/blob.bin\nGIT binary patch\nliteral 4\n"
            )
        with self.assertRaisesRegex(diff_pack.DiffPackError, "missing base85 payload"):
            diff_pack.pack_diff(
                "diff --git a/assets/blob.bin b/assets/blob.bin\nGIT binary patch\n"
                "literal 4\nliteral 4\nLcmZQz0000100000\n"
            )

        # Spoofed, unpaired, and duplicate metadata headers -> fail closed.
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "disagrees with 'diff --git'"
        ):
            diff_pack.pack_diff(
                "diff --git a/docs/a.md b/docs/b.md\n"
                "similarity index 100%\nrename from docs/a.md\nrename to shit/auth.py\n"
            )
        with self.assertRaisesRegex(diff_pack.DiffPackError, "unpaired rename"):
            diff_pack.pack_diff(
                "diff --git a/shit/a.py b/shit/b.py\nrename from shit/a.py\n"
            )
        with self.assertRaisesRegex(diff_pack.DiffPackError, "unpaired copy"):
            diff_pack.pack_diff(
                "diff --git a/shit/a.py b/shit/b.py\ncopy to shit/b.py\n"
            )
        with self.assertRaisesRegex(diff_pack.DiffPackError, "unpaired mode"):
            diff_pack.pack_diff("diff --git a/shit/a.py b/shit/a.py\nold mode 100644\n")
        with self.assertRaisesRegex(diff_pack.DiffPackError, "duplicate 'old mode'"):
            diff_pack.pack_diff(
                "diff --git a/shit/a.py b/shit/a.py\nold mode 100644\nold mode 100644\nnew mode 100755\n"
            )
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "neither hunks nor metadata"
        ):
            diff_pack.pack_diff(
                "diff --git a/docs/a.md b/docs/a.md\nindex 1111111..2222222 100644\n"
            )


class FindingDedupTests(TempDirCase):
    def test_finding_dedup_tracks_new_repeat_s3_fixed_reopened_and_monotonic_round(
        self,
    ) -> None:
        f1_a = diff_pack.parse_finding(
            {
                "path": "./shit/auth_guard.py",
                "symbol": "verify_token",
                "line_start": 12,
                "line_end": 14,
                "severity": "High",
                "rule_class": "O1",
                "message": "Missing bound check",
                "round": 1,
                "tool": "reviewer-a",
            }
        )
        f1_b = diff_pack.parse_finding(
            {
                "path": "shit/auth_guard.py",
                "symbol": "VERIFY_TOKEN",
                "line_start": 13,
                "line_end": 15,
                "severity": "high",
                "rule_class": "o1",
                "message": "Unbounded token length",
                "round": 1,
                "tool": "reviewer-b",
            }
        )
        f2_other = diff_pack.parse_finding(
            {
                "path": "shit/diff_pack.py",
                "symbol": "",
                "line_start": 42,
                "line_end": 44,
                "severity": "medium",
                "rule_class": "P1",
                "message": "Missing header check",
                "round": 1,
                "tool": "reviewer",
            }
        )
        self.assertEqual(
            diff_pack.finding_fingerprint(f1_a), diff_pack.finding_fingerprint(f1_b)
        )
        fp1 = diff_pack.finding_fingerprint(f1_a)
        fp2 = diff_pack.finding_fingerprint(f2_other)

        r1 = diff_pack.deduplicate_findings([f1_a, f1_b, f2_other], current_round=1)
        self.assertEqual(r1["counts"]["unique_total"], 2)
        self.assertEqual(r1["counts"]["collapsed_duplicates"], 1)
        self.assertEqual(r1["counts"]["new"], 2)
        self.assertEqual(r1["entries"][fp1]["tools"], ["reviewer-a", "reviewer-b"])

        # Non-advancing round must fail closed.
        with self.assertRaisesRegex(diff_pack.DiffPackError, "advance strictly"):
            diff_pack.deduplicate_findings([f1_a], prior_store=r1, current_round=1)

        # In-memory tampered prior_store rejected.
        bad_store = dict(r1)
        bad_store["current_round"] = 99
        with self.assertRaisesRegex(diff_pack.DiffPackError, "SHA-256 integrity"):
            diff_pack.deduplicate_findings(
                [f1_a], prior_store=bad_store, current_round=2
            )

        # R1-07: malformed prior_store entry missing keys or bad enum raises DiffPackError (never KeyError).
        malformed_store = {
            "format": diff_pack.FINDING_STORE_FORMAT,
            "current_round": 1,
            "counts": r1["counts"],
            "entries": {
                fp1: {
                    "line_start": 10,
                    "line_end": 12,
                    "first_round": 1,
                    "last_round": 1,
                    "rounds_seen": [1],
                    "tools": ["reviewer-a"],
                }
            },
        }
        malformed_store["store_sha256"] = diff_pack._store_digest(malformed_store)
        with self.assertRaisesRegex(diff_pack.DiffPackError, "malformed entry"):
            diff_pack.deduplicate_findings(
                [f1_a], prior_store=malformed_store, current_round=2
            )

        bad_state_entry = dict(r1["entries"][fp1])
        bad_state_entry["state"] = "bogus-state"
        bad_state_store = {
            "format": diff_pack.FINDING_STORE_FORMAT,
            "current_round": 1,
            "counts": r1["counts"],
            "entries": {fp1: bad_state_entry},
        }
        bad_state_store["store_sha256"] = diff_pack._store_digest(bad_state_store)
        with self.assertRaisesRegex(diff_pack.DiffPackError, "malformed entry"):
            diff_pack.deduplicate_findings(
                [f1_a], prior_store=bad_state_store, current_round=2
            )

        r2 = diff_pack.deduplicate_findings([f1_a], prior_store=r1, current_round=2)
        self.assertEqual(r2["entries"][fp1]["state"], "repeat")
        self.assertEqual(r2["entries"][fp2]["state"], "fixed")

        with self.assertRaisesRegex(diff_pack.DiffPackError, "advance strictly"):
            diff_pack.deduplicate_findings([f1_a], prior_store=r2, current_round=1)

        r3 = diff_pack.deduplicate_findings(
            [f1_a, f2_other], prior_store=r2, current_round=3
        )
        self.assertEqual(r3["entries"][fp1]["state"], "s3_repeat")
        self.assertEqual(r3["entries"][fp2]["state"], "reopened")

        store_path = self.tmp_path / "findings.json"
        diff_pack.save_finding_store(store_path, r3)
        self.assertEqual(stat.S_IMODE(store_path.stat().st_mode), 0o600)
        reloaded = diff_pack.load_finding_store(store_path)
        self.assertEqual(reloaded["store_sha256"], r3["store_sha256"])

        tampered = json.loads(store_path.read_text(encoding="utf-8"))
        tampered["entries"][fp1]["state"] = "fixed"
        _write_private(store_path, json.dumps(tampered))
        with self.assertRaisesRegex(diff_pack.DiffPackError, "SHA-256 integrity"):
            diff_pack.load_finding_store(store_path)

        # R2-04: Resealed prior_store with mismatched finding fields vs fingerprint key must fail.
        resealed = copy.deepcopy(r3)
        resealed["entries"][fp1]["path"] = "shit/other_module.py"
        resealed["store_sha256"] = diff_pack._store_digest(resealed)
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "does not match its finding fields"
        ):
            diff_pack.deduplicate_findings(
                [f1_a], prior_store=resealed, current_round=4
            )

    def test_dedup_open_precedence_over_fixed_in_same_round(self) -> None:
        f_open = diff_pack.parse_finding(
            {
                "path": "shit/auth_guard.py",
                "symbol": "verify_token",
                "line_start": 10,
                "line_end": 12,
                "severity": "high",
                "rule_class": "O1",
                "message": "Still open",
                "tool": "reviewer-a",
                "status": "open",
            }
        )
        f_fixed = diff_pack.parse_finding(
            {
                "path": "shit/auth_guard.py",
                "symbol": "verify_token",
                "line_start": 10,
                "line_end": 12,
                "severity": "high",
                "rule_class": "O1",
                "message": "Claimed fixed",
                "tool": "reviewer-b",
                "status": "fixed",
            }
        )
        fp = diff_pack.finding_fingerprint(f_open)
        res_of = diff_pack.deduplicate_findings([f_open, f_fixed], current_round=1)
        self.assertEqual(res_of["entries"][fp]["state"], "new")
        self.assertEqual(res_of["entries"][fp]["tools"], ["reviewer-a", "reviewer-b"])
        res_fo = diff_pack.deduplicate_findings([f_fixed, f_open], current_round=1)
        self.assertEqual(res_fo["entries"][fp]["state"], "new")


class HandoffEnvelopeTests(TempDirCase):
    def test_handoff_envelope_round_trip_bindings_and_optional_presence(self) -> None:
        env = _build_valid_envelope()
        path = self.tmp_path / "handoff.json"
        handoff_envelope.write_handoff_envelope(path, env)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

        loaded = handoff_envelope.load_handoff_envelope(
            path,
            expected_commit_sha=COMMIT_A,
            expected_issue="example/repo#440",
            expected_stage="implementer",
        )
        self.assertEqual(loaded, env)

        with self.assertRaisesRegex(
            handoff_envelope.HandoffEnvelopeError, "commit_sha binding mismatch"
        ):
            handoff_envelope.load_handoff_envelope(path, expected_commit_sha=COMMIT_B)

        # Minimal envelope omitting optional top-level keys and summary round-trips cleanly.
        minimal_doc: dict[str, Any] = {
            "schema_version": handoff_envelope.ENVELOPE_SCHEMA_VERSION,
            "format": handoff_envelope.ENVELOPE_FORMAT,
            "stage": "implementer",
            "target_stage": "reviewer",
            "issue": "example/repo#440",
            "commit_sha": COMMIT_A,
            "changed_files": ["shit/handoff_envelope.py"],
            "test_results": [{"command": "unittest", "exit_code": 0, "passed": True}],
            "cleanup": {"removed": [], "kept": ["shit/handoff_envelope.py"]},
            "cia_impact": {
                "confidentiality": "none",
                "integrity": "sha256 sealed",
                "availability": "offline",
                "hardening_level": "Tier-0",
            },
            "local_llm": "n/a - code and implementation work",
            "created_at": "2026-12-30T05:00:00Z",
            "attempt": 1,
        }
        minimal_doc["envelope_sha256"] = handoff_envelope.compute_envelope_sha256(
            minimal_doc
        )
        parsed = handoff_envelope.parse_handoff_envelope(minimal_doc)
        self.assertEqual(parsed.to_dict(), minimal_doc)
        for omitted in ("review_verdict", "stop_rule", "finding_fingerprints", "notes"):
            self.assertNotIn(omitted, parsed.to_dict())
        self.assertNotIn("summary", parsed.to_dict()["test_results"][0])

        min_path = self.tmp_path / "minimal.json"
        handoff_envelope.write_handoff_envelope(min_path, parsed)
        reloaded = handoff_envelope.load_handoff_envelope(
            min_path, expected_commit_sha=COMMIT_A
        )
        self.assertEqual(reloaded.to_dict(), minimal_doc)

        # Explicit default optional fields also round-trip identically.
        explicit_doc = dict(minimal_doc)
        explicit_doc["notes"] = ""
        explicit_doc["finding_fingerprints"] = []
        explicit_doc["test_results"] = [
            {"command": "unittest", "exit_code": 0, "passed": True, "summary": ""}
        ]
        explicit_doc["envelope_sha256"] = handoff_envelope.compute_envelope_sha256(
            explicit_doc
        )
        parsed_explicit = handoff_envelope.parse_handoff_envelope(explicit_doc)
        self.assertEqual(parsed_explicit.to_dict(), explicit_doc)
        exp_path = self.tmp_path / "explicit.json"
        handoff_envelope.write_handoff_envelope(exp_path, parsed_explicit)
        self.assertEqual(
            handoff_envelope.load_handoff_envelope(exp_path).to_dict(), explicit_doc
        )

    def test_handoff_envelope_rejects_unknown_tampered_oversized_and_special_files(
        self,
    ) -> None:
        env = _build_valid_envelope()
        doc = env.to_dict()

        extra = dict(doc)
        extra["injected_field"] = "evil"
        with self.assertRaisesRegex(
            handoff_envelope.HandoffEnvelopeError, "unknown fields"
        ):
            handoff_envelope.parse_handoff_envelope(extra)

        tampered = dict(doc)
        tampered["notes"] = "silently altered after signing"
        with self.assertRaisesRegex(
            handoff_envelope.HandoffEnvelopeError, "integrity check failed"
        ):
            handoff_envelope.parse_handoff_envelope(tampered)

        bad_test = dict(doc)
        bad_test["test_results"] = [
            {"command": "unittest", "exit_code": 1, "passed": True, "summary": ""}
        ]
        bad_test["envelope_sha256"] = handoff_envelope.compute_envelope_sha256(bad_test)
        with self.assertRaisesRegex(
            handoff_envelope.HandoffEnvelopeError, "non-zero exit_code"
        ):
            handoff_envelope.parse_handoff_envelope(bad_test)

        with self.assertRaisesRegex(
            handoff_envelope.HandoffEnvelopeError, "duplicate JSON key"
        ):
            handoff_envelope.parse_handoff_envelope(
                '{"stage":"implementer","stage":"reviewer"}'
            )

        huge = b"{" + b" " * (handoff_envelope.MAX_ENVELOPE_BYTES + 10) + b"}"
        with self.assertRaisesRegex(handoff_envelope.HandoffEnvelopeError, "byte cap"):
            handoff_envelope.parse_handoff_envelope(huge)

        with self.assertRaisesRegex(
            handoff_envelope.HandoffEnvelopeError, "review_verdict"
        ):
            _build_valid_envelope(
                stage="reviewer",
                target_stage="coordinator",
                review_verdict="n/a",
                stop_rule="n/a",
            )

        p = self.tmp_path / "env.json"
        handoff_envelope.write_handoff_envelope(p, env)
        link = self.tmp_path / "env-link.json"
        link.symlink_to(p)
        with self.assertRaisesRegex(handoff_envelope.HandoffEnvelopeError, "symlink"):
            handoff_envelope.load_handoff_envelope(link)

        fifo = self.tmp_path / "env.fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(
            handoff_envelope.HandoffEnvelopeError, r"non-regular|FIFO"
        ):
            handoff_envelope.load_handoff_envelope(fifo)

    def test_handoff_one_bounded_retry_then_escalate_and_attempt_match(self) -> None:
        bad_raw = '{"format": "wrong"}'
        first = handoff_envelope.evaluate_handoff_attempt(bad_raw, attempt=1)
        self.assertIs(first.valid, False)
        self.assertEqual(first.action, "retry")
        self.assertEqual(first.next_attempt, 2)
        self.assertTrue(first.errors)

        second = handoff_envelope.evaluate_handoff_attempt(bad_raw, attempt=2)
        self.assertIs(second.valid, False)
        self.assertEqual(second.action, "escalate")
        self.assertIsNone(second.next_attempt)

        valid_env = _build_valid_envelope(attempt=2)
        ok = handoff_envelope.evaluate_handoff_attempt(
            json.dumps(valid_env.to_dict()),
            attempt=2,
            expected_commit_sha=COMMIT_A,
        )
        self.assertIs(ok.valid, True)
        self.assertEqual(ok.action, "accept")
        self.assertEqual(ok.envelope, valid_env)

        env_attempt_1 = _build_valid_envelope(attempt=1)
        mismatch = handoff_envelope.evaluate_handoff_attempt(
            json.dumps(env_attempt_1.to_dict()),
            attempt=2,
            expected_commit_sha=COMMIT_A,
        )
        self.assertIs(mismatch.valid, False)
        self.assertEqual(mismatch.action, "escalate")
        self.assertTrue(
            any("does not match expected attempt" in e for e in mismatch.errors)
        )

    def test_cli_diff_pack_and_handoff_end_to_end(self) -> None:
        diff_file = self.tmp_path / "pr.diff"
        _write_private(diff_file, SAMPLE_DIFF)
        rc_dp, out_dp, _ = _run_cli(
            diff_pack.main, ["pack", "--diff-file", str(diff_file), "--json"]
        )
        self.assertEqual(rc_dp, 0)
        dp_doc = json.loads(out_dp)
        self.assertIs(dp_doc["ok"], True)
        self.assertEqual(dp_doc["files"][0]["path"], "shit/auth_guard.py")

        env_path = self.tmp_path / "handoff.json"
        handoff_envelope.write_handoff_envelope(env_path, _build_valid_envelope())
        # R1-05: CLI validate fails closed (exit 2) without --expected-commit and --expected-issue.
        rc_unbound, _, err_unbound = _run_cli(
            handoff_envelope.main,
            ["validate", "--file", str(env_path), "--json"],
        )
        self.assertEqual(rc_unbound, 2)
        self.assertIn("--expected-commit and --expected-issue", err_unbound)

        rc_opt_in, out_opt_in, _ = _run_cli(
            handoff_envelope.main,
            ["validate", "--file", str(env_path), "--allow-unbound", "--json"],
        )
        self.assertEqual(rc_opt_in, 0)
        self.assertIs(json.loads(out_opt_in)["ok"], True)

        rc_ho, out_ho, _ = _run_cli(
            handoff_envelope.main,
            [
                "validate",
                "--file",
                str(env_path),
                "--expected-commit",
                COMMIT_A,
                "--expected-issue",
                "example/repo#440",
                "--json",
            ],
        )
        self.assertEqual(rc_ho, 0)
        ho_doc = json.loads(out_ho)
        self.assertIs(ho_doc["ok"], True)
        self.assertEqual(ho_doc["action"], "accept")


class ReviewThreadRegression462Tests(TempDirCase):
    """Regressions for the Copilot review threads on SHIT PR #462 (diff_pack and handoff_envelope)."""

    def test_invalid_framework_selection_never_lowers_the_risk_tier(self) -> None:
        # 5106480160: a FrameworkError must surface as DiffPackError, never fall back to ('CIA',).
        with self.assertRaises(diff_pack.DiffPackError):
            diff_pack.classify_diff_path(
                "shit/auth_guard.py", enabled_frameworks=["NOT_A_FRAMEWORK"]
            )
        with self.assertRaises(diff_pack.DiffPackError):
            diff_pack.pack_diff(SAMPLE_DIFF, enabled_frameworks=["NOT_A_FRAMEWORK"])
        with self.assertRaises(diff_pack.DiffPackError):
            diff_pack.classify_diff_path(
                "shit/auth_guard.py", extra_rules={"BAD": ["x"]}
            )

    def test_security_sensitive_docs_and_tests_keep_the_security_tier(self) -> None:
        # 5106480188: docs/auth.md and tests/test_auth.py are STRIDE paths, not tier 3.
        for path in ("docs/auth.md", "tests/test_auth.py"):
            tier, label, req = diff_pack.classify_diff_path(path)
            self.assertEqual((tier, label), (0, "security-critical"), path)
            self.assertIn("STRIDE", req)
        tier, label, _ = diff_pack.classify_diff_path("docs/notes.md")
        self.assertEqual((tier, label), (3, "tests-or-docs"))
        big = "diff --git a/docs/auth.md b/docs/auth.md\n@@ -1,0 +1,180 @@\n" + "".join(
            f"+token check line {i}\n" for i in range(180)
        )
        with self.assertRaisesRegex(
            diff_pack.DiffPackError, "security-critical diff hunk truncated"
        ):
            diff_pack.pack_diff(big, token_budget=128, strict_security_budget=True)

    def test_combined_unique_entries_are_capped_before_insert(self) -> None:
        # 5106480291: a full prior store plus one new unique finding must be refused.
        def make(i: int) -> diff_pack.ReviewFinding:
            return diff_pack.parse_finding(
                {
                    "path": "shit/auth_guard.py",
                    "symbol": f"verify_token_{i}",
                    "line_start": 1,
                    "line_end": 1,
                    "severity": "low",
                    "rule_class": "O1",
                    "message": f"finding {i}",
                    "round": 1,
                    "tool": "reviewer-a",
                }
            )

        first = diff_pack.deduplicate_findings(
            [make(i) for i in range(diff_pack.MAX_FINDINGS)], current_round=1
        )
        self.assertEqual(first["counts"]["unique_total"], diff_pack.MAX_FINDINGS)
        with self.assertRaisesRegex(diff_pack.DiffPackError, "exceeds cap"):
            diff_pack.deduplicate_findings(
                [make(diff_pack.MAX_FINDINGS)], prior_store=first, current_round=2
            )
        # A repeat of an existing entry never grows the store and stays allowed.
        again = diff_pack.deduplicate_findings(
            [make(0)], prior_store=first, current_round=2
        )
        self.assertEqual(again["counts"]["unique_total"], diff_pack.MAX_FINDINGS)

    def test_dedup_store_is_serialized_by_a_per_store_lock(self) -> None:
        # 5106480204: load, dedup and save hold one advisory lock per store.
        findings_file = self.tmp_path / "findings.json"
        _write_private(
            findings_file,
            json.dumps(
                [
                    {
                        "path": "shit/auth_guard.py",
                        "symbol": "verify_token",
                        "line_start": 1,
                        "line_end": 2,
                        "severity": "high",
                        "rule_class": "O1",
                        "message": "Missing bound check",
                        "round": 1,
                        "tool": "reviewer-a",
                    }
                ]
            ),
        )
        store = self.tmp_path / "store.json"
        argv = [
            "dedup",
            "--findings",
            str(findings_file),
            "--store",
            str(store),
            "--round",
            "1",
            "--json",
        ]
        with (
            mock.patch.object(diff_pack, "STORE_LOCK_TIMEOUT_S", 0.2),
            eval_diff.advisory_lock(store, timeout=1.0),
        ):
            rc, _, err = _run_cli(diff_pack.main, argv)
        self.assertEqual(rc, 2)
        self.assertIn("timed out waiting for the store lock", err)
        self.assertFalse(store.exists())
        rc_ok, _, _ = _run_cli(diff_pack.main, argv)
        self.assertEqual(rc_ok, 0)
        self.assertTrue(store.exists())
        self.assertEqual(
            stat.S_IMODE((self.tmp_path / ".store.json.lock").stat().st_mode), 0o600
        )

    def test_handoff_rejects_surrounding_whitespace_in_changed_files(self) -> None:
        # 5106480403: no silent normalization that desynchronizes the sealed digest.
        doc = _build_valid_envelope().to_dict()
        for bad in (
            " shit/eval_loop.py",
            "shit/eval_loop.py ",
            "\u00a0shit/eval_loop.py",
        ):
            mutated = copy.deepcopy(doc)
            mutated["changed_files"][0] = bad
            mutated["envelope_sha256"] = handoff_envelope.compute_envelope_sha256(
                mutated
            )
            with self.assertRaises(
                handoff_envelope.HandoffEnvelopeError, msg=repr(bad)
            ):
                handoff_envelope.parse_handoff_envelope(mutated)
        with self.assertRaisesRegex(
            handoff_envelope.HandoffEnvelopeError, "whitespace"
        ):
            _build_valid_envelope(changed_files=[" shit/eval_loop.py"])


if __name__ == "__main__":
    unittest.main()
