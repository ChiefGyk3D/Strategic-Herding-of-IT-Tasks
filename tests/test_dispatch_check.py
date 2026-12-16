"""Tests for `shit dispatch-check` and `shit.dispatch_check` (issue #345)."""

import contextlib
import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap
from _helpers import BRIEF

from shit import (
    cli,
    cli_dispatch_check,
    config,
    dispatch_check,
    project,
    run,
    store,
    store_tasks,
)
from shit.errors import FAILED_CLOSED, PRECONDITION, ContractError, ShitError

ROOT = _bootstrap.ROOT

BASE_CONFIG = """\
schema_version = 1

[project]
name = "example-project"

[tracker]
repository = "example-owner/example-repo"

[roles]
names = ["implementer", "reviewer", "researcher", "planner"]

[review]
destination = "reviewer role"

[storage]
root = ".shit"

[log]
file = ".shit/events.jsonl"

[privacy]
scan = true

[local_model]
context_tokens = 32768
"""

ALL_PATTERNS = 'issue_patterns = ["task_id", "github", "hash", "jira"]\n'

PATTERN_ONLY_SETTINGS = config.parse(
    BASE_CONFIG + '\n[dispatch_check]\nissue_lookup = "pattern_only"\n' + ALL_PATTERNS
)

VALID_BRIEF = (
    "Issue: example-owner/example-repo#42\n\nImplement the requested feature.\n"
)
SECURITY_BRIEF = (
    "Issue: example-owner/example-repo#42\nrole: security\n\nRun security review.\n"
)


def run_cli(argv, *, cwd=None):
    out, err = io.StringIO(), io.StringIO()
    code = cli_dispatch_check.main(list(argv), cwd=cwd, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class IssuePatternValidationTests(unittest.TestCase):
    def test_builtin_and_prefix_patterns_are_accepted(self):
        for pat in (
            "task_id",
            "github",
            "hash",
            "jira",
            "prefix:INC",
            "prefix:PROJ-",
            "prefix:org/repo#",
            "prefix:task-",
        ):
            self.assertEqual(config.validate_issue_pattern(pat), pat)

    def test_arbitrary_and_backtracking_regexes_are_rejected(self):
        unsafe = (
            "",
            "   ",
            "a*a*a*a*a*a*a*a*b",
            "(a+)+$",
            "(a|aa)+",
            "([a-z0-9]+)*#",
            "#[0-9]+",
            r"\bINC[0-9]{7}\b",
            "prefix:",
            "prefix:-bad",
            "prefix:a*b",
            "prefix:" + "A" * 33,
            "unknown_builtin",
            "github\n",
            "bad\x00pat",
        )
        for pat in unsafe:
            with self.subTest(pat=pat), self.assertRaises(ContractError) as ctx:
                config.validate_issue_pattern(pat)
            self.assertEqual(ctx.exception.code, 3)

    def test_prefix_matcher_extracts_and_is_linear(self):
        settings = config.parse(
            BASE_CONFIG
            + '\n[dispatch_check]\nissue_lookup = "pattern_only"\nissue_patterns = ["prefix:INC"]\n'
        )
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", "m1", "Ticket INC0001234.\n", settings=settings
            ).allowed
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m1", "Issue: #42\n", settings=settings
            ).allowed
        )
        # Adversarial long line must remain strictly linear and refuse missing ref quickly.
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m1", "a" * 50000 + "\n", settings=settings
            ).allowed
        )

    def test_unterminated_html_comments_256k_stay_linear(self):
        # 256 KiB of repeated unterminated "<!--" must fail fast (< 0.2s) in both normal and strict modes.
        payload_256k = "<!--" * 65536
        self.assertEqual(len(payload_256k), 262144)

        start = time.monotonic()
        self.assertIsNone(dispatch_check._visible_lines(payload_256k))
        self.assertLess(time.monotonic() - start, 0.2)

        max_settings = config.parse(
            BASE_CONFIG
            + '\n[dispatch_check]\nissue_lookup = "pattern_only"\nmax_brief_bytes = 262144\n'
        )
        start = time.monotonic()
        res = dispatch_check.check_brief(
            "codex", "m1", payload_256k, settings=max_settings
        )
        self.assertLess(time.monotonic() - start, 0.2)
        self.assertFalse(res.allowed)
        self.assertTrue(any("unterminated HTML comment" in r for r in res.reasons))

        # Strict brief mode (64 KiB cap in shit/brief.py) must also stay linear (< 0.2s).
        payload_64k = "<!--" * 16384
        strict_settings = config.parse(
            BASE_CONFIG
            + '\n[dispatch_check]\nissue_lookup = "pattern_only"\nstrict_brief_format = true\n'
        )
        start = time.monotonic()
        res = dispatch_check.check_brief(
            "codex", "m1", payload_64k, settings=strict_settings
        )
        self.assertLess(time.monotonic() - start, 0.2)
        self.assertFalse(res.allowed)

        # Boundary-spliced unterminated comment is also refused.
        self.assertIsNone(dispatch_check._visible_lines("<!<!--ok-->--"))


class ConfigValidationTests(unittest.TestCase):
    def test_defaults_applied_when_section_absent(self):
        cfg = config.parse(BASE_CONFIG)["dispatch_check"]
        self.assertEqual(
            cfg["clients"], ["antigravity", "claude", "codex", "copilot", "prompt"]
        )
        self.assertIn("implementer", cfg["worker_kinds"])
        self.assertTrue(cfg["require_model"])
        self.assertTrue(cfg["require_issue_ref"])
        self.assertTrue(cfg["privacy_scan"])
        self.assertFalse(cfg["require_kind"])
        self.assertFalse(cfg["strict_brief_format"])
        self.assertFalse(cfg["enforce_on_run"])
        self.assertEqual(cfg["issue_lookup"], "store")
        self.assertEqual(cfg["issue_patterns"], ["task_id"])
        self.assertEqual(cfg["issue_ref_header_lines"], 5)
        self.assertEqual(cfg["max_brief_bytes"], 65536)

    def test_valid_custom_section(self):
        extra = """
[dispatch_check]
clients = ["codex", "internal-runner"]
worker_kinds = ["implementer", "security"]
require_kind = true
security_kinds = ["security"]
require_model = true
denied_models = ["legacy-model"]
require_issue_ref = true
issue_patterns = ["prefix:INC", "jira"]
issue_ref_header_lines = 1
issue_lookup = "file"
issue_file = ".shit/open-issues.json"
max_brief_bytes = 4096
privacy_scan = true
strict_brief_format = false
enforce_on_run = true

[dispatch_check.allowed_models]
"*" = ["model-a", "model-b"]
codex = ["model-a"]
security = ["model-b"]

[dispatch_check.require_capabilities]
"*" = ["write_surface_gate"]
security = ["sandbox_network_off"]
"""
        cfg = config.parse(BASE_CONFIG + extra)["dispatch_check"]
        self.assertEqual(cfg["clients"], ["codex", "internal-runner"])
        self.assertEqual(cfg["issue_lookup"], "file")
        self.assertEqual(cfg["issue_file"], ".shit/open-issues.json")
        self.assertEqual(cfg["allowed_models"]["codex"], ["model-a"])
        self.assertEqual(
            cfg["require_capabilities"]["security"], ["sandbox_network_off"]
        )

    def test_rejects_unknown_and_invalid_keys(self):
        bad_configs = (
            "[dispatch_check]\nunknown_key = true\n",
            "[dispatch_check]\nclients = []\n",
            '[dispatch_check]\nclients = ["BadUpper"]\n',
            '[dispatch_check]\nclients = ["codex", "codex"]\n',
            "[dispatch_check]\nworker_kinds = []\n",
            "[dispatch_check]\nrequire_model = 1\n",
            '[dispatch_check]\nissue_lookup = "pattern"\n',
            '[dispatch_check]\nissue_lookup = "github"\n',
            '[dispatch_check]\nissue_lookup = "file"\n',
            '[dispatch_check]\nissue_lookup = "file"\nissue_file = "../escape.json"\n',
            '[dispatch_check]\nissue_lookup = "file"\nissue_file = "/tmp/open.json"\n',
            "[dispatch_check]\nissue_ref_header_lines = -1\n",
            "[dispatch_check]\nissue_ref_header_lines = 51\n",
            "[dispatch_check]\nissue_ref_header_lines = true\n",
            "[dispatch_check]\nmax_brief_bytes = 0\n",
            "[dispatch_check]\nmax_brief_bytes = 262145\n",
            "[dispatch_check]\nmax_brief_bytes = false\n",
            '[dispatch_check]\nissue_patterns = ["a*a*a*a*a*a*a*a*b"]\n',
            '[dispatch_check]\nissue_patterns = ["github", "github"]\n',
            '[dispatch_check]\ndenied_models = ["any-model"]\n',
            '[dispatch_check.allowed_models]\nunknown-client = ["m1"]\n',
            "[dispatch_check.allowed_models]\ncodex = []\n",
            '[dispatch_check.allowed_models]\ncodex = ["m1", "m1"]\n',
            '[dispatch_check.require_capabilities]\nunknown-kind = ["write_surface_gate"]\n',
            '[dispatch_check.require_capabilities]\nimplementer = ["not_a_control"]\n',
            '[dispatch_check.require_capabilities]\nimplementer = ["write_surface_gate", "write_surface_gate"]\n',
        )
        for snippet in bad_configs:
            with self.subTest(snippet=snippet), self.assertRaises(ContractError) as ctx:
                config.parse(BASE_CONFIG + "\n" + snippet)
            self.assertEqual(ctx.exception.code, 3)

    def test_duplicate_toml_key_rejected(self):
        dup = (
            BASE_CONFIG
            + "\n[dispatch_check]\nrequire_model = true\nrequire_model = false\n"
        )
        with self.assertRaises(ContractError) as ctx:
            config.parse(dup)
        self.assertEqual(ctx.exception.code, 3)


class DispatchCheckLibraryTests(unittest.TestCase):
    def test_default_config_denies_unverified_issue_ref_without_store(self):
        # Default issue_lookup is "store" with issue_patterns = ["task_id"]:
        # an unverified "#1" or task ref without a store must be denied.
        res = dispatch_check.check_brief("codex", "model-x", "Issue: #1\n\nWork.\n")
        self.assertFalse(res.allowed)
        res_task = dispatch_check.check_brief(
            "codex", "model-x", "Issue: task-1\n\nWork.\n"
        )
        self.assertFalse(res_task.allowed)
        self.assertTrue(any("store" in r for r in res_task.reasons))

    def test_allows_valid_brief_variants_with_pattern_only(self):
        for brief_text, kind in (
            ("Issue: owner/repo#123\n\nDo the work.\n", None),
            ("Working on #42 today.\n\nDetails here.\n", None),
            ("Task PROJ-99: fix parser.\n", None),
            ("Issue: task-7\n\nImplement.\n", None),
            (BRIEF, "implementer"),
            ("Issue: owner/repo#7\r\n\tIndented line\r\n", None),
        ):
            with self.subTest(brief_text=brief_text[:30]):
                res = dispatch_check.check_brief(
                    "codex",
                    "model-x",
                    brief_text,
                    kind=kind,
                    settings=PATTERN_ONLY_SETTINGS,
                )
                self.assertTrue(res.allowed, res.reasons)
                self.assertEqual(res.reasons, ())

    def test_client_and_worker_kind_checks(self):
        res = dispatch_check.check_brief(
            "secret-unknown-client",
            "model-x",
            VALID_BRIEF,
            settings=PATTERN_ONLY_SETTINGS,
        )
        self.assertFalse(res.allowed)
        self.assertNotIn("secret-unknown-client", " ".join(res.reasons))

        res = dispatch_check.check_brief(
            "codex",
            "model-x",
            VALID_BRIEF,
            kind="secret-bad-kind",
            settings=PATTERN_ONLY_SETTINGS,
        )
        self.assertFalse(res.allowed)
        self.assertNotIn("secret-bad-kind", " ".join(res.reasons))

        settings = config.parse(
            BASE_CONFIG
            + '\n[dispatch_check]\nrequire_kind = true\nissue_lookup = "pattern_only"\n'
            + ALL_PATTERNS
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "model-x", VALID_BRIEF, settings=settings
            ).allowed
        )
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", "model-x", VALID_BRIEF, kind="implementer", settings=settings
            ).allowed
        )

    def test_model_policy_and_cyber_tier_isolation(self):
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", None, VALID_BRIEF, settings=PATTERN_ONLY_SETTINGS
            ).allowed
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "   ", VALID_BRIEF, settings=PATTERN_ONLY_SETTINGS
            ).allowed
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "any-model", VALID_BRIEF, settings=PATTERN_ONLY_SETTINGS
            ).allowed
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m\x1b[31m", VALID_BRIEF, settings=PATTERN_ONLY_SETTINGS
            ).allowed
        )

        settings = config.parse(
            BASE_CONFIG
            + """
[routing]
models = ["model-a", "model-b", "cyber-x"]
cyber_model = "cyber-x"

[routing.tasks.adversarial-security-review]
models = ["cyber-x"]

[dispatch_check]
issue_lookup = "pattern_only"
issue_patterns = ["task_id", "github", "hash", "jira"]
denied_models = ["bad-model"]

[dispatch_check.allowed_models]
codex = ["model-a", "cyber-x"]
implementer = ["model-a"]
"""
        )
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", "model-a", VALID_BRIEF, kind="implementer", settings=settings
            ).allowed
        )
        # Allow side is exact case-sensitive.
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "Model-A", VALID_BRIEF, kind="implementer", settings=settings
            ).allowed
        )
        # Disallowed by client allowlist.
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "model-b", VALID_BRIEF, kind="reviewer", settings=settings
            ).allowed
        )
        # Denied model uses loose folding (case + punctuation + Unicode).
        for variant in ("bad-model", "BAD_MODEL", "Bad.Model"):
            self.assertFalse(
                dispatch_check.check_brief(
                    "claude", variant, VALID_BRIEF, settings=settings
                ).allowed
            )
        # Cyber model isolation: non-security kind, omitted kind, folded id -> denied.
        self.assertFalse(
            dispatch_check.check_brief(
                "codex",
                "cyber-x",
                SECURITY_BRIEF,
                kind="implementer",
                settings=settings,
            ).allowed
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "cyber-x", SECURITY_BRIEF, settings=settings
            ).allowed
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "CYBER_X", SECURITY_BRIEF, kind="security", settings=settings
            ).allowed
        )
        # Cyber model with --kind security MUST ALSO have explicit security role/class in brief!
        implementer_brief = "Issue: example-owner/example-repo#42\nrole: implementer\n\nBuild feature.\n"
        self.assertFalse(
            dispatch_check.check_brief(
                "codex",
                "cyber-x",
                implementer_brief,
                kind="security",
                settings=settings,
            ).allowed
        )
        # Brief with no role/class header at all -> denied for security/cyber dispatch!
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "cyber-x", VALID_BRIEF, kind="security", settings=settings
            ).allowed
        )
        # Role hidden inside fenced code block does not satisfy security header requirement.
        fenced_role = "Issue: example-owner/example-repo#42\n```\nrole: security\n```\n"
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "cyber-x", fenced_role, kind="security", settings=settings
            ).allowed
        )
        # Brief with explicit security role or security class passes.
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", "cyber-x", SECURITY_BRIEF, kind="security", settings=settings
            ).allowed
        )
        sec_class_brief = (
            "Issue: example-owner/example-repo#42\nclass: security-review\n\nAudit.\n"
        )
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", "cyber-x", sec_class_brief, kind="security", settings=settings
            ).allowed
        )

    def test_brief_role_and_class_header_agreement(self):
        # Role in brief must match --kind even for non-security briefs.
        imp_brief = "Issue: owner/repo#1\nrole: implementer\n\nWork.\n"
        self.assertTrue(
            dispatch_check.check_brief(
                "codex",
                "m1",
                imp_brief,
                kind="implementer",
                settings=PATTERN_ONLY_SETTINGS,
            ).allowed
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex",
                "m1",
                imp_brief,
                kind="reviewer",
                settings=PATTERN_ONLY_SETTINGS,
            ).allowed
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m1", imp_brief, kind=None, settings=PATTERN_ONLY_SETTINGS
            ).allowed
        )
        # Duplicate role header refused.
        dup_role = "Issue: owner/repo#1\nrole: implementer\nrole: security\n"
        self.assertFalse(
            dispatch_check.check_brief(
                "codex",
                "m1",
                dup_role,
                kind="implementer",
                settings=PATTERN_ONLY_SETTINGS,
            ).allowed
        )
        # Conflicting role + class refused.
        conflict = "Issue: owner/repo#1\nrole: implementer\nclass: security-review\n"
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m1", conflict, kind="security", settings=PATTERN_ONLY_SETTINGS
            ).allowed
        )

    def test_require_model_false_still_enforces_allowlist_and_cyber(self):
        settings = config.parse(
            BASE_CONFIG
            + '\n[dispatch_check]\nrequire_model = false\nissue_lookup = "pattern_only"\n'
            + ALL_PATTERNS
        )
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", None, VALID_BRIEF, settings=settings
            ).allowed
        )
        settings_with_allow = config.parse(
            BASE_CONFIG
            + '\n[dispatch_check]\nrequire_model = false\nissue_lookup = "pattern_only"\n'
            + ALL_PATTERNS
            + '[dispatch_check.allowed_models]\ncodex = ["m1"]\n'
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", None, VALID_BRIEF, settings=settings_with_allow
            ).allowed
        )
        settings_with_cyber = config.parse(
            BASE_CONFIG
            + '\n[routing]\nmodels = ["c1"]\ncyber_model = "c1"\n'
            + '[routing.tasks.adversarial-security-review]\nmodels = ["c1"]\n'
            + '\n[dispatch_check]\nrequire_model = false\nissue_lookup = "pattern_only"\n'
            + ALL_PATTERNS
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", None, VALID_BRIEF, settings=settings_with_cyber
            ).allowed
        )

    def test_issue_ref_rules_comments_fences_and_header_lines(self):
        self.assertFalse(
            dispatch_check.check_brief(
                "codex",
                "m1",
                "No issue reference here.\n",
                settings=PATTERN_ONLY_SETTINGS,
            ).allowed
        )
        # Issue ref inside fenced code block or HTML comment must not satisfy requirement.
        fenced = "Intro line\n```\nIssue: owner/repo#99\n```\nMore prose\n"
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m1", fenced, settings=PATTERN_ONLY_SETTINGS
            ).allowed
        )
        commented = "<!-- owner/repo#99 -->\nActual brief without issue\n"
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m1", commented, settings=PATTERN_ONLY_SETTINGS
            ).allowed
        )
        unterminated = "<!-- unclosed comment owner/repo#99\n"
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m1", unterminated, settings=PATTERN_ONLY_SETTINGS
            ).allowed
        )

        # Strict line-1 enforcement.
        line1_settings = config.parse(
            BASE_CONFIG
            + '\n[dispatch_check]\nissue_lookup = "pattern_only"\nissue_ref_header_lines = 1\n'
            + ALL_PATTERNS
        )
        line2_brief = "First line without ref\nIssue: owner/repo#42\n"
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m1", line2_brief, settings=line1_settings
            ).allowed
        )
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", "m1", VALID_BRIEF, settings=line1_settings
            ).allowed
        )

        # Full-brief search (0).
        anywhere_settings = config.parse(
            BASE_CONFIG
            + '\n[dispatch_check]\nissue_lookup = "pattern_only"\nissue_ref_header_lines = 0\n'
            + ALL_PATTERNS
        )
        late_brief = "\n".join(f"Line {i}" for i in range(1, 12)) + "\nSee PROJ-77\n"
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", "m1", late_brief, settings=anywhere_settings
            ).allowed
        )

    def test_issue_lookup_callable_discards_free_text_reasons(self):
        gh_settings = config.parse(
            BASE_CONFIG + '\n[dispatch_check]\nissue_patterns = ["github"]\n'
        )
        seen = []

        def ok_lookup(ref):
            seen.append(ref)
            return True

        res = dispatch_check.check_brief(
            "codex", "m1", VALID_BRIEF, settings=gh_settings, issue_lookup=ok_lookup
        )
        self.assertTrue(res.allowed)
        self.assertEqual(seen, ["example-owner/example-repo#42"])
        self.assertEqual(
            res.brief_sha256, hashlib.sha256(VALID_BRIEF.encode("utf-8")).hexdigest()
        )

        res = dispatch_check.check_brief(
            "codex",
            "m1",
            VALID_BRIEF,
            settings=gh_settings,
            issue_lookup=lambda _r: False,
        )
        self.assertFalse(res.allowed)

        # Lookup-supplied free-text reason MUST be discarded (no secret/path leak).
        res = dispatch_check.check_brief(
            "codex",
            "m1",
            VALID_BRIEF,
            settings=gh_settings,
            issue_lookup=lambda _r: (False, "password=example-secret /private/path"),
        )
        self.assertFalse(res.allowed)
        self.assertEqual(res.reasons, ("issue tracker lookup rejected reference",))
        joined = " ".join(res.reasons)
        for forbidden in ("password", "example-secret", "/private/path"):
            self.assertNotIn(forbidden, joined)

        def exploding(_ref):
            raise RuntimeError("PRIVATE_TOKEN_XYZ")

        res = dispatch_check.check_brief(
            "codex", "m1", VALID_BRIEF, settings=gh_settings, issue_lookup=exploding
        )
        self.assertFalse(res.allowed)
        self.assertNotIn("PRIVATE_TOKEN_XYZ", " ".join(res.reasons))

        # Non-bool return fails closed.
        res = dispatch_check.check_brief(
            "codex",
            "m1",
            VALID_BRIEF,
            settings=gh_settings,
            issue_lookup=lambda _r: "yes",
        )
        self.assertFalse(res.allowed)

    def test_capability_checks(self):
        settings = config.parse(
            BASE_CONFIG
            + """
[dispatch_check]
issue_lookup = "pattern_only"
issue_patterns = ["task_id", "github", "hash", "jira"]
clients = ["antigravity", "claude", "codex", "custom-runner"]

[dispatch_check.require_capabilities]
security = ["sandbox_network_off", "write_surface_gate"]
implementer = ["dispatch_brief_gate"]
"""
        )
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", "m1", SECURITY_BRIEF, kind="security", settings=settings
            ).allowed
        )
        self.assertTrue(
            dispatch_check.check_brief(
                "antigravity", "m1", SECURITY_BRIEF, kind="security", settings=settings
            ).allowed
        )
        # Claude does not declare sandbox_network_off as prevention.
        res = dispatch_check.check_brief(
            "claude", "m1", SECURITY_BRIEF, kind="security", settings=settings
        )
        self.assertFalse(res.allowed)
        self.assertTrue(any("sandbox_network_off" in r for r in res.reasons))

        # Codex declares dispatch_brief_gate as detection, not prevention.
        res = dispatch_check.check_brief(
            "codex", "m1", VALID_BRIEF, kind="implementer", settings=settings
        )
        self.assertFalse(res.allowed)
        self.assertTrue(any("dispatch_brief_gate" in r for r in res.reasons))

        # Custom client has no declared capabilities -> fail closed.
        res = dispatch_check.check_brief(
            "custom-runner", "m1", SECURITY_BRIEF, kind="security", settings=settings
        )
        self.assertFalse(res.allowed)

    def test_privacy_scan_and_strict_brief_format(self):
        secret = "ghp_" + "A" * 36
        brief_with_secret = f"Issue: owner/repo#1\n\nUse token {secret} here.\n"
        res = dispatch_check.check_brief(
            "codex", "m1", brief_with_secret, settings=PATTERN_ONLY_SETTINGS
        )
        self.assertFalse(res.allowed)
        self.assertNotIn(secret, " ".join(res.reasons))
        self.assertTrue(any("sensitive content" in r for r in res.reasons))

        strict_settings = config.parse(
            BASE_CONFIG
            + '\n[dispatch_check]\nstrict_brief_format = true\nissue_lookup = "pattern_only"\n'
            + ALL_PATTERNS
        )
        self.assertFalse(
            dispatch_check.check_brief(
                "codex", "m1", VALID_BRIEF, settings=strict_settings
            ).allowed
        )
        self.assertTrue(
            dispatch_check.check_brief(
                "codex", "m1", BRIEF, kind="implementer", settings=strict_settings
            ).allowed
        )

    def test_hostile_characters_and_foreign_objects_fail_closed(self):
        for bad_ch in ("\x00", "\x1b", "\u202e", "\u200b", "\ufeff", "\r"):
            res = dispatch_check.check_brief(
                "codex",
                "m1",
                f"Issue: #1\nbad{bad_ch}text\n",
                settings=PATTERN_ONLY_SETTINGS,
            )
            self.assertFalse(res.allowed, repr(bad_ch))

        class HostileStr(str):
            def __eq__(self, _other):
                raise RuntimeError("boom-eq")

            def __str__(self):
                raise RuntimeError("boom-str")

        res = dispatch_check.check_brief(
            HostileStr("codex"), "m1", VALID_BRIEF, settings=PATTERN_ONLY_SETTINGS
        )
        self.assertFalse(res.allowed)
        self.assertNotIn("boom", " ".join(res.reasons))


class DispatchCheckCLITests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        _bootstrap.make_git_dir(self.repo / ".git")
        self.proj = project.Project.init(self.repo)
        self.addCleanup(self.proj.close)
        store.init_store(self.proj)
        store_tasks.create_task(
            self.proj,
            task_id="task-1",
            title="Open task",
            summary="Work item",
            owner="human",
            actor="human",
        )
        self.brief = self.repo / "brief.md"
        self.brief.write_text("Issue: task-1\n\nImplement feature.\n", encoding="utf-8")

    def test_cli_default_config_verifies_store_and_denies_missing_issue(self):
        # Open task in .shit store -> allow under default config.
        code, out, err = run_cli(
            ["--client", "codex", "--brief-file", str(self.brief), "--model", "m1"],
            cwd=str(self.repo),
        )
        self.assertEqual((code, out, err), (0, "", ""))

        # Brief referencing "#1" or an absent task -> deny under default config.
        untracked = self.repo / "untracked.md"
        untracked.write_text("Issue: #1\n\nUntracked work.\n", encoding="utf-8")
        code, out, err = run_cli(
            ["--client", "codex", "--brief-file", str(untracked), "--model", "m1"],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

        missing_task = self.repo / "missing-task.md"
        missing_task.write_text(
            "Issue: task-999\n\nUntracked work.\n", encoding="utf-8"
        )
        code, out, err = run_cli(
            ["--client", "codex", "--brief-file", str(missing_task), "--model", "m1"],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("project store", err)

        # Bare repo without .shit store -> deny under default config.
        bare = self.root / "bare"
        bare.mkdir()
        bare_brief = bare / "b.md"
        bare_brief.write_text("Issue: #1\n\nWork.\n", encoding="utf-8")
        code, _, _ = run_cli(
            ["--client", "codex", "--brief-file", str(bare_brief), "--model", "m1"],
            cwd=str(bare),
        )
        self.assertEqual(code, 2)

    def test_cli_allow_json_includes_brief_sha256(self):
        expected_sha = hashlib.sha256(self.brief.read_bytes()).hexdigest()
        code, out, err = run_cli(
            [
                "--client",
                "codex",
                "--brief-file",
                str(self.brief),
                "--model",
                "m1",
                "--kind",
                "implementer",
                "--json",
            ],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            json.loads(out),
            {"allowed": True, "reasons": [], "brief_sha256": expected_sha},
        )

        # Unreadable/missing brief omits brief_sha256 in JSON output.
        code, out, err = run_cli(
            [
                "--client",
                "codex",
                "--brief-file",
                str(self.repo / "no-such.md"),
                "--model",
                "m1",
                "--json",
            ],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)
        self.assertNotIn("brief_sha256", json.loads(out))

    def test_cli_help_always_exits_two_never_zero(self):
        for argv in (
            ["--help"],
            ["-h"],
            [
                "--client",
                "codex",
                "--brief-file",
                str(self.brief),
                "--model",
                "m1",
                "--help",
            ],
        ):
            with self.subTest(argv=argv):
                code, out, _ = run_cli(argv, cwd=str(self.repo))
                self.assertEqual(code, 2)
                self.assertIn("usage: shit dispatch-check", out)

        code, out, err = run_cli(["--help", "--json"], cwd=str(self.repo))
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        self.assertFalse(json.loads(out)["allowed"])

    def test_cli_wired_in_unified_shit_command(self):
        self.assertIn("dispatch-check", cli.ROUTES)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["dispatch-check", "--help"])
        self.assertEqual(code, 2)
        self.assertIn("usage: shit dispatch-check", out.getvalue())

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "shit",
                "dispatch-check",
                "--client",
                "codex",
                "--brief-file",
                str(self.brief),
                "--model",
                "m1",
                "--json",
            ],
            cwd=str(self.repo),
            env={**os.environ, "PYTHONPATH": str(ROOT)},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        expected_sha = hashlib.sha256(self.brief.read_bytes()).hexdigest()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            json.loads(proc.stdout),
            {"allowed": True, "reasons": [], "brief_sha256": expected_sha},
        )

    def test_cli_bad_args_and_json_deny(self):
        code, out, err = run_cli(["--bogus-secret-flag"], cwd=str(self.repo))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertNotIn("bogus", err)

        code, out, err = run_cli(["--bogus", "--json"], cwd=str(self.repo))
        self.assertEqual(code, 2)
        self.assertEqual(err, "")
        parsed = json.loads(out)
        self.assertFalse(parsed["allowed"])
        self.assertTrue(parsed["reasons"])

    def test_symlink_cwd_is_refused(self):
        sym_cwd = self.root / "sym_cwd"
        sym_cwd.symlink_to(self.repo)

        # Direct library read_regular_bounded & check_brief_file refuse symlink cwd.
        with self.assertRaises(dispatch_check.FileCheckError):
            dispatch_check.read_regular_bounded("brief.md", 65536, cwd=str(sym_cwd))
        res = dispatch_check.check_brief_file(
            "codex",
            "m1",
            "brief.md",
            settings=PATTERN_ONLY_SETTINGS,
            cwd=str(sym_cwd),
        )
        self.assertFalse(res.allowed)
        self.assertTrue(any("symlink" in r for r in res.reasons))

        # CLI refuses symlink cwd for both relative and absolute brief paths.
        code, _, err = run_cli(
            ["--client", "codex", "--brief-file", "brief.md", "--model", "m1"],
            cwd=str(sym_cwd),
        )
        self.assertEqual(code, 2)
        self.assertIn("symlink", err)

        code, _, err = run_cli(
            ["--client", "codex", "--brief-file", str(self.brief), "--model", "m1"],
            cwd=str(sym_cwd),
        )
        self.assertEqual(code, 2)
        self.assertIn("symlink", err)

    def test_cli_hostile_brief_files(self):
        # Missing file.
        code, _, err = run_cli(
            [
                "--client",
                "codex",
                "--brief-file",
                str(self.repo / "missing.md"),
                "--model",
                "m1",
            ],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)
        self.assertIn("not found", err)
        self.assertNotIn(str(self.repo), err)

        # Symlink file.
        sym = self.repo / "sym.md"
        sym.symlink_to(self.brief)
        code, _, err = run_cli(
            ["--client", "codex", "--brief-file", str(sym), "--model", "m1"],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)
        self.assertIn("symlink", err)

        # Symlink parent directory.
        real_dir = self.repo / "real_dir"
        real_dir.mkdir()
        (real_dir / "b.md").write_text("Issue: task-1\n", encoding="utf-8")
        sym_dir = self.repo / "sym_dir"
        sym_dir.symlink_to(real_dir)
        code, _, _ = run_cli(
            [
                "--client",
                "codex",
                "--brief-file",
                str(sym_dir / "b.md"),
                "--model",
                "m1",
            ],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)

        # Hard-linked file.
        hard = self.repo / "hard.md"
        os.link(self.brief, hard)
        code, _, _ = run_cli(
            ["--client", "codex", "--brief-file", str(hard), "--model", "m1"],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)
        hard.unlink()

        # Directory as brief file.
        code, _, _ = run_cli(
            ["--client", "codex", "--brief-file", str(real_dir), "--model", "m1"],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)

        # FIFO (must not hang).
        fifo = self.repo / "pipe.md"
        os.mkfifo(fifo)
        signal.alarm(5)
        try:
            code, _, _ = run_cli(
                ["--client", "codex", "--brief-file", str(fifo), "--model", "m1"],
                cwd=str(self.repo),
            )
        finally:
            signal.alarm(0)
        self.assertEqual(code, 2)

        # Exact size cap passes; 1 byte over cap denies.
        exact_cap_cfg = self.repo / "cap.toml"
        exact_cap_cfg.write_text(
            BASE_CONFIG + "\n[dispatch_check]\nmax_brief_bytes = 32\n",
            encoding="utf-8",
        )
        exact_brief = self.repo / "exact32.md"
        exact_brief.write_bytes(b"Issue: task-1\n" + b"a" * 18)
        self.assertEqual(len(exact_brief.read_bytes()), 32)
        self.assertEqual(
            run_cli(
                [
                    "--client",
                    "codex",
                    "--brief-file",
                    str(exact_brief),
                    "--model",
                    "m1",
                    "--config",
                    str(exact_cap_cfg),
                ],
                cwd=str(self.repo),
            )[0],
            0,
        )
        over_brief = self.repo / "over33.md"
        over_brief.write_bytes(b"Issue: task-1\n" + b"a" * 19)
        self.assertEqual(len(over_brief.read_bytes()), 33)
        self.assertEqual(
            run_cli(
                [
                    "--client",
                    "codex",
                    "--brief-file",
                    str(over_brief),
                    "--model",
                    "m1",
                    "--config",
                    str(exact_cap_cfg),
                ],
                cwd=str(self.repo),
            )[0],
            2,
        )

        # Oversize brief (1 byte over default 65536 cap).
        big = self.repo / "big.md"
        big.write_bytes(b"Issue: task-1\n" + b"a" * 65523)
        self.assertEqual(len(big.read_bytes()), 65537)
        code, _, err = run_cli(
            ["--client", "codex", "--brief-file", str(big), "--model", "m1"],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)
        self.assertIn("size limit", err)

        # NUL bytes and invalid UTF-8.
        nul = self.repo / "nul.md"
        nul.write_bytes(b"Issue: task-1\nhello\x00world\n")
        self.assertEqual(
            run_cli(
                ["--client", "codex", "--brief-file", str(nul), "--model", "m1"],
                cwd=str(self.repo),
            )[0],
            2,
        )
        bad_utf8 = self.repo / "badutf8.md"
        bad_utf8.write_bytes(b"Issue: task-1\n\xff\xfe\n")
        self.assertEqual(
            run_cli(
                ["--client", "codex", "--brief-file", str(bad_utf8), "--model", "m1"],
                cwd=str(self.repo),
            )[0],
            2,
        )

        # Path traversal.
        self.assertEqual(
            run_cli(
                [
                    "--client",
                    "codex",
                    "--brief-file",
                    "../repo/brief.md",
                    "--model",
                    "m1",
                ],
                cwd=str(self.repo),
            )[0],
            2,
        )

    def test_cli_hostile_config_files(self):
        cfg = self.repo / "custom.toml"
        cfg.write_text(
            BASE_CONFIG + '\n[dispatch_check]\nclients = ["codex"]\n', encoding="utf-8"
        )
        self.assertEqual(
            run_cli(
                [
                    "--client",
                    "codex",
                    "--brief-file",
                    str(self.brief),
                    "--model",
                    "m1",
                    "--config",
                    str(cfg),
                ],
                cwd=str(self.repo),
            )[0],
            0,
        )
        self.assertEqual(
            run_cli(
                [
                    "--client",
                    "claude",
                    "--brief-file",
                    str(self.brief),
                    "--model",
                    "m1",
                    "--config",
                    str(cfg),
                ],
                cwd=str(self.repo),
            )[0],
            2,
        )

        # Symlink config refused.
        sym_cfg = self.repo / "sym.toml"
        sym_cfg.symlink_to(cfg)
        self.assertEqual(
            run_cli(
                [
                    "--client",
                    "codex",
                    "--brief-file",
                    str(self.brief),
                    "--model",
                    "m1",
                    "--config",
                    str(sym_cfg),
                ],
                cwd=str(self.repo),
            )[0],
            2,
        )

        # Unknown key / bad TOML / oversize config refused.
        bad_cfg = self.repo / "bad.toml"
        bad_cfg.write_text(
            BASE_CONFIG + "\n[dispatch_check]\nbogus = 1\n", encoding="utf-8"
        )
        self.assertEqual(
            run_cli(
                [
                    "--client",
                    "codex",
                    "--brief-file",
                    str(self.brief),
                    "--model",
                    "m1",
                    "--config",
                    str(bad_cfg),
                ],
                cwd=str(self.repo),
            )[0],
            2,
        )
        big_cfg = self.repo / "big.toml"
        big_cfg.write_text(BASE_CONFIG + "#" + "x" * config.MAX_BYTES, encoding="utf-8")
        self.assertEqual(
            run_cli(
                [
                    "--client",
                    "codex",
                    "--brief-file",
                    str(self.brief),
                    "--model",
                    "m1",
                    "--config",
                    str(big_cfg),
                ],
                cwd=str(self.repo),
            )[0],
            2,
        )

        # Corrupt auto-discovered config.toml fails closed.
        (self.repo / "config.toml").write_text("not valid toml = = =", encoding="utf-8")
        self.assertEqual(
            run_cli(
                ["--client", "codex", "--brief-file", str(self.brief), "--model", "m1"],
                cwd=str(self.repo),
            )[0],
            2,
        )
        (self.repo / "config.toml").unlink()

        # Symlinked .shit directory fails closed.
        sym_repo = self.root / "sym_repo"
        sym_repo.mkdir()
        _bootstrap.make_git_dir(sym_repo / ".git")
        outside = self.root / "elsewhere"
        outside.mkdir()
        (sym_repo / ".shit").symlink_to(outside)
        sym_brief = sym_repo / "b.md"
        sym_brief.write_text("Issue: task-1\n", encoding="utf-8")
        self.assertEqual(
            run_cli(
                ["--client", "codex", "--brief-file", str(sym_brief), "--model", "m1"],
                cwd=str(sym_repo),
            )[0],
            2,
        )

    def test_cli_issue_lookup_store_closed_and_file(self):
        # Closed task in store must be denied.
        closed_task = {"id": "task-1", "state": "closed"}
        with mock.patch.object(store_tasks, "get_task", return_value=closed_task):
            self.assertEqual(
                run_cli(
                    [
                        "--client",
                        "codex",
                        "--brief-file",
                        str(self.brief),
                        "--model",
                        "m1",
                    ],
                    cwd=str(self.repo),
                )[0],
                2,
            )

        # Non-not-found ShitError on first ref MUST fail closed immediately even when a second ref is open.
        two_refs = self.repo / "two-refs.md"
        two_refs.write_text(
            "Issue: task-bad\nTask: task-1\n\nDo work.\n", encoding="utf-8"
        )

        def fail_on_first(_proj, task_id, **_kw):
            if task_id == "task-bad":
                raise ShitError(FAILED_CLOSED)
            return {"id": task_id, "state": "open"}

        with mock.patch.object(store_tasks, "get_task", side_effect=fail_on_first):
            res = dispatch_check.check_brief(
                "codex", "m1", two_refs.read_text(encoding="utf-8"), project=self.proj
            )
        self.assertFalse(res.allowed)
        self.assertEqual(res.reasons, ("issue tracker lookup failed",))

        # PRECONDITION (absent task) on first ref still allows an open second ref.
        def missing_first(_proj, task_id, **_kw):
            if task_id == "task-bad":
                raise ShitError(PRECONDITION)
            return {"id": task_id, "state": "open"}

        with mock.patch.object(store_tasks, "get_task", side_effect=missing_first):
            res = dispatch_check.check_brief(
                "codex", "m1", two_refs.read_text(encoding="utf-8"), project=self.proj
            )
        self.assertTrue(res.allowed, res.reasons)

        # File lookup mode.
        gh_brief = self.repo / "gh-brief.md"
        gh_brief.write_text(VALID_BRIEF, encoding="utf-8")
        (self.repo / "config.toml").write_text(
            BASE_CONFIG
            + '\n[dispatch_check]\nissue_lookup = "file"\nissue_file = ".shit/open-issues.json"\nissue_patterns = ["github"]\n',
            encoding="utf-8",
        )
        # Missing issue file -> fail closed.
        self.assertEqual(
            run_cli(
                ["--client", "codex", "--brief-file", str(gh_brief), "--model", "m1"],
                cwd=str(self.repo),
            )[0],
            2,
        )
        (self.repo / ".shit" / "open-issues.json").write_text(
            json.dumps({"open": ["example-owner/example-repo#42"]}), encoding="utf-8"
        )
        self.assertEqual(
            run_cli(
                ["--client", "codex", "--brief-file", str(gh_brief), "--model", "m1"],
                cwd=str(self.repo),
            )[0],
            0,
        )
        # Duplicate key in issue file -> fail closed.
        (self.repo / ".shit" / "open-issues.json").write_text(
            '{"open": ["example-owner/example-repo#42"], "open": []}', encoding="utf-8"
        )
        self.assertEqual(
            run_cli(
                ["--client", "codex", "--brief-file", str(gh_brief), "--model", "m1"],
                cwd=str(self.repo),
            )[0],
            2,
        )

    def test_cli_fails_closed_on_unexpected_exception_without_leaking_text(self):
        with mock.patch.object(
            dispatch_check,
            "check_brief_file",
            side_effect=RuntimeError("SECRET_LEAK_123"),
        ):
            code, out, err = run_cli(
                ["--client", "codex", "--brief-file", str(self.brief), "--model", "m1"],
                cwd=str(self.repo),
            )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("failed closed", err)
        self.assertNotIn("SECRET_LEAK_123", err)

    def test_brief_content_never_leaked_on_denial(self):
        sentinel = "TOP_SECRET_BRIEF_PROSE_999"
        bad_brief = self.repo / "no-issue.md"
        bad_brief.write_text(f"Confidential: {sentinel}\n", encoding="utf-8")
        code, out, err = run_cli(
            ["--client", "codex", "--brief-file", str(bad_brief), "--model", "m1"],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)
        self.assertNotIn(sentinel, out + err)

        code, out, err = run_cli(
            [
                "--client",
                "codex",
                "--brief-file",
                str(bad_brief),
                "--model",
                "m1",
                "--json",
            ],
            cwd=str(self.repo),
        )
        self.assertEqual(code, 2)
        self.assertNotIn(sentinel, out + err)

    def test_run_integration_enforce_on_run(self):
        (self.repo / ".shit" / "briefs").mkdir()
        brief_with_model = BRIEF.replace(
            "role: implementer\n", "role: implementer\nmodel: model-a\n"
        )
        self.proj.create_exclusive("briefs/task-1.md", brief_with_model.encode("utf-8"))

        # Enforce capability requirement that codex fails (dispatch_brief_gate is detection) and claude passes.
        (self.repo / "config.toml").write_text(
            BASE_CONFIG
            + """
[dispatch_check]
enforce_on_run = true
issue_lookup = "pattern_only"
issue_patterns = ["github"]

[dispatch_check.require_capabilities]
implementer = ["dispatch_brief_gate"]
""",
            encoding="utf-8",
        )
        with self.assertRaises(ContractError) as ctx:
            run.resolve_plan(self.proj, "task-1", "codex", [])
        self.assertEqual(ctx.exception.code, 3)

        plan = run.resolve_plan(self.proj, "task-1", "claude", [])
        self.assertEqual(plan.adapter, "claude")


if __name__ == "__main__":
    unittest.main()
