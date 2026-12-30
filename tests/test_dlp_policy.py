"""Unit, adversarial, and CLI integration tests for 3-axis decoupled DLP policy (issue #425)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
from _bootstrap import make_git_dir

from shit import (
    cli,
    cli_dispatch_check,
    cli_doctor,
    config,
    dispatch_check,
    dlp_policy,
)
from shit.errors import (
    CONFINEMENT,
    FAILED_CLOSED,
    INPUT_LIMIT,
    PRECONDITION,
    USAGE,
    ContractError,
    ShitError,
)

BASE_CONFIG = """\
schema_version = 1

[project]
name = "example-project"

[tracker]
repository = "example-org/example-repo"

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

PATTERN_ONLY_DC = """\
[dispatch_check]
issue_lookup = "pattern_only"
issue_patterns = ["github"]
"""

VALID_BRIEF = "Issue: example-org/example-repo#42\n\nImplement the requested feature.\n"
FAKE_TOKEN = "ghp_" + "A" * 36


def _run_dispatch_cli(argv: list[str], *, cwd: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli_dispatch_check.main(argv, cwd=cwd, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def _run_doctor_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(["doctor", *argv])
    return code, out.getvalue(), err.getvalue()


class DlpConfigValidationTests(unittest.TestCase):
    def test_defaults_are_fail_closed(self):
        policy = dlp_policy.DlpPolicy()
        self.assertEqual(policy.default_data_class, "private")
        self.assertFalse(policy.data_class_explicit)
        self.assertEqual(policy.allowed_providers("private"), ("local",))
        self.assertEqual(policy.allowed_providers("sensitive"), ("local",))
        self.assertTrue(policy.provider_allowed("public", "corp-pool"))
        self.assertTrue(policy.provider_allowed("internal", "corp-pool"))
        self.assertFalse(policy.provider_allowed("private", "corp-pool"))
        self.assertFalse(policy.provider_allowed("sensitive", "corp-pool"))
        self.assertTrue(policy.provider_allowed("private", "local"))
        self.assertTrue(policy.provider_allowed("sensitive", "local"))
        self.assertFalse(
            policy.provider_allowed("public", "corp-pool", unclassified=True)
        )
        self.assertTrue(policy.provider_allowed("public", "local", unclassified=True))

    def test_config_parse_valid_3_axis_dlp_and_roundtrip(self):
        toml_text = (
            BASE_CONFIG
            + """
[dlp]
default_data_class = "sensitive"
data_class = "private"
local_providers = ["on-prem-gpu", "local"]
public_only_providers = ["public-overflow"]
private_paths = ["ops/**"]
sensitive_paths = ["secrets/**"]
public_paths = ["docs/public/**"]
tracked_repos = ["example-org/example-repo", "example-org/public-lib"]
custom_terms = ["Project-Alpha-Code"]

[dlp.providers]
public = ["on-prem-gpu", "corp-zero-train", "public-overflow"]
internal = ["on-prem-gpu", "corp-zero-train"]
private = ["on-prem-gpu", "corp-zero-train"]
sensitive = ["on-prem-gpu"]

[dlp.rule_strictness.public]
missing-issue-ref = "warn"
research-route = "off"

[dlp.repos."example-org/public-lib"]
data_class = "public"
private_paths = ["internal/**"]

[dlp.classifier]
enabled = true
endpoints = ["NODE_A"]
on_unavailable = "degrade_to_deterministic"
"""
        )
        parsed = config.parse(toml_text)
        self.assertIn("dlp", parsed)
        policy = dlp_policy.policy_from_dict(parsed["dlp"])
        self.assertEqual(policy.default_data_class, "sensitive")
        self.assertEqual(policy.data_class, "private")
        self.assertTrue(policy.provider_allowed("private", "corp-zero-train"))
        self.assertFalse(policy.provider_allowed("private", "public-overflow"))
        self.assertFalse(policy.provider_allowed("sensitive", "corp-zero-train"))
        self.assertTrue(policy.provider_allowed("sensitive", "on-prem-gpu"))
        self.assertEqual(policy.strictness_for("public", "missing-issue-ref"), "warn")
        self.assertEqual(policy.strictness_for("public", "research-route"), "off")
        self.assertEqual(policy.strictness_for("public", "secret-shape"), "block")
        self.assertEqual(policy.custom_terms, ("project-alpha-code",))
        self.assertEqual(policy.classifier.endpoints, ("NODE_A",))
        # Round-trip serialization preserves every setting.
        self.assertEqual(
            dlp_policy.policy_from_dict(dlp_policy.policy_to_dict(policy)), policy
        )

    def test_custom_local_providers_become_private_sensitive_defaults(self):
        policy = dlp_policy.validate_policy({"local_providers": ["gpu-box"]})
        self.assertEqual(policy.allowed_providers("private"), ("gpu-box",))
        self.assertEqual(policy.allowed_providers("sensitive"), ("gpu-box",))
        self.assertTrue(policy.provider_allowed("sensitive", "gpu-box"))
        self.assertFalse(policy.provider_allowed("sensitive", "local"))

    def test_rejects_invalid_dlp_settings_without_echoing_values(self):
        secret_marker = "DO_NOT_ECHO_VALUE_999"
        bad_blocks = [
            f'[dlp]\nunknown_key = "{secret_marker}"\n',
            '[dlp]\ndefault_data_class = "public"\n',
            '[dlp]\ndefault_data_class = "internal"\n',
            f'[dlp]\ndata_class = "{secret_marker}"\n',
            "[dlp]\nlocal_providers = []\n",
            '[dlp]\nlocal_providers = ["local"]\npublic_only_providers = ["local"]\n',
            '[dlp.providers]\nsensitive = ["corp-cloud"]\n',
            '[dlp.providers]\nprivate = ["*"]\n',
            '[dlp.providers]\nsensitive = ["*"]\n',
            '[dlp.providers]\npublic = ["*", "local"]\n',
            '[dlp]\npublic_only_providers = ["free-pool"]\n[dlp.providers]\ninternal = ["local", "free-pool"]\n',
            '[dlp]\npublic_only_providers = ["free-pool"]\n[dlp.providers]\nprivate = ["local", "free-pool"]\n',
            "[dlp.providers]\npublic = []\n",
            '[dlp.providers]\npublic = ["local", "local"]\n',
            '[dlp.providers]\nunknown_class = ["local"]\n',
            '[dlp.rule_strictness.public]\nlocal-only = "warn"\n',
            '[dlp.rule_strictness.public]\nsecret-shape = "off"\n',
            '[dlp.rule_strictness.public]\nprivate-term = "warn"\n',
            '[dlp.rule_strictness.public]\nunclassified = "off"\n',
            '[dlp.rule_strictness.public]\npath-unconfined = "warn"\n',
            '[dlp.rule_strictness.public]\nno-model = "warn"\n',
            '[dlp.rule_strictness.public]\nunknown-rule = "warn"\n',
            '[dlp.rule_strictness.public]\nmissing-issue-ref = "ignore"\n',
            '[dlp]\ndata_class = "sensitive"\npublic_paths = ["docs/a.md"]\n',
            '[dlp]\ndefault_data_class = "sensitive"\npublic_paths = ["docs/a.md"]\n',
            '[dlp.repos."org/app"]\ndata_class = "sensitive"\npublic_paths = ["docs/a.md"]\n',
            '[dlp.repos."org/app"]\ndata_class = "public"\n[dlp.repos."ORG/APP"]\ndata_class = "private"\n',
            '[dlp]\ntracked_repos = ["org/app", "ORG/APP"]\n',
            '[dlp]\ncustom_terms = ["ab"]\n',
            '[dlp]\ncustom_terms = ["Alpha", "alpha"]\n',
            '[dlp.classifier]\nenabled = "yes"\n',
            '[dlp.classifier]\non_unavailable = "allow"\n',
            '[dlp.classifier]\nendpoints = ["A", "A"]\n',
        ]
        for block in bad_blocks:
            with self.subTest(block=block):
                with self.assertRaises(ContractError) as ctx:
                    config.parse(BASE_CONFIG + "\n" + block)
                self.assertEqual(ctx.exception.code, 3)
                self.assertNotIn(secret_marker, str(ctx.exception))

    def test_classifier_endpoints_validated_against_local_model_nodes(self):
        with_nodes = (
            BASE_CONFIG
            + """
[[local_model.nodes]]
id = "PRIMARY"
model = "example-model"

[dlp.classifier]
enabled = true
endpoints = ["UNKNOWN_NODE"]
"""
        )
        with self.assertRaises(ContractError) as ctx:
            config.parse(with_nodes)
        self.assertEqual(ctx.exception.code, 3)

        ok_nodes = with_nodes.replace("UNKNOWN_NODE", "PRIMARY")
        parsed = config.parse(ok_nodes)
        self.assertEqual(parsed["dlp"]["classifier"]["endpoints"], ["PRIMARY"])

    def test_path_glob_validation_rejects_hostile_and_sensitive_public_globs(self):
        bad_globs = [
            "",
            "  docs/a.md",
            "docs/a.md ",
            "a" * 257,
            "docs/\x00a.md",
            "docs/\u202ea.md",
            "docs\\a.md",
            "/etc/passwd",
            "~/secrets",
            "C:/secret",
            "docs\uff0fa.md",  # fullwidth slash NFKC lookalike
            "docs/../secret",
            "docs/./a.md",
            "docs//a.md",
            "/".join(["a"] * 33),
            "docs/a**b/c.md",
            "**/**/**/**/**/a.md",
            "a/" + "*" * 17,
            "docs/[abc/x.md",
            "docs/[]/x.md",
            "docs/[!]/x.md",
            "docs/a]b.md",
        ]
        for glob in bad_globs:
            with self.subTest(glob=glob), self.assertRaises(ContractError):
                dlp_policy.validate_path_glob(glob)

        bad_public_globs = [
            "**",
            "**/public.md",
            "*.md",
            "docs*/a.md",
            "docs/.git/config",
            "docs/.env",
            "docs/.env.production",
            "docs/.ssh/id_rsa",
            "docs/secrets/a.txt",
            "docs/CREDENTIALS.json",
        ]
        for glob in bad_public_globs:
            with self.subTest(public_glob=glob), self.assertRaises(ContractError):
                dlp_policy.validate_path_glob(glob, public_asset=True)

        self.assertEqual(
            dlp_policy.validate_path_glob("docs/public/**/*.md", public_asset=True),
            "docs/public/**/*.md",
        )


class StandalonePolicyFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_reads_valid_toml_and_json_standalone_files(self):
        toml_path = self.root / "dlp.toml"
        toml_path.write_text(
            'schema_version = 1\n[tracker]\nrepository = "org/app"\n[dlp]\ndata_class = "public"\n',
            encoding="utf-8",
        )
        policy, repo = dlp_policy.read_policy_file(toml_path, base=self.root)
        self.assertEqual(policy.data_class, "public")
        self.assertEqual(repo, "org/app")

        json_path = self.root / "dlp.json"
        json_path.write_text(
            json.dumps({"schema_version": 1, "dlp": {"data_class": "internal"}}),
            encoding="utf-8",
        )
        policy_j, repo_j = dlp_policy.read_policy_file(json_path, base=self.root)
        self.assertEqual(policy_j.data_class, "internal")
        self.assertIsNone(repo_j)

    def test_rejects_duplicate_keys_deep_nesting_oversize_symlink_hardlink_fifo(self):
        dup_json = self.root / "dup.json"
        dup_json.write_text(
            '{"dlp": {"data_class": "public", "data_class": "private"}}'
        )
        with self.assertRaises(ContractError):
            dlp_policy.read_policy_file(dup_json, base=self.root)

        deep_json = self.root / "deep.json"
        deep_json.write_text("[" * 25 + "1" + "]" * 25)
        with self.assertRaises(ShitError) as ctx:
            dlp_policy.read_policy_file(deep_json, base=self.root)
        self.assertEqual(ctx.exception.code, INPUT_LIMIT)

        big_toml = self.root / "big.toml"
        big_toml.write_text("#" * (dlp_policy.MAX_STANDALONE_CONFIG_BYTES + 10))
        with self.assertRaises(ShitError) as ctx:
            dlp_policy.read_policy_file(big_toml, base=self.root)
        self.assertEqual(ctx.exception.code, INPUT_LIMIT)

        real = self.root / "real.toml"
        real.write_text('[dlp]\ndata_class = "public"\n')
        link = self.root / "link.toml"
        os.symlink(real, link)
        with self.assertRaises(ShitError) as ctx:
            dlp_policy.read_policy_file(link, base=self.root)
        self.assertEqual(ctx.exception.code, CONFINEMENT)

        hard = self.root / "hard.toml"
        os.link(real, hard)
        with self.assertRaises(ShitError) as ctx:
            dlp_policy.read_policy_file(hard, base=self.root)
        self.assertEqual(ctx.exception.code, CONFINEMENT)

        fifo = self.root / "fifo.toml"
        os.mkfifo(fifo)
        with self.assertRaises(ShitError) as ctx:
            dlp_policy.read_policy_file(fifo, base=self.root)
        self.assertEqual(ctx.exception.code, CONFINEMENT)

        with self.assertRaises(ShitError) as ctx:
            dlp_policy.read_policy_file(self.root / "missing.toml", base=self.root)
        self.assertEqual(ctx.exception.code, PRECONDITION)

        # Path outside trusted base is refused.
        other_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(other_tmp.cleanup)
        outside = Path(other_tmp.name) / "outside.toml"
        outside.write_text('[dlp]\ndata_class = "public"\n')
        with self.assertRaises(ShitError) as ctx:
            dlp_policy.read_policy_file(outside, base=self.root)
        self.assertEqual(ctx.exception.code, CONFINEMENT)


class PathConfinementAndClassificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        (self.repo / "docs" / "public").mkdir(parents=True)
        (self.repo / "docs" / "public" / "guide.md").write_text("hello\n")
        (self.repo / "ops").mkdir()
        (self.repo / "ops" / "deploy.sh").write_text("echo ok\n")
        (self.repo / "secrets").mkdir()
        (self.repo / "secrets" / "prod.env").write_text("k=v\n")
        (self.repo / "src").mkdir()
        (self.repo / "src" / "app.py").write_text("print(1)\n")

    def test_glob_match_segment_aware_and_linear_on_nested_stars(self):
        self.assertTrue(dlp_policy.glob_match("docs/public/a.md", "docs/public/*.md"))
        self.assertFalse(
            dlp_policy.glob_match("docs/public/sub/a.md", "docs/public/*.md")
        )
        self.assertTrue(
            dlp_policy.glob_match("docs/public/sub/a.md", "docs/public/**/*.md")
        )
        self.assertTrue(
            dlp_policy.glob_match("docs/public/a.md", "docs/public/**/*.md")
        )

        deep_path = "/".join(["a"] * 30) + "/z"
        nested_pat = "**/**/**/**/y"
        start = time.monotonic()
        self.assertFalse(dlp_policy.glob_match(deep_path, nested_pat))
        self.assertLess(time.monotonic() - start, 0.2)

    def test_path_precedence_and_tightening_fail_closed(self):
        policy = dlp_policy.PathPolicy(
            private_paths=("ops/**",),
            sensitive_paths=("secrets/**",),
            public_paths=("docs/public/**",),
        )
        # Missing repo_root under tightening policy fails closed.
        res_no_root = dlp_policy.classify_path(
            "public", policy, "src/app.py", repo_root=None
        )
        self.assertEqual(res_no_root.data_class, "sensitive")
        self.assertFalse(res_no_root.confined)

        # Private-paths-only without repo_root fails closed to private.
        priv_only = dlp_policy.PathPolicy(private_paths=("ops/**",))
        res_priv_no_root = dlp_policy.classify_path(
            "public", priv_only, "src/app.py", repo_root=None
        )
        self.assertEqual(res_priv_no_root.data_class, "private")
        self.assertFalse(res_priv_no_root.confined)

        # With repo_root: sensitive > private > public > default.
        self.assertEqual(
            dlp_policy.classify_path(
                "private", policy, "secrets/prod.env", repo_root=self.repo
            ).data_class,
            "sensitive",
        )
        self.assertEqual(
            dlp_policy.classify_path(
                "public", policy, "ops/deploy.sh", repo_root=self.repo
            ).data_class,
            "private",
        )
        self.assertEqual(
            dlp_policy.classify_path(
                "private", policy, "docs/public/guide.md", repo_root=self.repo
            ).data_class,
            "public",
        )
        self.assertEqual(
            dlp_policy.classify_path(
                "private", policy, "src/app.py", repo_root=self.repo
            ).data_class,
            "private",
        )

        # Directory target under tightening policy fails closed.
        res_dir = dlp_policy.classify_path(
            "private", policy, "docs/public", repo_root=self.repo
        )
        self.assertEqual(res_dir.data_class, "sensitive")
        self.assertFalse(res_dir.confined)

    def test_public_paths_rejects_symlinks_hardlinks_and_non_regular_files(self):
        policy = dlp_policy.PathPolicy(public_paths=("docs/public/**",))

        # Directory does not relax repo default.
        res_dir = dlp_policy.classify_path(
            "private", policy, "docs/public", repo_root=self.repo
        )
        self.assertEqual(res_dir.data_class, "private")
        self.assertEqual(res_dir.matched_rule, "public-paths-requires-regular-file")

        # Non-existent file does not relax repo default.
        res_missing = dlp_policy.classify_path(
            "private", policy, "docs/public/missing.md", repo_root=self.repo
        )
        self.assertEqual(res_missing.data_class, "private")

        # Symlink fails closed to sensitive.
        link = self.repo / "docs" / "public" / "link.md"
        os.symlink(self.repo / "secrets" / "prod.env", link)
        res_link = dlp_policy.classify_path(
            "private", policy, "docs/public/link.md", repo_root=self.repo
        )
        self.assertEqual(res_link.data_class, "sensitive")
        self.assertFalse(res_link.confined)

        # Multi-link hardlink fails closed to sensitive.
        hard = self.repo / "docs" / "public" / "hard.md"
        os.link(self.repo / "secrets" / "prod.env", hard)
        res_hard = dlp_policy.classify_path(
            "private", policy, "docs/public/hard.md", repo_root=self.repo
        )
        self.assertEqual(res_hard.data_class, "sensitive")
        self.assertFalse(res_hard.confined)

        # FIFO fails closed to sensitive without blocking.
        fifo = self.repo / "docs" / "public" / "pipe"
        os.mkfifo(fifo)
        res_fifo = dlp_policy.classify_path(
            "private", policy, "docs/public/pipe", repo_root=self.repo
        )
        self.assertEqual(res_fifo.data_class, "sensitive")
        self.assertFalse(res_fifo.confined)

    def test_classify_paths_strictest_wins_and_rejects_bare_string_or_excess(self):
        policy = dlp_policy.PathPolicy(
            private_paths=("ops/**",),
            public_paths=("docs/public/**",),
        )
        res = dlp_policy.classify_paths(
            "public",
            policy,
            ["docs/public/guide.md", "ops/deploy.sh"],
            repo_root=self.repo,
        )
        self.assertEqual(res.data_class, "private")

        res_str = dlp_policy.classify_paths("public", policy, "docs/public/guide.md")
        self.assertEqual(res_str.data_class, "sensitive")
        self.assertFalse(res_str.confined)

        res_limit = dlp_policy.classify_paths(
            "public", dlp_policy.PathPolicy(), [f"f{i}.py" for i in range(257)]
        )
        self.assertEqual(res_limit.data_class, "sensitive")
        self.assertFalse(res_limit.confined)


class ThreeAxisEvaluationTests(unittest.TestCase):
    def test_prompt_downgrade_is_strictly_one_way(self):
        self.assertIsNone(dlp_policy.prompt_downgrade_class("data_class: public\n"))
        self.assertIsNone(dlp_policy.prompt_downgrade_class("data-class: internal\n"))
        self.assertEqual(
            dlp_policy.prompt_downgrade_class("data_class: private\n"), "private"
        )
        self.assertEqual(
            dlp_policy.prompt_downgrade_class(
                "data-class: private\nsensitivity: sensitive\n"
            ),
            "sensitive",
        )

    def test_unclassified_repo_stays_local_even_when_private_allows_paid_cloud(self):
        policy = dlp_policy.validate_policy(
            {
                "providers": {"private": ["local", "paid-cloud"]},
                "repos": {"org/unlabeled": {}},
            }
        )
        # Unlisted repo -> unclassified -> paid-cloud denied, local allowed.
        dec_unlisted = dlp_policy.evaluate_dlp(
            policy, "paid-cloud", "hello", repo="org/other"
        )
        self.assertFalse(dec_unlisted.allowed)
        self.assertTrue(dec_unlisted.unclassified)
        self.assertIn("unclassified", dec_unlisted.rules)

        # Listed repo omitting explicit data_class -> unclassified -> paid-cloud denied.
        dec_unlabeled = dlp_policy.evaluate_dlp(
            policy, "paid-cloud", "hello", repo="org/unlabeled"
        )
        self.assertFalse(dec_unlabeled.allowed)
        self.assertTrue(dec_unlabeled.unclassified)

        # Local provider is allowed for unclassified clean prompt.
        dec_local = dlp_policy.evaluate_dlp(
            policy, "local", "hello", repo="org/unlabeled"
        )
        self.assertTrue(dec_local.allowed)

    def test_three_axis_precedence_and_no_upgrade_on_cli_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs" / "public").mkdir(parents=True)
            (root / "docs" / "public" / "readme.md").write_text("public\n")
            policy = dlp_policy.validate_policy(
                {
                    "data_class": "private",
                    "public_only_providers": ["overflow"],
                    "public_paths": ["docs/public/**"],
                    "providers": {
                        "public": ["local", "paid", "overflow"],
                        "private": ["local", "paid"],
                    },
                }
            )
            # Without CLI override, public_paths relaxes verified file to public -> overflow allowed.
            dec_pub = dlp_policy.evaluate_dlp(
                policy,
                "overflow",
                "normal text",
                tracker_repo="org/app",
                target_paths=["docs/public/readme.md"],
                repo_root=root,
            )
            self.assertTrue(dec_pub.allowed)
            self.assertEqual(dec_pub.effective_class, "public")

            # Prompt downgrade overrides public_paths relaxation -> private -> overflow blocked!
            dec_down = dlp_policy.evaluate_dlp(
                policy,
                "overflow",
                "data_class: private\nnormal text",
                tracker_repo="org/app",
                target_paths=["docs/public/readme.md"],
                repo_root=root,
            )
            self.assertFalse(dec_down.allowed)
            self.assertEqual(dec_down.effective_class, "private")

            # Explicit CLI data_class=private cannot be widened by public_paths!
            dec_cli = dlp_policy.evaluate_dlp(
                policy,
                "overflow",
                "normal text",
                tracker_repo="org/app",
                data_class="private",
                target_paths=["docs/public/readme.md"],
                repo_root=root,
            )
            self.assertFalse(dec_cli.allowed)
            self.assertEqual(dec_cli.effective_class, "private")

    def test_content_dlp_blocks_secrets_and_custom_terms_with_counts_only_telemetry(
        self,
    ):
        policy = dlp_policy.validate_policy(
            {
                "data_class": "public",
                "custom_terms": ["Secret-Project-X"],
            }
        )
        # Includes both token AND private key AND zero-width-obfuscated custom term.
        payload = f"token={FAKE_TOKEN}\n-----BEGIN OPENSSH PRIVATE KEY-----\nS\u200becret-Project-X\n"
        dec = dlp_policy.evaluate_dlp(
            policy, "corp-pool", payload, tracker_repo="org/app"
        )
        self.assertFalse(dec.allowed)
        self.assertIn("secret-shape", dec.rules)
        self.assertIn("private-term", dec.rules)
        # Exact 1-to-1 findings match categories without mislabeling.
        self.assertGreaterEqual(len(dec.findings), 3)
        self.assertTrue(
            all(r in ("secret-shape", "private-term") for r, _ in dec.findings)
        )
        telemetry = dec.telemetry_event()
        serialized = json.dumps(telemetry) + " " + " ".join(dec.reasons)
        self.assertNotIn(FAKE_TOKEN, serialized)
        self.assertNotIn("Secret-Project-X", serialized)
        self.assertGreaterEqual(telemetry["finding_count"], 2)

    def test_six_state_classifier_and_on_unavailable_policies(self):
        self.assertEqual(
            dlp_policy.evaluate_classifier(
                dlp_policy.ClassifierConfig(enabled=False)
            ).state,
            "disabled",
        )
        self.assertEqual(
            dlp_policy.evaluate_classifier(
                dlp_policy.ClassifierConfig(enabled=True, endpoints=())
            ).state,
            "unconfigured",
        )
        cfg_fail = dlp_policy.ClassifierConfig(
            enabled=True, endpoints=("N1",), on_unavailable="fail_closed"
        )
        self.assertEqual(
            dlp_policy.evaluate_classifier(cfg_fail, None).state, "unknown"
        )
        self.assertEqual(dlp_policy.evaluate_classifier(cfg_fail, None).action, "deny")
        self.assertEqual(
            dlp_policy.evaluate_classifier(cfg_fail, {"N1": {"reachable": True}}).state,
            "ready",
        )
        self.assertEqual(
            dlp_policy.evaluate_classifier(
                cfg_fail, {"N1": {"reachable": False, "error": "server busy (75)"}}
            ).state,
            "busy",
        )
        cfg_prompt = dlp_policy.ClassifierConfig(
            enabled=True, endpoints=("N1",), on_unavailable="prompt_owner"
        )
        st_unavail = dlp_policy.evaluate_classifier(
            cfg_prompt, {"N1": {"reachable": False, "error": "connection refused"}}
        )
        self.assertEqual(st_unavail.state, "unavailable")
        self.assertEqual(st_unavail.action, "prompt_owner")

        cfg_degrade = dlp_policy.ClassifierConfig(
            enabled=True, endpoints=("N1",), on_unavailable="degrade_to_deterministic"
        )
        st_deg = dlp_policy.evaluate_classifier(
            cfg_degrade, {"N1": {"reachable": False, "error": "down"}}
        )
        self.assertEqual(st_deg.action, "deterministic")
        self.assertIn("Tier-0", st_deg.audit_note)


class DispatchCheckDlpIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        make_git_dir(self.repo / ".git")
        (self.repo / "src").mkdir()
        (self.repo / "src" / "ok.py").write_text("x = 1\n")
        (self.repo / "secrets").mkdir()
        (self.repo / "secrets" / "key.txt").write_text("secret\n")

    def test_axis2_rule_strictness_warn_and_off_respect_effective_class(self):
        settings = config.parse(
            BASE_CONFIG
            + "\n"
            + PATTERN_ONLY_DC
            + """
[dlp]
data_class = "public"

[dlp.rule_strictness.public]
missing-issue-ref = "warn"
"""
        )
        # Missing issue ref on public -> allowed with warning.
        res_warn = dispatch_check.check_brief(
            "codex", "m1", "No issue ref here.\n", settings=settings
        )
        self.assertTrue(res_warn.allowed)
        self.assertEqual(res_warn.effective_data_class, "public")
        self.assertTrue(any("issue reference" in w for w in res_warn.warnings))

        # Prompt downgrade to private revokes public warn rule AND blocks codex!
        res_down = dispatch_check.check_brief(
            "codex",
            "m1",
            "data_class: private\nNo issue ref here.\n",
            settings=settings,
        )
        self.assertFalse(res_down.allowed)
        self.assertEqual(res_down.effective_data_class, "private")
        self.assertTrue(any("issue reference" in r for r in res_down.reasons))
        self.assertTrue(any("local" in r for r in res_down.reasons))

        # Secret always blocks even on public with warn-mode workflow rules.
        res_sec = dispatch_check.check_brief(
            "codex",
            "m1",
            f"token={FAKE_TOKEN}\n",
            settings=settings,
        )
        self.assertFalse(res_sec.allowed)
        self.assertTrue(any("dlp content scan" in r for r in res_sec.reasons))

    def test_cli_dispatch_check_dlp_flags_and_path_confinement(self):
        cfg_file = self.repo / "config.toml"
        cfg_file.write_text(
            BASE_CONFIG
            + "\n"
            + PATTERN_ONLY_DC
            + """
[dlp]
data_class = "public"
sensitive_paths = ["secrets/**"]
""",
            encoding="utf-8",
        )
        brief_file = self.repo / "brief.md"
        brief_file.write_text(VALID_BRIEF, encoding="utf-8")

        # Omitting --target-path when sensitive_paths is configured fails closed!
        code, out, _ = _run_dispatch_cli(
            [
                "--client",
                "codex",
                "--model",
                "m1",
                "--brief-file",
                str(brief_file),
                "--config",
                str(cfg_file),
                "--json",
            ],
            cwd=str(self.repo),
        )
        self.assertEqual(code, dispatch_check.DENY_EXIT)
        self.assertFalse(json.loads(out)["allowed"])

        # Passing confined safe --target-path and --repo-root succeeds!
        code, out, _ = _run_dispatch_cli(
            [
                "--client",
                "codex",
                "--model",
                "m1",
                "--brief-file",
                str(brief_file),
                "--config",
                str(cfg_file),
                "--target-path",
                "src/ok.py",
                "--repo-root",
                str(self.repo),
                "--json",
            ],
            cwd=str(self.repo),
        )
        self.assertEqual(code, dispatch_check.ALLOW_EXIT, out)
        payload = json.loads(out)
        self.assertTrue(payload["allowed"])
        self.assertEqual(payload["effective_data_class"], "public")

        # Passing sensitive target path blocks external client!
        code, out, _ = _run_dispatch_cli(
            [
                "--client",
                "codex",
                "--model",
                "m1",
                "--brief-file",
                str(brief_file),
                "--config",
                str(cfg_file),
                "--target-path",
                "secrets/key.txt",
                "--repo-root",
                str(self.repo),
                "--json",
            ],
            cwd=str(self.repo),
        )
        self.assertEqual(code, dispatch_check.DENY_EXIT)
        self.assertEqual(json.loads(out)["effective_data_class"], "sensitive")

        # Symlink --repo-root fails closed.
        link_root = Path(self.tmp.name) / "linked-repo"
        os.symlink(self.repo, link_root)
        code, _, _ = _run_dispatch_cli(
            [
                "--client",
                "codex",
                "--model",
                "m1",
                "--brief-file",
                str(brief_file),
                "--config",
                str(cfg_file),
                "--target-path",
                "src/ok.py",
                "--repo-root",
                str(link_root),
                "--json",
            ],
            cwd=str(self.repo),
        )
        self.assertEqual(code, dispatch_check.DENY_EXIT)


class DoctorDriftTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        make_git_dir(self.repo / ".git")
        self.old_cwd = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, self.old_cwd)

    def _snapshot(self):
        snap = {}
        for root, dirs, files in os.walk(self.repo):
            for name in dirs + files:
                path = Path(root) / name
                info = path.lstat()
                digest = (
                    hashlib.sha256(path.read_bytes()).hexdigest()
                    if stat.S_ISREG(info.st_mode)
                    else None
                )
                snap[str(path.relative_to(self.repo))] = (
                    info.st_size,
                    stat.S_IMODE(info.st_mode),
                    digest,
                )
        return snap

    def test_doctor_flags_missing_data_class_and_enforces_strict_mode(self):
        (self.repo / "config.toml").write_text(BASE_CONFIG, encoding="utf-8")
        before = self._snapshot()
        # Non-strict mode warns and exits 0.
        code, out, _ = _run_doctor_cli([])
        self.assertEqual(code, 0, out)
        self.assertIn("WARN: data_class drift: example-org/example-repo:", out)
        self.assertEqual(before, self._snapshot())

        # Strict mode fails closed with exit 8.
        code, out, _ = _run_doctor_cli(["--strict-data-class"])
        self.assertEqual(code, FAILED_CLOSED, out)
        self.assertIn("FAIL: data_class drift:", out)
        self.assertEqual(before, self._snapshot())

    def test_doctor_passes_when_explicit_and_flags_expect_mismatch(self):
        (self.repo / "config.toml").write_text(
            BASE_CONFIG
            + '\n[dlp]\ndata_class = "public"\ntracked_repos = ["example-org/example-repo"]\n',
            encoding="utf-8",
        )
        code, out, _ = _run_doctor_cli(
            [
                "--strict-data-class",
                "--expect-data-class",
                "example-org/example-repo=public",
            ]
        )
        self.assertEqual(code, 0, out)
        self.assertIn("dlp data_class drift: ok", out)

        code, out, _ = _run_doctor_cli(
            [
                "--strict-data-class",
                "--expect-data-class",
                "example-org/example-repo=private",
            ]
        )
        self.assertEqual(code, FAILED_CLOSED, out)
        self.assertIn("configured as data_class=public but expected private", out)

    def test_doctor_standalone_config_and_confinement(self):
        standalone = Path(self.tmp.name) / "dlp-policy.json"
        standalone.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "dlp": {
                        "tracked_repos": ["org/a", "org/b"],
                        "repos": {"org/a": {"data_class": "public"}},
                    },
                }
            ),
            encoding="utf-8",
        )
        code, out, _ = _run_doctor_cli(
            ["--config", str(standalone), "--strict-data-class"]
        )
        self.assertEqual(code, FAILED_CLOSED, out)
        self.assertIn("org/b", out)

        # Symlink --config fails closed.
        link_cfg = Path(self.tmp.name) / "link.json"
        os.symlink(standalone, link_cfg)
        code, out, _ = _run_doctor_cli(["--config", str(link_cfg)])
        self.assertEqual(code, FAILED_CLOSED, out)
        self.assertIn("dlp configuration unreadable or invalid", out)

    def test_doctor_usage_errors_and_missing_config_strict(self):
        for bad_expect in ("no-equals", "org/repo=unknown", "badslug=public"):
            with self.subTest(bad_expect=bad_expect):
                code, _, _ = _run_doctor_cli(["--expect-data-class", bad_expect])
                self.assertEqual(code, USAGE)

        # Duplicate --expect-data-class for same repo is rejected as usage error.
        code, _, _ = _run_doctor_cli(
            [
                "--expect-data-class",
                "org/repo=public",
                "--expect-data-class",
                "ORG/REPO=private",
            ]
        )
        self.assertEqual(code, USAGE)

        # --strict-data-class without any config.toml fails closed with exit 8.
        code, out, _ = _run_doctor_cli(["--strict-data-class"])
        self.assertEqual(code, FAILED_CLOSED, out)
        self.assertIn("configuration missing", out)

    def test_doctor_help_and_invalid_dlp_table_fail_closed(self):
        code, out, _ = _run_doctor_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("--strict-data-class", out)

        (self.repo / "config.toml").write_text(
            BASE_CONFIG + '\n[dlp]\ndefault_data_class = "public"\n',
            encoding="utf-8",
        )
        code, out, _ = _run_doctor_cli([])
        self.assertEqual(code, FAILED_CLOSED, out)
        self.assertIn("dlp configuration unreadable or invalid", out)


class Round1HardeningRegressionTests(unittest.TestCase):
    """Targeted regression tests for R1-1 through R1-5 (each fails if its fix is reverted)."""

    def test_r1_1_dlp_content_scan_runs_even_when_dispatch_check_privacy_scan_false(
        self,
    ):
        settings = config.parse(
            BASE_CONFIG
            + "\n"
            + PATTERN_ONLY_DC
            + "privacy_scan = false\n"
            + """
[dlp]
data_class = "public"
custom_terms = ["Restricted-Codename"]
"""
        )
        res_secret = dispatch_check.check_brief(
            "codex",
            "m1",
            f"Issue: example-org/example-repo#42\n\ntoken={FAKE_TOKEN}\n",
            settings=settings,
        )
        self.assertFalse(res_secret.allowed)
        self.assertTrue(any("dlp content scan" in r for r in res_secret.reasons))

        res_term = dispatch_check.check_brief(
            "codex",
            "m1",
            "Issue: example-org/example-repo#42\n\nRestricted-Codename\n",
            settings=settings,
        )
        self.assertFalse(res_term.allowed)
        self.assertTrue(any("custom-term" in r for r in res_term.reasons))

    def test_r1_2_cli_data_class_and_repo_flags_cannot_relax_configured_class(self):
        policy = dlp_policy.validate_policy(
            {
                "data_class": "sensitive",
                "repos": {
                    "org/secret-app": {"data_class": "sensitive"},
                    "org/public-lib": {"data_class": "public"},
                },
            }
        )
        # --data-class public cannot relax configured sensitive project/repo class.
        dec_cli = dlp_policy.evaluate_dlp(
            policy,
            "corp-cloud",
            "hello",
            tracker_repo="org/secret-app",
            data_class="public",
        )
        self.assertFalse(dec_cli.allowed)
        self.assertEqual(dec_cli.effective_class, "sensitive")

        # --repo org/public-lib cannot escape bound sensitive project tracker_repo.
        dec_repo = dlp_policy.evaluate_dlp(
            policy,
            "corp-cloud",
            "hello",
            tracker_repo="org/secret-app",
            repo="org/public-lib",
        )
        self.assertFalse(dec_repo.allowed)
        self.assertEqual(dec_repo.effective_class, "sensitive")

        # Tightening (public project -> --data-class private) still works.
        pub_policy = dlp_policy.validate_policy({"data_class": "public"})
        dec_tighten = dlp_policy.evaluate_dlp(
            pub_policy,
            "corp-cloud",
            "hello",
            tracker_repo="org/public-lib",
            data_class="private",
        )
        self.assertFalse(dec_tighten.allowed)
        self.assertEqual(dec_tighten.effective_class, "private")

    def test_r1_3_empty_dlp_table_activates_fail_closed_local_only(self):
        settings = config.parse(BASE_CONFIG + "\n" + PATTERN_ONLY_DC + "\n[dlp]\n")
        res_cloud = dispatch_check.check_brief(
            "codex", "m1", VALID_BRIEF, settings=settings
        )
        self.assertFalse(res_cloud.allowed)
        self.assertEqual(res_cloud.effective_data_class, "private")
        self.assertTrue(any("local-only" in r for r in res_cloud.reasons))

        # Local provider is allowed when configured as a client.
        local_settings = config.parse(
            BASE_CONFIG
            + "\n"
            + PATTERN_ONLY_DC
            + 'clients = ["codex", "local"]\n'
            + "\n[dlp]\n"
        )
        res_local = dispatch_check.check_brief(
            "local", "m1", VALID_BRIEF, settings=local_settings
        )
        self.assertTrue(res_local.allowed)

    def test_r1_4_repo_root_rejects_symlinks_uses_pinned_fd_and_single_walk(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_repo = base / "real-repo"
            real_repo.mkdir()
            (real_repo / "docs" / "public").mkdir(parents=True)
            (real_repo / "docs" / "public" / "ok.md").write_text("hi\n")

            other_repo = base / "other-repo"
            other_repo.mkdir()
            (other_repo / "docs" / "public").mkdir(parents=True)
            (other_repo / "docs" / "public" / "ok.md").write_text("other\n")

            link_repo = base / "link-repo"
            os.symlink(real_repo, link_repo)

            # Passing a symlink as repo_root must fail closed (never .resolve() symlinks).
            self.assertIsNone(
                dlp_policy.confine_repo_path("docs/public/ok.md", repo_root=link_repo)
            )
            policy = dlp_policy.PathPolicy(public_paths=("docs/public/**",))
            res_link = dlp_policy.classify_path(
                "private", policy, "docs/public/ok.md", repo_root=link_repo
            )
            self.assertEqual(res_link.data_class, "sensitive")
            self.assertFalse(res_link.confined)

            # Pinned repo_root_fd stays bound even if the directory path is swapped for a symlink.
            root_fd = dlp_policy.open_dir_nofollow(real_repo)
            self.assertIsNotNone(root_fd)
            assert root_fd is not None
            try:
                moved = base / "moved-repo"
                real_repo.rename(moved)
                os.symlink(other_repo, real_repo)
                with mock.patch.object(
                    dlp_policy,
                    "_inspect_repo_path",
                    wraps=dlp_policy._inspect_repo_path,
                ) as spy:
                    res_pinned = dlp_policy.classify_path(
                        "private", policy, "docs/public/ok.md", repo_root_fd=root_fd
                    )
                self.assertEqual(res_pinned.data_class, "public")
                self.assertTrue(res_pinned.confined)
                # Single walk for public_paths (never double/triple walk).
                self.assertEqual(spy.call_count, 1)
            finally:
                os.close(root_fd)

    def test_r1_5_short_read_loop_check_text_and_strict_standalone_tracker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            make_git_dir(repo / ".git")
            cfg_text = (
                '[tracker]\nrepository = "org/app"\n[dlp]\ndata_class = "public"\n'
            )
            (repo / "config.toml").write_text(cfg_text, encoding="utf-8")

            # Simulate short reads (12 bytes per os.read call) on config.toml.
            real_read = os.read

            def short_read(fd: int, n: int) -> bytes:
                return real_read(fd, min(n, 12))

            from shit.privacy import repo_root_identity

            repo_path, identity = repo_root_identity(str(repo))
            with mock.patch.object(cli_doctor.os, "read", side_effect=short_read):
                policy, tracker_repo, present, invalid = (
                    cli_doctor._load_dlp_policy_from_repo(repo_path, identity)
                )
            self.assertTrue(present)
            self.assertFalse(invalid)
            self.assertEqual(tracker_repo, "org/app")
            assert policy is not None
            self.assertEqual(policy.data_class, "public")

            # Standalone file with bidi/control character is rejected by check_text.
            bidi_file = root / "bidi.toml"
            bidi_file.write_text(
                '[dlp]\ndata_class = "public"\n# \u202e hidden\n',
                encoding="utf-8",
            )
            _, _, inv_bidi = cli_doctor._load_dlp_policy_from_path(str(bidi_file))
            self.assertTrue(inv_bidi)

            # Standalone file with extra key in [tracker] is rejected by both loaders.
            extra_tracker = root / "extra-tracker.toml"
            extra_tracker.write_text(
                '[tracker]\nrepository = "org/app"\nextra = "nope"\n[dlp]\ndata_class = "public"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ContractError):
                dlp_policy.read_policy_file(extra_tracker, base=root)
            _, _, inv_extra = cli_doctor._load_dlp_policy_from_path(str(extra_tracker))
            self.assertTrue(inv_extra)


class CopilotReviewRegressionTests(unittest.TestCase):
    """Regression tests for all 6 Copilot PR #452 review findings."""

    def test_copilot_5094626892_sensitive_honors_narrowed_local_provider_allowlist(
        self,
    ):
        policy = dlp_policy.validate_policy(
            {
                "local_providers": ["local", "on-prem-gpu"],
                "providers": {"sensitive": ["on-prem-gpu"]},
            }
        )
        self.assertTrue(policy.provider_allowed("sensitive", "on-prem-gpu"))
        self.assertFalse(policy.provider_allowed("sensitive", "local"))

    def test_copilot_5094626927_read_policy_file_refuses_symlink_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            (real_dir / "dlp.toml").write_text('[dlp]\ndata_class = "public"\n')
            link_base = root / "link-base"
            os.symlink(real_dir, link_base)
            with self.assertRaises(ShitError) as ctx:
                dlp_policy.read_policy_file(link_base / "dlp.toml", base=link_base)
            self.assertEqual(ctx.exception.code, CONFINEMENT)
            with self.assertRaises(ShitError) as ctx_rel:
                dlp_policy.read_policy_file("dlp.toml", base=link_base)
            self.assertEqual(ctx_rel.exception.code, CONFINEMENT)

    def test_copilot_5094626955_hardlinks_rejected_even_without_tightening_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            orig = repo / "orig.txt"
            orig.write_text("data\n")
            hard = repo / "hard.txt"
            os.link(orig, hard)
            res = dlp_policy.classify_path(
                "public", dlp_policy.PathPolicy(), "hard.txt", repo_root=repo
            )
            self.assertEqual(res.data_class, "sensitive")
            self.assertFalse(res.confined)

    def test_copilot_5094626985_unbound_cli_data_class_cannot_widen_to_public(self):
        policy = dlp_policy.DlpPolicy()
        dec = dlp_policy.evaluate_dlp(
            policy, "corp-cloud", "hello", data_class="public"
        )
        self.assertFalse(dec.allowed)
        self.assertTrue(dec.unclassified)
        self.assertEqual(dec.effective_class, "private")

        # Tightening an unbound call to sensitive still tightens.
        dec_sens = dlp_policy.evaluate_dlp(
            policy, "local", "hello", data_class="sensitive"
        )
        self.assertTrue(dec_sens.allowed)
        self.assertTrue(dec_sens.unclassified)
        self.assertEqual(dec_sens.effective_class, "sensitive")

    def test_copilot_5094627017_in_repo_doctor_rejects_extra_tracker_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            make_git_dir(repo / ".git")
            (repo / "config.toml").write_text(
                '[tracker]\nrepository = "org/app"\nextra = "bad"\n'
                '[dlp]\ndata_class = "public"\n',
                encoding="utf-8",
            )
            from shit.privacy import repo_root_identity

            repo_path, identity = repo_root_identity(str(repo))
            _, _, present, invalid = cli_doctor._load_dlp_policy_from_repo(
                repo_path, identity
            )
            self.assertTrue(present)
            self.assertTrue(invalid)

            # Valid optional [tracker] host key (matching canonical config.py) still passes.
            (repo / "config.toml").write_text(
                '[tracker]\nrepository = "org/app"\nhost = "git.example.org"\n'
                '[dlp]\ndata_class = "public"\n',
                encoding="utf-8",
            )
            policy, tracker_repo, present_ok, invalid_ok = (
                cli_doctor._load_dlp_policy_from_repo(repo_path, identity)
            )
            self.assertTrue(present_ok)
            self.assertFalse(invalid_ok)
            self.assertEqual(tracker_repo, "org/app")
            assert policy is not None
            self.assertEqual(policy.data_class, "public")

    def test_copilot_5094626846_cli_dispatch_check_emits_target_path_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            make_git_dir(repo / ".git")
            (repo / "src").mkdir()
            target = repo / "src" / "ok.py"
            content = b"x = 42\n"
            target.write_bytes(content)
            expected_sha = hashlib.sha256(content).hexdigest()

            cfg_file = repo / "config.toml"
            cfg_file.write_text(
                BASE_CONFIG
                + "\n"
                + PATTERN_ONLY_DC
                + '\n[dlp]\ndata_class = "public"\nsensitive_paths = ["secrets/**"]\n',
                encoding="utf-8",
            )
            brief_file = repo / "brief.md"
            brief_file.write_text(VALID_BRIEF, encoding="utf-8")

            code, out, _ = _run_dispatch_cli(
                [
                    "--client",
                    "codex",
                    "--model",
                    "m1",
                    "--brief-file",
                    str(brief_file),
                    "--config",
                    str(cfg_file),
                    "--target-path",
                    "src/ok.py",
                    "--repo-root",
                    str(repo),
                    "--json",
                ],
                cwd=str(repo),
            )
            self.assertEqual(code, dispatch_check.ALLOW_EXIT, out)
            payload = json.loads(out)
            self.assertEqual(payload["target_path_sha256"], {"src/ok.py": expected_sha})

    def test_r3_1_unclassified_honors_narrowed_sensitive_local_allowlist(self):
        policy = dlp_policy.validate_policy(
            {
                "default_data_class": "sensitive",
                "local_providers": ["local", "on-prem-gpu"],
                "providers": {"sensitive": ["on-prem-gpu"]},
            }
        )
        self.assertFalse(
            policy.provider_allowed("sensitive", "local", unclassified=True)
        )
        self.assertTrue(
            policy.provider_allowed("sensitive", "on-prem-gpu", unclassified=True)
        )
        dec_blocked = dlp_policy.evaluate_dlp(policy, "local", "hello")
        self.assertFalse(dec_blocked.allowed)
        self.assertTrue(dec_blocked.unclassified)
        dec_ok = dlp_policy.evaluate_dlp(policy, "on-prem-gpu", "hello")
        self.assertTrue(dec_ok.allowed)

    def test_r3_2_read_policy_file_accepts_absolute_path_with_relative_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            policy_path = real_dir / "dlp.toml"
            policy_path.write_text('[dlp]\ndata_class = "public"\n', encoding="utf-8")
            old_cwd = os.getcwd()
            os.chdir(root)
            try:
                policy, _ = dlp_policy.read_policy_file(str(policy_path), base="real")
                self.assertEqual(policy.data_class, "public")
            finally:
                os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
