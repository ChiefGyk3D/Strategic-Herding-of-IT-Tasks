# SPDX-License-Identifier: Apache-2.0
"""Tests for portable multi-framework classification and receipt validation (SHIT #370)."""

from __future__ import annotations

import unittest

from shit.frameworks import (
    FRAMEWORKS,
    FrameworkError,
    format_framework_prompt,
    required_frameworks,
    validate_framework_coverage,
)


class FrameworkTests(unittest.TestCase):
    def test_cia_is_always_mandatory(self) -> None:
        self.assertEqual(required_frameworks(["README.md"]), ("CIA",))
        with self.assertRaisesRegex(FrameworkError, "CIA is mandatory"):
            required_frameworks(["README.md"], enabled=["STRIDE"])
        self.assertFalse(
            validate_framework_coverage(
                "FRAMEWORKS_COVERED: CIA N/A: no security impact here", ["CIA"]
            ).ok
        )

    def test_deterministic_surface_classification(self) -> None:
        self.assertLessEqual(
            {"CIA", "STRIDE", "MITRE_ATTACK"},
            set(required_frameworks(["shit/frameworks.py"])),
        )
        self.assertLessEqual(
            {"CIA", "STRIDE", "MITRE_ATTACK"},
            set(required_frameworks(["shit/rbac.py"])),
        )
        self.assertLessEqual(
            {"CIA", "MITRE_ATTACK", "OWASP_CICD"},
            set(required_frameworks([".gitlab-ci.yml"])),
        )
        self.assertLessEqual(
            {"CIA", "MITRE_ATLAS", "OWASP_LLM"},
            set(required_frameworks(["shit/pool_balance.py"])),
        )
        self.assertLessEqual(
            {"CIA", "STRIDE", "OWASP_WEB_API"},
            set(required_frameworks(["web/routes.py"])),
        )

    def test_configurable_extra_rules_and_enabled_allowlist(self) -> None:
        extra = {"OWASP_WEB_API": ["billing/checkout"]}
        self.assertIn(
            "OWASP_WEB_API",
            required_frameworks(["billing/checkout.py"], extra_rules=extra),
        )
        self.assertEqual(
            required_frameworks(
                ["billing/checkout.py"], enabled=["CIA", "STRIDE"], extra_rules=extra
            ),
            ("CIA",),
        )
        with self.assertRaisesRegex(FrameworkError, "Unknown framework"):
            required_frameworks(["a.py"], extra_rules={"NOPE": ["a"]})

    def test_path_traversal_and_control_chars_rejected(self) -> None:
        for bad in ("../secret.py", "/etc/passwd", "a\x00b.py", "a\nb.py"):
            with self.assertRaises(FrameworkError):
                required_frameworks([bad])

    def test_blockquote_html_and_non_table_findings(self) -> None:
        # Lazy blockquote continuation cannot supply coverage.
        self.assertFalse(
            validate_framework_coverage(
                "> Quote\nFRAMEWORKS_COVERED: CIA\nNo findings.", ["CIA"]
            ).ok
        )
        # Empty quote line resets blockquote so top-level finding is still validated.
        self.assertFalse(
            validate_framework_coverage(
                "FRAMEWORKS_COVERED: CIA\n>\nHigh: untagged finding", ["CIA"]
            ).ok
        )
        # HTML blockquote cannot supply coverage.
        self.assertFalse(
            validate_framework_coverage(
                "<blockquote>FRAMEWORKS_COVERED: CIA</blockquote>", ["CIA"]
            ).ok
        )
        # Non-table bullet / emphasis findings require CIA tag.
        for line in (
            "- High: RCE",
            "+ __High__ RCE",
            "* Critical: bypass",
            "1. **High** bypass",
        ):
            self.assertFalse(
                validate_framework_coverage(
                    "FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]
                ).ok
            )

    def test_substantive_waivers_and_canonical_ids(self) -> None:
        for bad_waiver in (
            "FRAMEWORKS_COVERED: CIA, STRIDE N/A: x",
            "FRAMEWORKS_COVERED: CIA, STRIDE N/A: not applicable",
            "FRAMEWORKS_COVERED: CIA, STRIDE N/A: no reason given",
        ):
            self.assertFalse(
                validate_framework_coverage(bad_waiver, ["CIA", "STRIDE"]).ok
            )
        self.assertTrue(
            validate_framework_coverage(
                "FRAMEWORKS_COVERED: CIA, STRIDE N/A: documentation typos only",
                ["CIA", "STRIDE"],
            ).ok
        )
        # Canonical IDs pass; malformed/out-of-range IDs fail.
        good = (
            "FRAMEWORKS_COVERED: "
            + ", ".join(FRAMEWORKS)
            + "\nHigh | Integrity | STRIDE-T | T1195.002 | AML.T0010 | LLM01 | A01 | CICD-SEC-4"
        )
        self.assertTrue(validate_framework_coverage(good, FRAMEWORKS).ok)
        for bad_id in ("T0000", "AML.T9999.999", "LLM99", "CICD-SEC-99"):
            bad = f"FRAMEWORKS_COVERED: CIA, MITRE_ATTACK\nHigh | Integrity | {bad_id}"
            self.assertFalse(
                validate_framework_coverage(bad, ["CIA", "MITRE_ATTACK"]).ok
            )

    def test_format_framework_prompt_never_leaks_paths(self) -> None:
        prompt = format_framework_prompt(["secret/internal_auth.py"])
        self.assertNotIn("internal_auth", prompt)
        self.assertIn("FRAMEWORKS:", prompt)
        self.assertIn("CIA", prompt)
        self.assertIn("STRIDE", prompt)
