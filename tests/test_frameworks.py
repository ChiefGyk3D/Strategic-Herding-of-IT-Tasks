# SPDX-License-Identifier: Apache-2.0
"""Tests for portable multi-framework classification and receipt validation (SHIT #370)."""

from __future__ import annotations

import unittest
from pathlib import Path

from shit.frameworks import (
    FRAMEWORKS,
    OWASP_AGENTIC_RISKS,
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
        for agentic_path in (
            "shit/agent_runner.py",
            "shit/review_gate.py",
            "shit/denialbreaker.py",
            "shit/approvalbroker.py",
            "hooks/pre_tool.py",
            "mcp/server.py",
            "orchestrator/swarm.py",
            "scripts/failclosed_run.py",
        ):
            with self.subTest(agentic_path=agentic_path):
                self.assertIn("OWASP_AGENTIC", required_frameworks([agentic_path]))
        self.assertNotIn("OWASP_AGENTIC", required_frameworks(["README.md"]))
        self.assertEqual(
            set(OWASP_AGENTIC_RISKS),
            {f"ASI{i:02d}" for i in range(1, 11)},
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
        # Only explicitly quoted lines are excluded.
        self.assertTrue(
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
            "High risk: arbitrary code execution",
            "- High: arbitrary code execution",
            "🔴 High: arbitrary code execution",
            "[High] arbitrary code execution",
            "Ｈｉｇｈ risk",
            "| 🔴 High | missing |",
            "| ID | 🔴 High | missing |",
            "> quoted\n- 🔴 High: missing",
            "| risk level Ｈｉｇｈ | missing |",
            "> quoted text\n- High: arbitrary code execution",
            "> ## Context\nHigh | missing",
            "- High: RCE",
            "- Finding 1 - High: missing",
            "- Finding 1 - High: 0, missing CIA",
            "0 Critical, 1 High: missing",
            "+ __High__ RCE",
            "* Critical: bypass",
            "1. **High** bypass",
        ):
            self.assertFalse(
                validate_framework_coverage(
                    "FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]
                ).ok
            )

    def test_indented_and_formatted_findings_require_cia(self):
        for line in (
            "    ```\nHigh: arbitrary code execution\n    ```",
            "\t```\nHigh: arbitrary code execution\n\t```",
            "- Finding:\n    High: arbitrary code execution",
            "\tHigh: arbitrary code execution",
            "H**igh** | missing",
            "H&#105;gh | missing",
            r"H\igh: missing",
            "H~~ig~~h: missing",
            "H_igh_ | missing",
            "risk**High** | missing",
            "COVERED: H&#105;gh: missing",
            "    High | missing",
        ):
            with self.subTest(line=line):
                verdict = validate_framework_coverage(
                    "FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]
                )
                self.assertFalse(verdict.ok)
                self.assertIn("Add CIA", verdict.errors[0])

    def test_fence_indentation(self):
        report = "FRAMEWORKS_COVERED: CIA\n   ```\nHigh: example\n"
        self.assertTrue(validate_framework_coverage(report + "   ```", ["CIA"]).ok)
        for closer in ("    ```", "\t```"):
            with self.subTest(closer=closer):
                verdict = validate_framework_coverage(report + closer, ["CIA"])
                self.assertEqual(verdict.errors, ("Close the report code fence",))

    def test_metadata_severity(self):
        report = "FRAMEWORKS_COVERED: CIA\n"
        for line in (
            "Stop rule: S1 | High: arbitrary code execution",
            "COVERED: 0 Critical | High: arbitrary code execution",
            "NOT COVERED: High: 01",
        ):
            with self.subTest(line=line):
                verdict = validate_framework_coverage(report + line, ["CIA"])
                self.assertFalse(verdict.ok)
                self.assertIn("Line 2: Add CIA", verdict.errors[0])
        self.assertTrue(
            validate_framework_coverage(
                report + "Stop rule: S1 | zero High findings", ["CIA"]
            ).ok
        )

    def test_invisible_format_characters(self):
        for line in (
            "H&#x200B;igh: arbitrary code execution",
            "H&#x034F;igh: arbitrary code execution",
            "H&#x20DD;igh: arbitrary code execution",
            "> quoted&#x200B;",
            "H\u034figh: arbitrary code execution",
            "H\u20ddigh: missing",
            "H&#847;igh: missing",
            "H\u200bigh: arbitrary code execution",
            "> quoted\ufeff",
            "~~~\n\u00ad\n~~~",
        ):
            with self.subTest(line=line):
                verdict = validate_framework_coverage(
                    "FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]
                )
                self.assertEqual(
                    verdict.errors,
                    (
                        "Invisible or combining Unicode characters are not allowed in review receipts",
                    ),
                )

    def test_counts_and_explicit_quotes(self):
        for line in (
            "no high findings",
            "Result: 0 Critical, 0 High findings.",
            "High: 0",
            "Low: none",
            "   > High: example",
            "Higher priority",
        ):
            with self.subTest(line=line):
                self.assertTrue(
                    validate_framework_coverage(
                        "FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]
                    )
                )
        self.assertFalse(
            validate_framework_coverage("> FRAMEWORKS_COVERED: CIA", ["CIA"])
        )

    def test_iac_paths(self):
        for path in (
            "infra/main.tf",
            "main.tf",
            "vars.tfvars",
            "main.hcl",
            "docker-compose.dev.yml",
            "compose.yaml",
            "compose.yml",
            *(
                f"project/{folder}/config.yml"
                for folder in (
                    "infra",
                    "terraform",
                    "tofu",
                    "k8s",
                    "kubernetes",
                    "helm",
                    "ansible",
                    "pulumi",
                )
            ),
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    required_frameworks([path]),
                    ("CIA", "STRIDE", "MITRE_ATTACK", "OWASP_CICD"),
                )
        self.assertEqual(
            required_frameworks(["infra/main.tf"], enabled=["CIA", "STRIDE"]),
            ("CIA", "STRIDE"),
        )

    def test_raw_html_is_rejected_even_with_valid_coverage(self):
        marker = "FRAMEWORKS_COVERED: CIA"
        for tag in (
            "details",
            "summary",
            "pre",
            "code",
            "blockquote",
            "script",
            "style",
            "div",
            "span",
            "template",
            "table",
            "custom-box",
            "!--",
        ):
            start, end = (
                ("<!--", "-->")
                if tag == "!--"
                else (f'<{tag.upper()} hidden title=">">', f"</{tag}>")
            )
            with self.subTest(tag=tag):
                for report in (
                    f"{start}{marker}{end}",
                    f"{start}\n{marker}\n{end}",
                    f"{marker}\n{start}hidden",
                ):
                    self.assertFalse(validate_framework_coverage(report, ["CIA"]))
                self.assertFalse(
                    validate_framework_coverage(
                        f"{start}\nHigh: ignored\n{end}\n{marker}", ["CIA"]
                    )
                )

    def test_raw_html_errors(self):
        for markup in (
            "<div hidden>",
            "<div hidden>text</div>",
            "<strong>High</strong>",
            "<details\n>text</details>",
            "<span></span>",
            "<br>",
            "<!--",
            "<!-- comment -->",
            "-->",
            "--!>",
            "> <!-- comment -->",
            "<script/>",
            "<![CDATA[ >\nHigh: ignored\n]]>",
            '<div title="a > b"\nhidden></div>',
            "Example: `<br>` <span>",
            "Unclosed `<span>",
            r"Escaped \`<span>`",
        ):
            with self.subTest(markup=markup):
                verdict = validate_framework_coverage(
                    "FRAMEWORKS_COVERED: CIA\n" + markup, ["CIA"]
                )
                self.assertFalse(verdict)
                self.assertIn("HTML", verdict.errors[0])

    def test_html_examples_in_code(self):
        for block in (
            "```html\n<details>\n```",
            "~~~\n<!--\n~~~",
            "```\n    <div hidden>\n```",
            "```\n\t<span></span>\n```",
            "Example: `<strong>High</strong>` and `<!--`",
            "Example: ``<span title='`'></span>``",
        ):
            with self.subTest(block=block):
                self.assertTrue(
                    validate_framework_coverage(
                        block + "\nFRAMEWORKS_COVERED: CIA", ["CIA"]
                    )
                )

    def test_hidden_table_evidence_is_discarded(self):
        prefix = "FRAMEWORKS_COVERED: CIA, MITRE_ATTACK\nHigh | Integrity | "
        for cell in (
            "`T1195` Supply chain compromise",
            "<span hidden>T1195</span> Supply chain compromise",
            "T1195 <!-- Supply chain compromise -->",
            "T1195 <b>Supply chain compromise</b>",
            '<img title="T1195"> Supply chain compromise',
        ):
            with self.subTest(cell=cell):
                self.assertFalse(
                    validate_framework_coverage(prefix + cell, ["CIA", "MITRE_ATTACK"])
                )

    def test_exact_top_level_marker(self):
        for prefix in (
            "FRAMEWORKS:",
            "frameworks_covered:",
            "FRAMEWORKS_COVERED :",
            "# FRAMEWORKS_COVERED:",
            " FRAMEWORKS_COVERED:",
            "<br>FRAMEWORKS_COVERED:",
            "- FRAMEWORKS_COVERED:",
        ):
            with self.subTest(prefix=prefix):
                self.assertFalse(validate_framework_coverage(prefix + " CIA", ["CIA"]))
        self.assertTrue(validate_framework_coverage("FRAMEWORKS_COVERED: CIA", ["CIA"]))

    def test_structured_waivers(self):
        required = ["CIA", "MITRE_ATTACK"]
        valid = "scope: documentation edits because no executable files changed"
        for template in (
            "FRAMEWORKS_COVERED: CIA, MITRE_ATTACK N/A: {}",
            "FRAMEWORKS_COVERED: CIA\nMITRE_ATTACK N/A: {}",
            "FRAMEWORKS_COVERED: CIA, MITRE_ATTACK\nHigh | Integrity | MITRE_ATTACK N/A: {}",
            "FRAMEWORKS_COVERED: CIA, MITRE_ATTACK\nSeverity | CIA | MITRE_ATTACK\nHigh | Integrity | N/A ({})",
        ):
            self.assertFalse(
                validate_framework_coverage(template.format(valid), required)
            )
            self.assertTrue(
                validate_framework_coverage(
                    template.format(valid), required, approved_waivers={"MITRE_ATTACK"}
                )
            )
            for reason in (
                "",
                "none",
                "skip",
                "n/a",
                "no reason provided",
                "documentation",
                "scope: documentation edits because no justification was provided",
                "scope: documentation edits because no executable files chang\uff45d",
                "scope: documentation edits because only formatting",
                "scope: documentation edits because no-justification was supplied",
                "scope: documentation edits because ab cd ef.....",
                *(
                    f"scope: documentation edits because review is {word} here"
                    for word in (
                        "no reason provided",
                        "not applicable",
                        "n/a",
                        "none",
                        "skip",
                        "tbd",
                        "todo",
                        "placeholder",
                        "unknown",
                        "irrelevant",
                        "unused",
                        "unneeded",
                        "deferred",
                        "unspecified",
                        "missing",
                        "omitted",
                        "not provided",
                        "without reason",
                        "without justification",
                    )
                ),
                "not applicable",
                "documentation typos only",
                "scope: documentation edits",
                "scope: none because no executable files changed",
                "scope: documentation edits because not applicable here",
                "scope: documentation edits because skip skip skip",
                "scope: documentation edits because <span>no executable files changed</span>",
            ):
                with self.subTest(reason=reason, template=template):
                    self.assertFalse(
                        validate_framework_coverage(
                            template.format(reason),
                            required,
                            approved_waivers={"MITRE_ATTACK"},
                        )
                    )
        self.assertFalse(
            validate_framework_coverage(
                "FRAMEWORKS_COVERED: CIA N/A: " + valid, ["CIA"]
            )
        )

    def test_approved_waiver_rejects_homoglyphs(self):
        for word in ("n\u03bft", "n\u043et"):
            with self.subTest(word=word):
                self.assertFalse(
                    validate_framework_coverage(
                        "FRAMEWORKS_COVERED: CIA\n"
                        f"STRIDE N/A: scope: documentation edits because reason was {word} provided",
                        ["CIA", "STRIDE"],
                        approved_waivers=("STRIDE",),
                    )
                )

    def test_waiver_authority(self):
        reason = "scope: documentation edits because no executable files changed"
        report = "FRAMEWORKS_COVERED: CIA, STRIDE N/A: " + reason
        required = ["CIA", "STRIDE"]
        self.assertFalse(
            validate_framework_coverage(report, required, approved_waivers=None)
        )
        self.assertTrue(
            validate_framework_coverage(report, required, approved_waivers=("STRIDE",))
        )
        for invalid in (
            "STRIDE",
            b"STRIDE",
            ["stride"],
            ["STRIDE", "STRIDE"],
            [["STRIDE"]],
            1,
        ):
            with self.subTest(invalid=invalid):
                self.assertFalse(
                    validate_framework_coverage(
                        report, required, approved_waivers=invalid
                    )
                )
        verdict = validate_framework_coverage(
            "FRAMEWORKS_COVERED: CIA", ["CIA"], approved_waivers=["CIA"]
        )
        self.assertEqual(verdict.errors, ("CIA can never be N/A",))
        report = "FRAMEWORKS_COVERED: CIA\nMITRE_ATTACK N/A: scope: documentation edits because rationale remains entirely unspecified"
        for approved in (None, ("MITRE_ATTACK",)):
            self.assertFalse(
                validate_framework_coverage(
                    report, ["CIA", "MITRE_ATTACK"], approved_waivers=approved
                )
            )

    def test_id_context_substance(self):
        prefix = "FRAMEWORKS_COVERED: CIA, MITRE_ATTACK\nHigh | Integrity | T1195 | "
        required = ["CIA", "MITRE_ATTACK"]
        for context in (
            "notes",
            "details summary",
            "compromise compromise",
            "bad code",
            "Information Disclosure",
            "missing package signature",
        ):
            with self.subTest(context=context):
                self.assertFalse(
                    validate_framework_coverage(prefix + context, required)
                )
        self.assertTrue(
            validate_framework_coverage(
                prefix + "Supply chain compromise in lockfile", required
            )
        )

    def test_canonical_ids_and_context(self):
        cases = {
            "MITRE_ATTACK": (
                ("T0000", "T9999.999"),
                ("T123", "T12345", "T1234.12", "T1234.1234"),
            ),
            "MITRE_ATLAS": (
                ("AML.T0010", "AML.T9999.999"),
                ("AML.T123", "AML.T1234.12", "AML.T12345"),
            ),
            "OWASP_LLM": (("LLM01", "LLM10"), ("LLM1", "LLM00", "LLM11")),
            "OWASP_AGENTIC": (
                ("ASI01", "ASI05", "ASI10"),
                ("ASI1", "ASI00", "ASI11", "ASI99"),
            ),
            "OWASP_WEB_API": (
                ("A01:2021", "A10:2021", "API1:2023", "API10:2023"),
                (
                    "A01",
                    "A1:2021",
                    "A01:2025",
                    "A11:2021",
                    "API1",
                    "API01:2023",
                    "API11:2023",
                ),
            ),
            "OWASP_CICD": (
                ("CICD-SEC-1", "CICD-SEC-10"),
                ("CICD-SEC-01", "CICD-SEC-11"),
            ),
        }
        for key, (good, bad) in cases.items():
            prefix = f"FRAMEWORKS_COVERED: CIA, {key}\nHigh | Integrity | "
            for token in good + bad:
                with self.subTest(token=token):
                    required = ["CIA", key]
                    self.assertEqual(
                        bool(
                            validate_framework_coverage(
                                prefix + token + " Supply chain compromise", required
                            )
                        ),
                        token in good,
                    )
                    self.assertFalse(
                        validate_framework_coverage(prefix + token, required)
                    )
            self.assertTrue(
                validate_framework_coverage(
                    prefix + good[0] + " | Unsigned package accepted", ["CIA", key]
                )
            )
        prefix = (
            "FRAMEWORKS_COVERED: "
            + ", ".join(FRAMEWORKS)
            + "\nHigh | Integrity | Tampering | T1195.002 | AML.T0010 | LLM01 | ASI02 | A01:2021 | CICD-SEC-4"
        )
        self.assertFalse(validate_framework_coverage(prefix, FRAMEWORKS))
        good = prefix + " | Unsigned package accepted"
        self.assertTrue(validate_framework_coverage(good, FRAMEWORKS))
        for alias in ("STRIDE-T", "T", "tampering"):
            self.assertFalse(
                validate_framework_coverage(
                    good.replace("Tampering", alias), FRAMEWORKS
                )
            )

    def test_stage_two_gate_integration_documented(self):
        guide = (
            Path(__file__).resolve().parents[1] / "docs" / "multi-framework-review.md"
        ).read_text(encoding="utf-8")
        for term in (
            "Stage 2",
            "OWASP_AGENTIC",
            "ASI01",
            "ASI10",
            "scripts/review_gate_run.py",
            "#432",
        ):
            self.assertIn(term, guide)

    def test_owasp_agentic_waiver_and_prompt(self) -> None:
        reason = "scope: documentation edits because no agentic tool execution changed"
        report = "FRAMEWORKS_COVERED: CIA, OWASP_AGENTIC N/A: " + reason
        self.assertFalse(
            validate_framework_coverage(report, ["CIA", "OWASP_AGENTIC"]).ok
        )
        self.assertTrue(
            validate_framework_coverage(
                report,
                ["CIA", "OWASP_AGENTIC"],
                approved_waivers=("OWASP_AGENTIC",),
            ).ok
        )
        prompt = format_framework_prompt(["mcp/internal_secret_server.py"])
        self.assertNotIn("internal_secret", prompt)
        self.assertIn("OWASP_AGENTIC", prompt)
        self.assertIn("ASI(?:0[1-9]|10)", prompt)

    def test_format_framework_prompt_never_leaks_paths(self) -> None:
        prompt = format_framework_prompt(["secret/internal_auth.py"])
        self.assertNotIn("internal_auth", prompt)
        self.assertIn("FRAMEWORKS:", prompt)
        self.assertIn("CIA", prompt)
        self.assertIn("STRIDE", prompt)
