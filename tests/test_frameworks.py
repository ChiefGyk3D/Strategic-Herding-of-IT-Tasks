# SPDX-License-Identifier: Apache-2.0
"""Tests for portable multi-framework classification and receipt validation (SHIT #370)."""

from __future__ import annotations

import pytest
from shit.frameworks import (
    FRAMEWORKS,
    FrameworkError,
    format_framework_prompt,
    required_frameworks,
    validate_framework_coverage,
)


def test_cia_is_always_mandatory() -> None:
    assert required_frameworks(["README.md"]) == ("CIA",)
    with pytest.raises(FrameworkError, match="CIA is mandatory"):
        required_frameworks(["README.md"], enabled=["STRIDE"])
    assert not validate_framework_coverage(
        "FRAMEWORKS_COVERED: CIA N/A: no security impact here", ["CIA"]
    ).ok


def test_deterministic_surface_classification() -> None:
    assert {"CIA", "STRIDE", "MITRE_ATTACK"} <= set(
        required_frameworks(["shit/frameworks.py"])
    )
    assert {"CIA", "STRIDE", "MITRE_ATTACK"} <= set(
        required_frameworks(["shit/rbac.py"])
    )
    assert {"CIA", "MITRE_ATTACK", "OWASP_CICD"} <= set(
        required_frameworks([".gitlab-ci.yml"])
    )
    assert {"CIA", "MITRE_ATLAS", "OWASP_LLM"} <= set(
        required_frameworks(["shit/pool_balance.py"])
    )
    assert {"CIA", "STRIDE", "OWASP_WEB_API"} <= set(
        required_frameworks(["web/routes.py"])
    )


def test_configurable_extra_rules_and_enabled_allowlist() -> None:
    extra = {"OWASP_WEB_API": ["billing/checkout"]}
    assert "OWASP_WEB_API" in required_frameworks(
        ["billing/checkout.py"], extra_rules=extra
    )
    assert required_frameworks(
        ["billing/checkout.py"], enabled=["CIA", "STRIDE"], extra_rules=extra
    ) == ("CIA",)
    with pytest.raises(FrameworkError, match="Unknown framework"):
        required_frameworks(["a.py"], extra_rules={"NOPE": ["a"]})


def test_path_traversal_and_control_chars_rejected() -> None:
    for bad in ("../secret.py", "/etc/passwd", "a\x00b.py", "a\nb.py"):
        with pytest.raises(FrameworkError):
            required_frameworks([bad])


def test_blockquote_html_and_non_table_findings() -> None:
    # Lazy blockquote continuation cannot supply coverage.
    assert not validate_framework_coverage(
        "> Quote\nFRAMEWORKS_COVERED: CIA\nNo findings.", ["CIA"]
    ).ok
    # Empty quote line resets blockquote so top-level finding is still validated.
    assert not validate_framework_coverage(
        "FRAMEWORKS_COVERED: CIA\n>\nHigh: untagged finding", ["CIA"]
    ).ok
    # HTML blockquote cannot supply coverage.
    assert not validate_framework_coverage(
        "<blockquote>FRAMEWORKS_COVERED: CIA</blockquote>", ["CIA"]
    ).ok
    # Non-table bullet / emphasis findings require CIA tag.
    for line in (
        "- High: RCE",
        "+ __High__ RCE",
        "* Critical: bypass",
        "1. **High** bypass",
    ):
        assert not validate_framework_coverage(
            "FRAMEWORKS_COVERED: CIA\n" + line, ["CIA"]
        ).ok


def test_substantive_waivers_and_canonical_ids() -> None:
    for bad_waiver in (
        "FRAMEWORKS_COVERED: CIA, STRIDE N/A: x",
        "FRAMEWORKS_COVERED: CIA, STRIDE N/A: not applicable",
        "FRAMEWORKS_COVERED: CIA, STRIDE N/A: no reason given",
    ):
        assert not validate_framework_coverage(bad_waiver, ["CIA", "STRIDE"]).ok
    assert validate_framework_coverage(
        "FRAMEWORKS_COVERED: CIA, STRIDE N/A: documentation typos only",
        ["CIA", "STRIDE"],
    ).ok
    # Canonical IDs pass; malformed/out-of-range IDs fail.
    good = (
        "FRAMEWORKS_COVERED: "
        + ", ".join(FRAMEWORKS)
        + "\nHigh | Integrity | STRIDE-T | T1195.002 | AML.T0010 | LLM01 | A01 | CICD-SEC-4"
    )
    assert validate_framework_coverage(good, FRAMEWORKS).ok
    for bad_id in ("T0000", "AML.T9999.999", "LLM99", "CICD-SEC-99"):
        bad = f"FRAMEWORKS_COVERED: CIA, MITRE_ATTACK\nHigh | Integrity | {bad_id}"
        assert not validate_framework_coverage(bad, ["CIA", "MITRE_ATTACK"]).ok


def test_format_framework_prompt_never_leaks_paths() -> None:
    prompt = format_framework_prompt(["secret/internal_auth.py"])
    assert "internal_auth" not in prompt
    assert "FRAMEWORKS:" in prompt
    assert "CIA" in prompt
    assert "STRIDE" in prompt
