# SPDX-License-Identifier: Apache-2.0
"""Validate the Tier-2 Podman OWASP Threat Dragon v2 threat model and companion docs (#408)."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import tempfile
import unittest
from itertools import pairwise
from pathlib import Path
from typing import Any

import _bootstrap  # noqa: F401

from shit import privacy
from shit.errors import INPUT_LIMIT, ShitError
from shit.records import parse_value

ROOT = Path(__file__).resolve().parent.parent
MODEL = ROOT / "docs" / "threat-models" / "podman-worker-isolation.json"
THREAT_DOC = ROOT / "docs" / "podman-threat-model.md"
ARCH_DOC = ROOT / "docs" / "podman-stage2-architecture.md"
ISOLATION_DOC = ROOT / "docs" / "podman-isolation.md"
SIDEBAR_DOC = ROOT / "docs" / "_sidebar.md"
HOME_DOC = ROOT / "docs" / "home.md"
README_DOC = ROOT / "README.md"
TERMS_FILE = Path(__file__).resolve().parent / "privacy-terms.txt"

MAX_MODEL_BYTES = 1024 * 1024
MAX_MODEL_DEPTH = 32
EXPECTED_THREAT_NUMBERS = tuple(range(1, 15))
EXPECTED_THREAT_IDS = frozenset(f"t-p{n:02d}" for n in EXPECTED_THREAT_NUMBERS)

VALID_STATUSES = frozenset({"Open", "Mitigated", "NotApplicable"})
VALID_SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})
VALID_STRIDE_TYPES = frozenset(
    {
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information disclosure",
        "Denial of service",
        "Elevation of privilege",
    }
)
SHAPE_TO_TM_TYPE: dict[str, str] = {
    "trust-boundary-box": "tm.BoundaryBox",
    "actor": "tm.Actor",
    "process": "tm.Process",
    "store": "tm.Store",
    "flow": "tm.Flow",
}
REQUIRED_TOPICS = ("prompt injection", "data leakage", "tool abuse")
REQUIRED_COMPONENTS = (
    "External Host Worker Launcher",
    "Host Auth and Egress Proxy",
    "Rootless Podman Worker Container",
    "Bind-Mounted Git Worktree",
    "Configurable System Policy Store",
    "Audit Chain Append-Only Ledger",
    "Configured Model APIs and Remote Services",
)
ATTACK_RE = re.compile(r"\bATT&CK:\s*T\d{4}(?:\.\d{3})?(?:,\s*T\d{4}(?:\.\d{3})?)*\b")
ATLAS_RE = re.compile(
    r"\bATLAS:\s*AML\.T\d{4}(?:\.\d{3})?(?:,\s*AML\.T\d{4}(?:\.\d{3})?)*\b"
)
CIA_RE = re.compile(
    r"\bCIA:\s*(?:Confidentiality|Integrity|Availability)(?:,\s*(?:Confidentiality|Integrity|Availability))*\b"
)
NODE_SHAPES = ("actor", "process", "store")
PORTABILITY_FORBIDDEN_ALL = (
    "/etc/safo",
    "~/.config/safo",
    "safo-codex-run",
    "safo-agy-run",
    "safo-claude-run",
    "safo-audit-chain",
    "safo-pool-guard",
    "bladerunner",
)
PORTABILITY_FORBIDDEN_PODMAN_DOCS = (*PORTABILITY_FORBIDDEN_ALL, "chiefgyk3d")


def _check_finite(value: object) -> None:
    if isinstance(value, dict):
        for child in value.values():
            _check_finite(child)
    elif isinstance(value, list):
        for child in value:
            _check_finite(child)
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("nonfinite number in threat model JSON")


def _read_bounded_bytes(path: Path, limit: int = MAX_MODEL_BYTES) -> bytes:
    """Walk every ancestor component with O_NOFOLLOW and read at most limit + 1 raw bytes from a regular file."""
    if (
        not hasattr(os, "O_NOFOLLOW")
        or not hasattr(os, "O_NONBLOCK")
        or not hasattr(os, "O_DIRECTORY")
    ):
        raise OSError(
            "bounded file read requires POSIX O_DIRECTORY, O_NOFOLLOW, and O_NONBLOCK"
        )
    if ".." in path.parts or "\0" in str(path):
        raise ValueError("threat model path must not contain traversal or NUL bytes")
    abs_path = path.absolute()
    if len(abs_path.parts) < 2:
        raise ValueError("threat model path must name a file")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_fd = os.open(abs_path.anchor, dir_flags)
    try:
        for part in abs_path.parts[1:-1]:
            child_fd = os.open(part, dir_flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child_fd
        leaf_name = abs_path.parts[-1]
        entry = os.stat(leaf_name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(entry.st_mode):
            raise ValueError("threat model path must be a regular file")
        file_fd = os.open(
            leaf_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd
        )
    finally:
        os.close(parent_fd)
    try:
        handle = os.fdopen(file_fd, "rb")
    except BaseException:
        os.close(file_fd)
        raise
    with handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (
            entry.st_dev,
            entry.st_ino,
        ):
            raise ValueError("threat model path must be an unchanged regular file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ShitError(INPUT_LIMIT)
    return data


def load_model(text: str | None = None, *, path: Path = MODEL) -> dict[str, Any]:
    if text is None:
        raw_bytes = _read_bounded_bytes(path, MAX_MODEL_BYTES)
    else:
        if len(text) > MAX_MODEL_BYTES:
            raise ShitError(INPUT_LIMIT)
        raw_bytes = text.encode("utf-8")
    loaded = parse_value(raw_bytes, MAX_MODEL_BYTES, MAX_MODEL_DEPTH)
    if not isinstance(loaded, dict):
        raise TypeError("Threat Dragon model root must be a JSON object")
    _check_finite(loaded)
    return loaded


def cells_of(model: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        cell for diagram in model["detail"]["diagrams"] for cell in diagram["cells"]
    ]


def threats_of(model: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        threat
        for cell in cells_of(model)
        for threat in (cell.get("data", {}).get("threats") or [])
    ]


def validate_schema(model: dict[str, Any]) -> list[str]:
    """Validate OWASP Threat Dragon v2 structure, STRIDE/CIA/ATT&CK/ATLAS metadata, and flow integrity."""
    problems: list[str] = []
    if not isinstance(model, dict):
        return ["model root is not an object"]
    version = model.get("version")
    if not isinstance(version, str) or not version.startswith("2."):
        problems.append(f"version must start with '2.', got {version!r}")
    summary = model.get("summary")
    if not isinstance(summary, dict):
        problems.append("missing summary object")
    else:
        for field in ("title", "owner", "description"):
            if not isinstance(summary.get(field), str) or not summary[field].strip():
                problems.append(f"summary.{field} is missing or empty")
    detail = model.get("detail")
    if not isinstance(detail, dict):
        return [*problems, "missing detail object"]
    diagrams = detail.get("diagrams")
    if not isinstance(diagrams, list) or not diagrams:
        return [*problems, "detail.diagrams is missing or empty"]
    if type(detail.get("diagramTop")) is not int or detail["diagramTop"] < len(
        diagrams
    ):
        problems.append("detail.diagramTop is missing or below diagram count")

    all_ids: set[str] = set()
    threat_ids: set[str] = set()
    threat_numbers: list[int] = []
    boundaries = 0
    flows = 0
    component_names: set[str] = set()
    all_threats: list[dict[str, Any]] = []

    for diagram in diagrams:
        if not isinstance(diagram, dict):
            problems.append("diagram entry is not an object")
            continue
        if diagram.get("diagramType") != "STRIDE":
            problems.append(
                f"diagram {diagram.get('title')!r} must have diagramType 'STRIDE'"
            )
        if not isinstance(diagram.get("title"), str) or not diagram["title"].strip():
            problems.append("diagram missing title")
        if type(diagram.get("id")) is not int:
            problems.append("diagram missing integer id")
        thumb = diagram.get("thumbnail")
        if not isinstance(thumb, str) or not thumb.strip():
            problems.append(
                f"diagram {diagram.get('title')!r} missing required thumbnail"
            )
        diag_version = diagram.get("version")
        if not isinstance(diag_version, str) or not diag_version.startswith("2."):
            problems.append(
                f"diagram {diagram.get('title')!r} version must start with '2.', got {diag_version!r}"
            )
        cells = diagram.get("cells")
        if not isinstance(cells, list) or not cells:
            problems.append("diagram has no cells")
            continue
        diagram_cell_ids = {
            c["id"]
            for c in cells
            if isinstance(c, dict) and isinstance(c.get("id"), str)
        }
        for cell in cells:
            if not isinstance(cell, dict):
                problems.append("cell is not an object")
                continue
            cid = cell.get("id")
            if not isinstance(cid, str) or not cid:
                problems.append("cell missing string id")
                continue
            if cid in all_ids:
                problems.append(f"duplicate id {cid!r}")
            all_ids.add(cid)
            shape = cell.get("shape")
            if shape not in SHAPE_TO_TM_TYPE:
                problems.append(f"cell {cid!r} has unsupported shape {shape!r}")
                continue
            data = cell.get("data")
            if not isinstance(data, dict):
                problems.append(f"cell {cid!r} missing data object")
                continue
            expected_tm_type = SHAPE_TO_TM_TYPE[shape]
            if data.get("type") != expected_tm_type:
                problems.append(
                    f"cell {cid!r} data.type must be {expected_tm_type!r}, got {data.get('type')!r}"
                )
            name = data.get("name")
            if not isinstance(name, str) or not name.strip():
                problems.append(f"cell {cid!r} missing data.name")
            else:
                component_names.add(name)
            if shape == "trust-boundary-box":
                boundaries += 1
            if shape == "flow":
                flows += 1
                for end in ("source", "target"):
                    ref = cell.get(end)
                    target = ref.get("cell") if isinstance(ref, dict) else None
                    if not isinstance(target, str) or target not in diagram_cell_ids:
                        problems.append(
                            f"flow {cid!r} {end} {target!r} is not a valid cell"
                        )
            cell_threats = data.get("threats")
            if not isinstance(cell_threats, list):
                problems.append(f"cell {cid!r} data.threats must be a list")
                continue
            has_open = any(
                isinstance(t, dict) and t.get("status") == "Open" for t in cell_threats
            )
            if data.get("hasOpenThreats") is not has_open:
                problems.append(
                    f"cell {cid!r} hasOpenThreats does not match open threat state"
                )
            for threat in cell_threats:
                if not isinstance(threat, dict):
                    problems.append(f"cell {cid!r} contains non-object threat")
                    continue
                all_threats.append(threat)
                tid = threat.get("id")
                if not isinstance(tid, str) or not tid:
                    problems.append(f"cell {cid!r} threat missing string id")
                elif tid in all_ids:
                    problems.append(f"duplicate id {tid!r}")
                else:
                    all_ids.add(tid)
                    threat_ids.add(tid)
                num = threat.get("number")
                if type(num) is not int or num < 1:
                    problems.append(f"threat {tid!r} missing positive integer number")
                else:
                    threat_numbers.append(num)
                    expected_tid = f"t-p{num:02d}"
                    if isinstance(tid, str) and tid != expected_tid:
                        problems.append(
                            f"threat {tid!r} id does not match number {num} (expected {expected_tid!r})"
                        )
                    title = threat.get("title")
                    expected_prefix = f"P{num:02d}: "
                    if isinstance(title, str) and not title.startswith(expected_prefix):
                        problems.append(
                            f"threat {tid!r} title must start with {expected_prefix!r}"
                        )
                for field in ("title", "description", "mitigation"):
                    val = threat.get(field)
                    if not isinstance(val, str) or not val.strip():
                        problems.append(f"threat {tid!r} missing or empty {field}")
                if threat.get("status") not in VALID_STATUSES:
                    problems.append(
                        f"threat {tid!r} has invalid status {threat.get('status')!r}"
                    )
                if threat.get("severity") not in VALID_SEVERITIES:
                    problems.append(
                        f"threat {tid!r} has invalid severity {threat.get('severity')!r}"
                    )
                if threat.get("type") not in VALID_STRIDE_TYPES:
                    problems.append(
                        f"threat {tid!r} has invalid STRIDE type {threat.get('type')!r}"
                    )
                if threat.get("modelType") != "STRIDE":
                    problems.append(f"threat {tid!r} modelType must be 'STRIDE'")
                desc = str(threat.get("description", ""))
                mit = str(threat.get("mitigation", ""))
                if not CIA_RE.search(desc):
                    problems.append(f"threat {tid!r} missing CIA triad mapping")
                if not ATTACK_RE.search(desc):
                    problems.append(f"threat {tid!r} missing MITRE ATT&CK technique ID")
                if not ATLAS_RE.search(desc):
                    problems.append(f"threat {tid!r} missing MITRE ATLAS technique ID")
                if "Verification:" not in mit:
                    problems.append(
                        f"threat {tid!r} missing verification hook in mitigation"
                    )

    if boundaries < 2:
        problems.append("model must define at least two trust boundaries")
    if flows < 1:
        problems.append("model has no data flows")
    if len(all_threats) != len(EXPECTED_THREAT_NUMBERS):
        problems.append(
            f"model must define exactly {len(EXPECTED_THREAT_NUMBERS)} threats"
        )
    if len(threat_numbers) != len(set(threat_numbers)):
        problems.append("threat numbers are not unique")
    if tuple(sorted(threat_numbers)) != EXPECTED_THREAT_NUMBERS:
        problems.append(
            f"threat numbers must cover P01-P14 exactly, got {sorted(threat_numbers)!r}"
        )
    if threat_ids != EXPECTED_THREAT_IDS:
        missing_ids = sorted(EXPECTED_THREAT_IDS - threat_ids)
        extra_ids = sorted(threat_ids - EXPECTED_THREAT_IDS)
        problems.append(
            f"threat IDs must match P01-P14 exactly (missing={missing_ids!r}, extra={extra_ids!r})"
        )
    threat_top = detail.get("threatTop")
    if type(threat_top) is not int or (
        threat_numbers and threat_top < max(threat_numbers)
    ):
        problems.append("detail.threatTop is missing or below max threat number")

    for required in REQUIRED_COMPONENTS:
        if required not in component_names:
            problems.append(f"missing required component {required!r}")

    corpus = " ".join(
        f"{t.get('title', '')} {t.get('type', '')} {t.get('description', '')} {t.get('mitigation', '')}".lower()
        for t in all_threats
    )
    for topic in REQUIRED_TOPICS:
        if topic not in corpus:
            problems.append(f"required topic {topic!r} not covered")

    covered_stride = {t.get("type") for t in all_threats}
    missing_stride = sorted(VALID_STRIDE_TYPES - covered_stride)
    if missing_stride:
        problems.append(f"missing STRIDE categories: {missing_stride}")

    return problems


def _box(cell: dict[str, Any]) -> tuple[float, float, float, float]:
    x, y = cell["position"]["x"], cell["position"]["y"]
    return (x, y, x + cell["size"]["width"], y + cell["size"]["height"])


def _anchor(cell: dict[str, Any], end: dict[str, Any]) -> tuple[float, float]:
    x0, y0, x1, y1 = _box(cell)
    args = end.get("anchor", {}).get("args", {})
    return ((x0 + x1) / 2 + args.get("dx", 0), (y0 + y1) / 2 + args.get("dy", 0))


def _overlap(
    a: tuple[float, float, float, float], b: tuple[float, float, float, float]
) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def layout_problems(model: dict[str, Any], margin: int = 20) -> list[str]:
    """Every node in every diagram sits inside one boundary with margin, nothing overlaps, flows are orthogonal and clear of nodes."""
    diagrams = model["detail"]["diagrams"]
    if not diagrams:
        return ["no diagrams collected"]
    problems: list[str] = []
    for diag_idx, diagram in enumerate(diagrams):
        prefix = f"diagram[{diag_idx}]"
        cells = diagram["cells"]
        by_id = {c["id"]: c for c in cells}
        nodes = [c for c in cells if c["shape"] in NODE_SHAPES]
        boundaries = [c for c in cells if c["shape"] == "trust-boundary-box"]
        if not nodes or not boundaries:
            problems.append(f"{prefix}: no nodes or no boundaries collected")
            continue
        for node in nodes:
            nb = _box(node)
            touched = [b["id"] for b in boundaries if _overlap(nb, _box(b))]
            inside = [
                b["id"]
                for b in boundaries
                if _box(b)[0] + margin <= nb[0]
                and _box(b)[1] + margin <= nb[1]
                and nb[2] <= _box(b)[2] - margin
                and nb[3] <= _box(b)[3] - margin
            ]
            if len(touched) != 1:
                problems.append(f"{prefix}: {node['id']} touches boundaries {touched}")
            elif touched != inside:
                problems.append(
                    f"{prefix}: {node['id']} is not inside {touched} with margin {margin}"
                )
        for idx, left in enumerate(nodes):
            for right in nodes[idx + 1 :]:
                if _overlap(_box(left), _box(right)):
                    problems.append(f"{prefix}: {left['id']} overlaps {right['id']}")
        for idx, left in enumerate(boundaries):
            for right in boundaries[idx + 1 :]:
                if _overlap(_box(left), _box(right)):
                    problems.append(
                        f"{prefix}: boundary {left['id']} overlaps {right['id']}"
                    )
        for flow in (c for c in cells if c["shape"] == "flow"):
            src, dst = by_id[flow["source"]["cell"]], by_id[flow["target"]["cell"]]
            pts = (
                [_anchor(src, flow["source"])]
                + [(v["x"], v["y"]) for v in flow.get("vertices", [])]
                + [_anchor(dst, flow["target"])]
            )
            for p, q in pairwise(pts):
                if p[0] != q[0] and p[1] != q[1]:
                    problems.append(f"{prefix}: {flow['id']} has slanted leg {p}->{q}")
                seg = (
                    min(p[0], q[0]),
                    min(p[1], q[1]),
                    max(p[0], q[0]),
                    max(p[1], q[1]),
                )
                for node in nodes:
                    if node["id"] in (src["id"], dst["id"]):
                        continue
                    nx0, ny0, nx1, ny1 = _box(node)
                    if seg[0] < nx1 and nx0 < seg[2] and seg[1] < ny1 and ny0 < seg[3]:
                        problems.append(
                            f"{prefix}: {flow['id']} passes through {node['id']}"
                        )
    return problems


def content_privacy_hits(text: str, extra_terms: list[str]) -> list[str]:
    """Check text against shit.privacy generic content rules and configured deny terms."""
    hits: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        cleaned = privacy._clean(line)
        for rule_name, pattern in privacy.CONTENT_RULES:
            if pattern.search(cleaned):
                hits.append(f"line {lineno}: {rule_name}")
        folded = privacy._fold(line)
        for idx, term in enumerate(extra_terms, 1):
            if term in folded:
                hits.append(f"line {lineno}: deny-term {idx}")
    return hits


def _load_privacy_terms() -> list[str]:
    terms: list[str] = []
    if TERMS_FILE.is_file():
        for line in TERMS_FILE.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                terms.append(privacy._fold(stripped))
    return terms


class PodmanThreatModelTests(unittest.TestCase):
    def test_podman_threat_model_schema_and_layout_are_valid(self) -> None:
        model = load_model()
        self.assertEqual(validate_schema(model), [])
        self.assertEqual(layout_problems(model), [])
        self.assertEqual(len(threats_of(model)), 14)

    def test_podman_threat_model_validator_bites(self) -> None:
        base = load_model()

        broken = json.loads(json.dumps(base))
        broken["version"] = "1.6.0"
        self.assertTrue(any("version" in p for p in validate_schema(broken)))

        broken = json.loads(json.dumps(base))
        threats_of(broken)[0]["type"] = "InvalidStride"
        self.assertTrue(
            any("invalid STRIDE type" in p for p in validate_schema(broken))
        )

        broken = json.loads(json.dumps(base))
        threats_of(broken)[0]["mitigation"] = "   "
        self.assertTrue(
            any("missing or empty mitigation" in p for p in validate_schema(broken))
        )

        broken = json.loads(json.dumps(base))
        threats_of(broken)[0]["description"] = "Rank 1. CIA: Integrity. ATT&CK: T1059."
        self.assertTrue(any("MITRE ATLAS" in p for p in validate_schema(broken)))

        broken = json.loads(json.dumps(base))
        flow = next(c for c in cells_of(broken) if c["shape"] == "flow")
        flow["target"]["cell"] = "missing-cell"
        self.assertTrue(any("not a valid cell" in p for p in validate_schema(broken)))

        broken = json.loads(json.dumps(base))
        node = next(c for c in cells_of(broken) if c["id"] == "p-worker")
        node["data"]["type"] = "tm.Store"
        self.assertTrue(
            any("data.type must be 'tm.Process'" in p for p in validate_schema(broken))
        )

        broken = json.loads(json.dumps(base))
        broken["detail"]["diagrams"][0].pop("thumbnail", None)
        self.assertTrue(
            any("missing required thumbnail" in p for p in validate_schema(broken))
        )

        broken = json.loads(json.dumps(base))
        broken["detail"]["diagrams"][0]["version"] = "1.6.0"
        self.assertTrue(
            any("version must start with '2.'" in p for p in validate_schema(broken))
        )

        broken = json.loads(json.dumps(base))
        second = json.loads(json.dumps(broken["detail"]["diagrams"][0]))
        second["id"] = 1
        second["title"] = "Second Diagram"
        second_nodes = [c for c in second["cells"] if c["shape"] in NODE_SHAPES]
        second_nodes[0]["position"] = dict(second_nodes[1]["position"])
        broken["detail"]["diagrams"].append(second)
        self.assertTrue(
            any(
                p.startswith("diagram[1]:") and "overlaps" in p
                for p in layout_problems(broken)
            )
        )

        broken = json.loads(json.dumps(base))
        nodes = [c for c in cells_of(broken) if c["shape"] in NODE_SHAPES]
        nodes[0]["position"] = dict(nodes[1]["position"])
        self.assertTrue(layout_problems(broken))

        broken = json.loads(json.dumps(base))
        flow = next(c for c in cells_of(broken) if c["shape"] == "flow")
        flow["vertices"] = [{"x": 123, "y": 456}]
        self.assertTrue(any("slanted leg" in p for p in layout_problems(broken)))

        broken = json.loads(json.dumps(base))
        cell = next(
            c for c in cells_of(broken) if c.get("data", {}).get("hasOpenThreats")
        )
        cell["data"]["hasOpenThreats"] = False
        self.assertTrue(any("hasOpenThreats" in p for p in validate_schema(broken)))

        broken = json.loads(json.dumps(base))
        t02 = next(t for t in threats_of(broken) if t["id"] == "t-p02")
        t02["id"] = "t-p15"
        t02["number"] = 15
        t02["title"] = t02["title"].replace("P02:", "P15:", 1)
        broken["detail"]["threatTop"] = 15
        self.assertTrue(
            any("threat IDs must match P01-P14" in p for p in validate_schema(broken))
        )

        with self.assertRaises(ShitError):
            load_model('{"version": "1.0", "version": "2.6.2"}')
        with self.assertRaises(ShitError):
            load_model('{"version": "2.6.2", "detail": {"threatTop": NaN}}')
        with self.assertRaises(ValueError):
            load_model('{"version": "2.6.2", "detail": {"threatTop": 1e999}}')
        with self.assertRaises(TypeError):
            load_model("[]")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir).resolve()
            oversized = tmp / "oversized.json"
            oversized.write_bytes(b" " * (MAX_MODEL_BYTES + 16))
            with self.assertRaises(ShitError) as cm:
                load_model(path=oversized)
            self.assertEqual(cm.exception.code, INPUT_LIMIT)

            symlink = tmp / "link.json"
            symlink.symlink_to(MODEL)
            with self.assertRaises(ValueError):
                load_model(path=symlink)

            real_dir = tmp / "real"
            real_dir.mkdir()
            (real_dir / "model.json").write_text(
                '{"version": "2.6.2"}', encoding="utf-8"
            )
            parent_link = tmp / "parent-link"
            parent_link.symlink_to(real_dir, target_is_directory=True)
            with self.assertRaises(OSError):
                load_model(path=parent_link / "model.json")

            fifo = tmp / "pipe.json"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                load_model(path=fifo)

    def test_companion_markdown_matches_json_model_and_existing_tests(self) -> None:
        model = load_model()
        doc = THREAT_DOC.read_text(encoding="utf-8")

        json_threats = {
            t["id"].removeprefix("t-").upper(): t for t in threats_of(model)
        }
        doc_headings = re.findall(r"^### (P\d+): (.+)$", doc, re.MULTILINE)
        register_rows = re.findall(
            r"^\| (\d+) \| (P\d+) \| .*? \| (Critical|High|Medium|Low) \| .*? \| (Open|Mitigated) \| ",
            doc,
            re.MULTILINE,
        )

        self.assertEqual(sorted(rid for rid, _ in doc_headings), sorted(json_threats))
        self.assertEqual(
            sorted(rid for _, rid, _, _ in register_rows), sorted(json_threats)
        )
        self.assertEqual(
            [int(rank) for rank, _, _, _ in register_rows],
            list(range(1, len(json_threats) + 1)),
        )

        for rid, title in doc_headings:
            self.assertEqual(json_threats[rid]["title"], f"{rid}: {title}")
        for rank_str, rid, impact, status in register_rows:
            threat = json_threats[rid]
            self.assertIn(f"Rank {rank_str}.", threat["description"])
            self.assertEqual(threat["severity"], impact)
            self.assertEqual(threat["status"], status)

        # Every concrete tests/test_*.py file referenced as an existing check must exist on disk,
        # and every named test method under tests/test_podman.py must exist in that module.
        referenced_tests = set(re.findall(r"tests/(test_[a-z0-9_]+)\.py", doc))
        self.assertGreaterEqual(len(referenced_tests), 8)
        missing = [
            name
            for name in sorted(referenced_tests)
            if not (ROOT / "tests" / f"{name}.py").exists()
        ]
        self.assertEqual(missing, [])

        podman_test_src = (ROOT / "tests" / "test_podman.py").read_text(
            encoding="utf-8"
        )
        podman_methods = set(re.findall(r"def (test_[a-z0-9_]+)\(", podman_test_src))
        cited_podman_methods: set[str] = set()
        for match in re.finditer(
            r"tests/test_podman\.py`?\s*\(([^)]+)\)",
            doc + "\n" + MODEL.read_text(encoding="utf-8"),
        ):
            cited_podman_methods.update(re.findall(r"test_[a-z0-9_]+", match.group(1)))
        self.assertGreaterEqual(len(cited_podman_methods), 10)
        self.assertEqual(sorted(cited_podman_methods - podman_methods), [])

    def test_no_em_dashes_privacy_hits_or_non_portable_references(self) -> None:
        terms = _load_privacy_terms()
        podman_docs = {MODEL, THREAT_DOC, ARCH_DOC, ISOLATION_DOC}
        scoped_docs = (
            MODEL,
            THREAT_DOC,
            ARCH_DOC,
            ISOLATION_DOC,
            SIDEBAR_DOC,
            HOME_DOC,
            README_DOC,
        )
        for path in scoped_docs:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("\u2014", text, f"{path} contains an em dash")
                self.assertEqual(content_privacy_hits(text, terms), [])
                lowered = text.lower()
                forbidden_list = (
                    PORTABILITY_FORBIDDEN_PODMAN_DOCS
                    if path in podman_docs
                    else PORTABILITY_FORBIDDEN_ALL
                )
                for forbidden in forbidden_list:
                    self.assertNotIn(
                        forbidden,
                        lowered,
                        f"{path} contains non-portable reference {forbidden!r}",
                    )

    def test_privacy_helper_bites(self) -> None:
        terms = _load_privacy_terms()
        self.assertTrue(terms)
        synthetic_secret = "pass" + "word = " + "correct" + "horse99\n"
        self.assertTrue(content_privacy_hits(synthetic_secret, terms))
        self.assertTrue(content_privacy_hits(terms[0] + "\n", terms))

    def test_docs_and_wiki_links_include_stage2a_deliverables(self) -> None:
        isolation = ISOLATION_DOC.read_text(encoding="utf-8")
        sidebar = (ROOT / "docs" / "_sidebar.md").read_text(encoding="utf-8")
        home = (ROOT / "docs" / "home.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")

        self.assertIn("podman-threat-model.md", isolation)
        self.assertIn("podman-stage2-architecture.md", isolation)
        self.assertIn("threat-models/podman-worker-isolation.json", isolation)
        self.assertIn("podman-threat-model.md", sidebar)
        self.assertIn("podman-stage2-architecture.md", sidebar)
        self.assertIn("podman-threat-model.md", home)
        self.assertIn("podman-stage2-architecture.md", home)
        self.assertIn("docs/threat-models/podman-worker-isolation.json", readme)
        self.assertIn("docs/podman-threat-model.md", readme)
        self.assertIn("docs/podman-stage2-architecture.md", readme)


if __name__ == "__main__":
    unittest.main()
