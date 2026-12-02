"""Check the portable threat model, its geometry, and its evidence references."""

import ast
import copy
import json
import re
from itertools import pairwise
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "docs/threat-model/shit.threat-dragon.json"
PAGE = ROOT / "docs/threat-model-diagram.md"
NODES = {"actor", "process", "store"}


def box(cell):
    x, y = cell["position"]["x"], cell["position"]["y"]
    return x, y, x + cell["size"]["width"], y + cell["size"]["height"]


def overlaps(a, b, margin=0):
    return (
        a[0] < b[2] + margin
        and b[0] < a[2] + margin
        and a[1] < b[3] + margin
        and b[1] < a[3] + margin
    )


def layout_problems(diagram):
    cells = diagram["cells"]
    nodes = [c for c in cells if c["shape"] in NODES]
    boundaries = [c for c in cells if c["shape"] == "trust-boundary-box"]
    by_id = {c["id"]: c for c in cells}
    problems = []
    for cell in cells:
        cap = 2 if cell["shape"] == "process" else 3 if cell["shape"] == "flow" else 4
        if len(cell["data"]["name"].split()) > cap:
            problems.append("name length")
        if cell["shape"] == "process" and (
            cell["size"]["width"] < 140 or cell["size"]["height"] < 140
        ):
            problems.append("process size")
    for cell in cells:
        cap = 2 if cell["shape"] == "process" else 3 if cell["shape"] == "flow" else 4
        if len(cell["data"]["name"].split()) > cap:
            problems.append("name length")
    for node in nodes:
        x, y, right, bottom = box(node)
        homes = [
            b
            for b in boundaries
            if box(b)[0] + 40 <= x
            and box(b)[1] + 40 <= y
            and right <= box(b)[2] - 40
            and bottom <= box(b)[3] - 40
        ]
        if len(homes) != 1:
            problems.append("containment")
    for group in (nodes, boundaries):
        for i, a in enumerate(group):
            for b in group[i + 1 :]:
                if overlaps(box(a), box(b), 40):
                    problems.append("overlap or clearance")
                if group is nodes:
                    ax, ay, ar, ab = box(a)
                    bx, by, br, bb = box(b)
                    if max(bx - ar, ax - br) < 120 and max(by - ab, ay - bb) < 80:
                        problems.append("minimum node gap")
    for flow in (c for c in cells if c["shape"] == "flow"):
        labels = [flow["data"]["name"]] + [
            label["attrs"]["label"]["text"] for label in flow.get("labels", [])
        ]
        if any(not label.strip() or len(label.split()) > 3 for label in labels):
            problems.append("flow label length")
        ends = [by_id[flow[k]["cell"]] for k in ("source", "target")]

        def center(c):
            x, y, r, b = box(c)
            return ((x + r) / 2, (y + b) / 2)

        points = [
            center(ends[0]),
            *((v["x"], v["y"]) for v in flow.get("vertices", [])),
            center(ends[1]),
        ]
        # Labels are placed halfway along the routed polyline.
        segments = list(pairwise(points))
        lengths = [abs(b[0] - a[0]) + abs(b[1] - a[1]) for a, b in segments]
        for label in flow.get("labels", []):
            distance = sum(lengths) * label.get("position", 0.5)
            for (a, b), length in zip(segments, lengths):
                if distance <= length and length:
                    x = a[0] + (b[0] - a[0]) * distance / length
                    y = a[1] + (b[1] - a[1]) * distance / length
                    if any(
                        box(n)[0] <= x <= box(n)[2] and box(n)[1] <= y <= box(n)[3]
                        for n in nodes
                    ):
                        problems.append("label on node")
                    break
                distance -= length
        for a, b in segments:
            if a[0] != b[0] and a[1] != b[1]:
                problems.append("slanted flow")
                continue
            for node in nodes:
                if node in ends:
                    continue
                x, y, r, bottom = box(node)
                if (
                    min(a[0], b[0]) <= r + 40
                    and max(a[0], b[0]) >= x - 40
                    and min(a[1], b[1]) <= bottom + 40
                    and max(a[1], b[1]) >= y - 40
                ):
                    problems.append("flow clearance")
    return problems


def test_model_structure_and_layout():
    model = json.loads(MODEL.read_text(encoding="utf-8"))
    ids = set()
    threats = []
    for diagram in model["detail"]["diagrams"]:
        cells = diagram["cells"]
        cell_ids = {c["id"] for c in cells}
        assert any(c["shape"] == "trust-boundary-box" for c in cells)
        for cell in cells:
            assert cell["id"] not in ids
            ids.add(cell["id"])
            if cell["shape"] == "flow":
                assert cell["data"]["name"]
                assert (
                    cell["source"]["cell"] in cell_ids
                    and cell["target"]["cell"] in cell_ids
                )
            for threat in cell["data"].get("threats", []):
                assert threat["id"] not in ids
                ids.add(threat["id"])
                assert threat["severity"] in {"Critical", "High", "Medium", "Low"}
                assert threat["status"] in {"Open", "Mitigated", "Not Applicable"}
                assert all(threat[k] for k in ("title", "description", "mitigation"))
                threats.append(threat)
        assert not layout_problems(diagram)
    assert len(threats) == 24
    page = PAGE.read_text(encoding="utf-8")
    assert all(threat["title"] in page for threat in threats)
    assert (ROOT / "docs/_sidebar.md").read_text(encoding="utf-8").count(
        "(threat-model-diagram.md)"
    ) == 1


def test_diagram_names_are_distinct():
    diagrams = json.loads(MODEL.read_text(encoding="utf-8"))["detail"]["diagrams"]
    names = [frozenset(c["data"]["name"] for c in d["cells"]) for d in diagrams]
    assert len(names) == len(set(names))


def test_diagram_content_and_risk_ownership():
    diagrams = json.loads(MODEL.read_text(encoding="utf-8"))["detail"]["diagrams"]
    expected = [
        set(range(1, 5)),
        set(range(5, 9)),
        set(range(9, 15)),
        set(range(15, 21)),
        set(range(21, 25)),
    ]
    assert len(diagrams) == len(expected)
    for diagram, numbers in zip(diagrams, expected):
        cells = diagram["cells"]
        assert 6 <= len(cells) <= 10
        shapes = {c["shape"] for c in cells}
        assert {"process", "flow", "trust-boundary-box"} <= shapes
        assert shapes & {"actor", "store"}
        assert {
            t["number"] for c in cells for t in c["data"].get("threats", [])
        } == numbers


def test_flow_clearance_guard_rejects_crossing_unrelated_node():
    diagram = json.loads(MODEL.read_text(encoding="utf-8"))["detail"]["diagrams"][0]
    bad = copy.deepcopy(diagram)
    flow = next(c for c in bad["cells"] if c["shape"] == "flow")
    ends = {flow["source"]["cell"], flow["target"]["cell"]}
    nodes = [c for c in bad["cells"] if c["shape"] in NODES]
    source = next(n for n in nodes if n["id"] == flow["source"]["cell"])
    target = next(n for n in nodes if n["id"] == flow["target"]["cell"])
    unrelated = next(n for n in nodes if n["id"] not in ends)

    def center(node):
        x, y, right, bottom = box(node)
        return (x + right) / 2, (y + bottom) / 2

    sx, _ = center(source)
    tx, _ = center(target)
    ux, uy = center(unrelated)
    flow["vertices"] = [
        {"x": sx, "y": uy},
        {"x": ux, "y": uy},
        {"x": tx, "y": uy},
    ]
    assert "flow clearance" in layout_problems(bad)


def test_process_dimensions_and_names():
    diagrams = json.loads(MODEL.read_text(encoding="utf-8"))["detail"]["diagrams"]
    for diagram in diagrams:
        for cell in diagram["cells"]:
            if cell["shape"] == "process":
                assert cell["size"]["width"] >= 140 and cell["size"]["height"] >= 140
                assert len(cell["data"]["name"].split()) <= 2


def test_layout_guard_detects_bad_geometry():
    diagram = json.loads(MODEL.read_text(encoding="utf-8"))["detail"]["diagrams"][0]
    bad = copy.deepcopy(diagram)
    nodes = [c for c in bad["cells"] if c["shape"] in NODES]
    nodes[0]["position"] = dict(nodes[1]["position"])
    assert layout_problems(bad)
    bad = copy.deepcopy(diagram)
    flow = next(c for c in bad["cells"] if c["shape"] == "flow")
    flow["vertices"] = [{"x": 400, "y": 250}]
    assert "slanted flow" in layout_problems(bad)
    bad = copy.deepcopy(diagram)
    flow = next(c for c in bad["cells"] if c["shape"] == "flow")
    flow["labels"][0]["attrs"]["label"]["text"] = "one two three four five"
    assert "flow label length" in layout_problems(bad)
    bad = copy.deepcopy(diagram)
    nodes = [c for c in bad["cells"] if c["shape"] in NODES]
    nodes[1]["position"]["x"] = box(nodes[0])[2] + 119
    assert "minimum node gap" in layout_problems(bad)
    nodes[1]["position"]["y"] = box(nodes[0])[3] + 80
    bad["cells"] = [
        c
        for c in bad["cells"]
        if c["id"] != nodes[-1]["id"]
        and c.get("target", {}).get("cell") != nodes[-1]["id"]
    ]
    assert "minimum node gap" not in layout_problems(bad)


def test_verification_references_and_sections_exist():
    page = PAGE.read_text(encoding="utf-8")
    source = (ROOT / "docs/threat-model.md").read_text(encoding="utf-8")
    assert (
        "tests.test_store_check.ReportTests.test_an_unindexed_task_body_without_a_database_fails_closed"
        in source
    )
    sections = re.split(r"^### TM-\d\d: ", page, flags=re.MULTILINE)[1:]
    assert len(sections) == 24
    for section in sections:
        for label in (
            "Abuse case",
            "Prerequisites",
            "Mitigation",
            "Verification",
            "Residual risk",
            "Tracking",
        ):
            assert f"**{label}:**" in section
        verification = section.split("**Verification:**", 1)[1].split("\n\n", 1)[0]
        refs = re.findall(r"`(tests\.test_[^`]+)`", verification)
        assert refs
        for ref in refs:
            parts = ref.split(".")
            path = ROOT / "tests" / f"{parts[1]}.py"
            assert path.is_file(), ref
            tree = ast.parse(path.read_text(encoding="utf-8"))
            scope = tree.body
            for name in parts[2:]:
                node = next(
                    (n for n in scope if getattr(n, "name", None) == name), None
                )
                assert node is not None, ref
                scope = getattr(node, "body", [])
        for path in re.findall(r"`(tests/[^`]+)`", verification):
            assert (ROOT / path).is_file()
