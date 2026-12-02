import io
import json

import _bootstrap  # noqa: F401

from shit import pace_guard


def test_modes_and_protected_classes():
    cfg = pace_guard.defaults()
    for pace in (2.0, 3.0):
        assert pace_guard.decision(cfg, pace, "implementer-well-specified")[1]
    for pace in (0.1, None):
        assert not pace_guard.decision(cfg, pace, "implementer-well-specified")[1]
    for name in ("security-review", "design-and-judgment", None):
        assert not pace_guard.decision(cfg, 3.0, name)[1]


def test_errors_and_oversize_allow(monkeypatch):
    monkeypatch.setattr(
        pace_guard.sys, "stdin", io.TextIOWrapper(io.BytesIO(b"x" * 70000))
    )
    assert pace_guard.main([]) == 0


def test_log_has_no_brief(tmp_path):
    import subprocess

    from shit import project

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    p = project.Project.init(str(tmp_path))
    try:
        pace_guard.log_decision(
            p, ".shit/pace.jsonl", "lean", "review-non-security", True
        )
    finally:
        p.close()
    path = tmp_path / ".shit" / "pace.jsonl"
    row = json.loads(path.read_text())
    assert set(row) == {"timestamp", "mode", "class", "warned"}
    assert path.stat().st_mode & 0o777 == 0o600


def test_symlinked_state_directory_refused(tmp_path):
    import subprocess

    import pytest

    from shit import project
    from shit.errors import ShitError

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    p = project.Project.init(str(tmp_path))
    (tmp_path / ".shit" / "link").symlink_to(tmp_path, target_is_directory=True)
    try:
        with pytest.raises(ShitError):
            pace_guard.log_decision(p, ".shit/link/log", "lean", None, False)
        assert not (tmp_path / "log").exists()
    finally:
        p.close()


def test_file_inputs(tmp_path, monkeypatch):
    import subprocess

    from shit import project

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    p = project.Project.init(str(tmp_path))
    cfg = pace_guard.defaults()
    cfg["pace_file"] = ".shit/pace.json"
    path = tmp_path / ".shit" / "pace.json"
    monkeypatch.setattr(pace_guard.time, "time", lambda: 10000)
    try:

        def check_unknown():
            assert pace_guard.decision(
                cfg, pace_guard.read_pace(p, cfg), "internal-text"
            ) == ("unknown", False)

        check_unknown()
        for content in (
            '{"used_percent": 1, "elapsed_percent": 1, "updated_at": 8199}',
            "x" * 1025,
            "{bad",
            '{"used_percent": 1, "used_percent": 2, "elapsed_percent": 1, "updated_at": 10000}',
            '{"used_percent": NaN, "elapsed_percent": 1, "updated_at": 10000}',
        ):
            path.write_text(content)
            check_unknown()
        path.unlink()
        path.symlink_to(tmp_path / "elsewhere")
        check_unknown()
        path.unlink()
        for value, mode in (
            (0.5, "normal"),
            (1, "shift"),
            (2, "lean"),
            (3, "hard"),
            (4, "lockdown"),
        ):
            path.write_text(
                json.dumps(
                    {"used_percent": value, "elapsed_percent": 1, "updated_at": 10000}
                )
            )
            assert pace_guard.decision(
                cfg, pace_guard.read_pace(p, cfg), "internal-text"
            ) == (mode, mode != "normal")
    finally:
        p.close()
