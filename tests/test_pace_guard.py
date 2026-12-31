import io
import json
import unittest

import _bootstrap  # noqa: F401
from test_config import GOOD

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

    from shit import project
    from shit.errors import ShitError

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    p = project.Project.init(str(tmp_path))
    (tmp_path / ".shit" / "link").symlink_to(tmp_path, target_is_directory=True)
    try:
        with unittest.TestCase().assertRaises(ShitError):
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
    cfg["min_elapsed_percent"] = 0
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


def test_config_rejects_huge_threshold_and_matching_paths():
    from shit import config
    from shit.errors import ContractError

    for settings in (
        "shift_threshold = " + "9" * 400,
        'pace_file = ".shit/./pace-guard.jsonl"',
    ):
        with unittest.TestCase().assertRaises(ContractError):
            config.parse(GOOD + "\n[pace_guard]\n" + settings)


def _pace(tmp_path, monkeypatch, used, elapsed, **overrides):
    import subprocess

    from shit import project

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    p = project.Project.init(str(tmp_path))
    cfg = pace_guard.defaults()
    cfg["pace_file"] = ".shit/pace.json"
    cfg.update(overrides)
    monkeypatch.setattr(pace_guard.time, "time", lambda: 10000)
    (tmp_path / ".shit" / "pace.json").write_text(
        json.dumps(
            {"used_percent": used, "elapsed_percent": elapsed, "updated_at": 10000}
        )
    )
    try:
        return pace_guard.read_pace(p, cfg)
    finally:
        p.close()


def test_damping_post_reset_small_elapsed(tmp_path, monkeypatch):
    pace = _pace(tmp_path, monkeypatch, 9, 9)
    assert pace is not None and pace < 1.0


def test_damping_zero_elapsed_with_floor(tmp_path, monkeypatch):
    assert _pace(tmp_path, monkeypatch, 0, 0) == 0.0


def test_damping_zero_elapsed_used_positive_is_damped(tmp_path, monkeypatch):
    pace = _pace(tmp_path, monkeypatch, 5, 0)
    assert pace is not None and pace < 1.0


def test_damping_day_one_runaway_still_flags(tmp_path, monkeypatch):
    pace = _pace(tmp_path, monkeypatch, 15, 1)
    assert pace is not None and pace >= 1.0


def test_damping_disabled_restores_raw_ratio(tmp_path, monkeypatch):
    assert _pace(tmp_path, monkeypatch, 9, 9, min_elapsed_percent=0) == 1.0
    assert _pace(tmp_path, monkeypatch, 2, 1, min_elapsed_percent=0) == 2.0
    assert _pace(tmp_path, monkeypatch, 1, 0, min_elapsed_percent=0) is None
    assert _pace(tmp_path, monkeypatch, 0, 0, min_elapsed_percent=0) is None


def test_min_used_percent(tmp_path, monkeypatch):
    assert _pace(tmp_path, monkeypatch, 3, 1, min_used_percent=5) == 0.0
    pace = _pace(tmp_path, monkeypatch, 15, 1, min_used_percent=5)
    assert pace is not None and pace >= 1.0
    # Zero elapsed with raw-ratio mode must return None even when used < min_used_percent.
    assert (
        _pace(tmp_path, monkeypatch, 1, 0, min_elapsed_percent=0, min_used_percent=2)
        is None
    )


def test_negative_elapsed_unknown(tmp_path, monkeypatch):
    assert _pace(tmp_path, monkeypatch, 1, -1) is None


def test_elapsed_over_100_unknown(tmp_path, monkeypatch):
    assert _pace(tmp_path, monkeypatch, 100, 101) is None


def test_used_over_100_unknown(tmp_path, monkeypatch):
    assert _pace(tmp_path, monkeypatch, 100.1, 50) is None
    assert _pace(tmp_path, monkeypatch, 1000, 50) is None
    assert _pace(tmp_path, monkeypatch, 100, 50) == 2.0


def test_config_validates_damping_bounds():
    from shit import config
    from shit.errors import ContractError

    for key in ("min_elapsed_percent", "min_used_percent"):
        for bad in ("-1", "100.5", "nan", "inf", '"x"', "true"):
            with unittest.TestCase().assertRaises(ContractError):
                config.parse(GOOD + f"\n[pace_guard]\n{key} = {bad}\n")
        with unittest.TestCase().assertRaises(ContractError):
            config.parse(GOOD + f"\n[pace_guard]\n{key} = {10**400}\n")
        for ok in ("0", "0.0", "14.3", "100"):
            out = config.parse(GOOD + f"\n[pace_guard]\n{key} = {ok}\n")
            assert out["pace_guard"][key] == float(ok)
    out = config.parse(GOOD)
    assert out["pace_guard"]["min_elapsed_percent"] == 14.2857
    assert out["pace_guard"]["min_used_percent"] == 0.0


def test_main_end_to_end(tmp_path, monkeypatch, capsys):
    import subprocess
    import time

    from shit import project

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    project.Project.init(str(tmp_path)).close()
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".shit" / "pace.json").write_text(
        json.dumps({"used_percent": 2, "elapsed_percent": 1, "updated_at": time.time()})
    )
    config_path = tmp_path / "config.toml"
    log = tmp_path / ".shit" / "pace-guard.jsonl"

    def run(task_class):
        monkeypatch.setattr(
            pace_guard.sys,
            "stdin",
            io.TextIOWrapper(
                io.BytesIO(json.dumps({"task_class": task_class}).encode())
            ),
        )
        assert pace_guard.main([]) == 0
        return capsys.readouterr().out

    config_path.write_text(GOOD + "\n[pace_guard]\nenabled = false\n")
    assert run("internal-text") == ""
    assert not log.exists()
    config_path.write_text(
        GOOD
        + '\n[pace_guard]\nenabled = true\npace_file = ".shit/pace.json"\nmin_elapsed_percent = 0\nlog_max_bytes = 1048576\n'
    )
    assert pace_guard.WARNING in run("internal-text")
    assert run("security-review") == ""
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert [(r["mode"], r["class"], r["warned"]) for r in rows] == [
        ("lean", "internal-text", True),
        ("lean", "security-review", False),
    ]
    config_path.write_text(GOOD + '\n[pace_guard]\nenabled = "bad"\n')
    assert run("internal-text") == ""
    assert len(log.read_text().splitlines()) == 2


def test_logging_cap_and_permissions_do_not_suppress_advice(
    tmp_path, monkeypatch, capsys
):
    import subprocess
    import time

    from shit import project

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    project.Project.init(str(tmp_path)).close()
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".shit" / "pace.json").write_text(
        json.dumps({"used_percent": 2, "elapsed_percent": 1, "updated_at": time.time()})
    )
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        GOOD
        + '\n[pace_guard]\nenabled = true\npace_file = ".shit/pace.json"\nmin_elapsed_percent = 0\nlog_max_bytes = 1\n'
    )
    log = tmp_path / ".shit" / "pace-guard.jsonl"

    def run():
        monkeypatch.setattr(
            pace_guard.sys,
            "stdin",
            io.TextIOWrapper(io.BytesIO(b'{"task_class":"internal-text"}')),
        )
        assert pace_guard.main([]) == 0
        assert pace_guard.WARNING in capsys.readouterr().out

    run()
    assert log.read_bytes() == b""
    config_path.write_text(
        config_path.read_text().replace("log_max_bytes = 1", "log_max_bytes = 1048576")
    )
    log.chmod(0o644)
    run()
    assert log.read_bytes() == b""
