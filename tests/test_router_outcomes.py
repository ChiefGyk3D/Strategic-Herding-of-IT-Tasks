import json
import os
import stat

import _bootstrap  # noqa: F401
import pytest

from shit.lead_advice import advise
from shit.router_telemetry import record, report

ROW = {
    "deterministic_tier": "T2_STANDARD",
    "model": "standard",
    "effort": "medium",
    "escalated": False,
    "rounds_to_clear": 1,
    "quota_pct_delta": 0.5,
}


def test_local_outcomes(tmp_path):
    path = tmp_path / "results.jsonl"
    assert report(path) == {"count": 0, "groups": []}
    record(path, ROW)
    record(path, dict(ROW, escalated=True, rounds_to_clear=3, quota_pct_delta=1))
    record(path, dict(ROW, model="alternate"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_bytes().splitlines()[0]) == ROW
    result = report(path)
    assert result["count"] == 3
    assert len(result["groups"]) == 2
    assert result["groups"][1] == {
        "deterministic_tier": "T2_STANDARD",
        "model": "standard",
        "effort": "medium",
        "count": 2,
        "escalation_rate": 0.5,
        "mean_rounds_to_clear": 2,
        "mean_quota_pct_delta": 0.75,
    }


@pytest.mark.parametrize(
    "row",
    [
        None,
        list(ROW),
        [],
        1,
        "data",
        {},
        dict(ROW, prompt="private"),
        dict(ROW, model="invalid\nname"),
        dict(ROW, deterministic_tier=[]),
        dict(ROW, effort={}),
        dict(ROW, escalated=1),
        dict(ROW, rounds_to_clear=True),
        dict(ROW, rounds_to_clear=-1),
        dict(ROW, quota_pct_delta=True),
        dict(ROW, quota_pct_delta=float("inf")),
        dict(ROW, quota_pct_delta=101),
    ],
)
def test_invalid_input_never_written(tmp_path, row):
    path = tmp_path / "results"
    with pytest.raises(ValueError):
        record(path, row)
    assert not path.exists()


@pytest.mark.parametrize(
    "bad", [b"[]\n", b"null\n", b'{"model":"x","model":"y"}\n', b'{"model"']
)
def test_bad_jsonl_never_misreported(tmp_path, bad):
    path = tmp_path / "results"
    record(path, ROW)
    with path.open("ab") as f:
        f.write(bad)
    with pytest.raises(ValueError):
        report(path)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "mode"])
def test_refuse_unsafe_outcome_file(tmp_path, kind):
    path = tmp_path / "results"
    target = tmp_path / "other"
    target.touch(mode=0o600)
    if kind == "symlink":
        path.symlink_to(target)
    elif kind == "hardlink":
        path.hardlink_to(target)
    elif kind == "fifo":
        os.mkfifo(path, mode=0o600)
    else:
        path.touch()
        path.chmod(0o644)
    for function, args in ((report, (path,)), (record, (path, ROW))):
        with pytest.raises((ValueError, OSError)):
            function(*args)
    assert not target.read_bytes()


def _advice(tmp_path, event, **kwargs):
    options = {"pace": 0.5, "session": "private-session", "task_class": "lead"}
    cfg = {"lead_model": "complex", "pace_cap": 1, "activity_path": tmp_path / "log"}
    return advise(cfg, event, **(options | kwargs))


def test_shift_and_session_suppression(tmp_path):
    event = {"host": {"active": {"modelName": "small"}}}
    assert "complex" in _advice(tmp_path, event)
    assert _advice(tmp_path, event) is None
    assert _advice(tmp_path, event, session="another")
    assert _advice(tmp_path, event) is None
    assert _advice(tmp_path, event, task_class="design-and-judgment")
    assert _advice(tmp_path, event)
    assert not (tmp_path / "log").exists()
    for path in tmp_path.iterdir():
        assert b"private-session" not in path.read_bytes()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "event",
    [
        None,
        [],
        {},
        {"modelName": ""},
        {"modelName": "complex"},
        {"host": 0, "modelName": "small"},
        {"host": {"active": {"modelName": "other"}}, "modelName": "small"},
        {"host": {"active": None}, "modelName": "small"},
    ],
)
def test_no_guessing_active_model(tmp_path, event):
    assert _advice(tmp_path, event) is None


def test_pace_tier_and_advisory_failures(tmp_path):
    event = {"modelName": "small"}
    for pace in (None, float("nan"), True, -1, 1):
        assert _advice(tmp_path, event, pace=pace) is None
    for tier in ("T0_MECHANICAL", "CYBER_SECURITY", "unknown"):
        assert _advice(tmp_path, event, tier=tier) is None
    assert _advice(tmp_path, event, tier="T3_COMPLEX")
    (tmp_path / "missing").touch()
    assert _advice(tmp_path / "missing", event) is None


def test_advice_contention_does_not_consume_suggestion(tmp_path):
    from shit.router_activity import locked_file

    event = {"host": {"active": {"modelName": "small"}}, "model": "complex"}
    with locked_file(tmp_path / "log.advice", append=True):
        assert _advice(tmp_path, event) is None
    assert _advice(tmp_path, event)


def test_torn_outcome_refuses_append(tmp_path):
    path = tmp_path / "results"
    path.touch(mode=0o600)
    path.write_bytes(b'{"incomplete":')
    with pytest.raises(ValueError):
        record(path, ROW)
    assert path.read_bytes() == b'{"incomplete":'


def test_symlink_directory_not_followed(tmp_path):
    link = tmp_path / "symlink"
    link.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises((ValueError, OSError)):
        record(link / "results", ROW)
    assert not (tmp_path / "results").exists()
