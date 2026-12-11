"""The configurable text guard (issue #295): a long issue or pull request body needs local-model evidence."""

import io
import json
import subprocess

import _bootstrap  # noqa: F401
import pytest
from test_config import GOOD

from shit import config, text_guard

LONG = "x" * 500


def cfg(**changes):
    out = text_guard.defaults()
    out["enabled"] = True
    out["mode"] = "block"
    out.update(changes)
    return out


def human(text="please file it"):
    return {"type": "user", "message": {"role": "user", "content": text}}


def notice():
    return {
        "type": "user",
        "origin": {"kind": "task-notification"},
        "message": {
            "role": "user",
            "content": "<task-notification>done</task-notification>",
        },
    }


def meta():
    return {
        "type": "user",
        "isMeta": True,
        "message": {"role": "user", "content": "caveat"},
    }


def run_event(command, ident="t1"):
    return {
        "type": "assistant",
        "message": {
            "role": "assistant",
            "content": [
                {
                    "type": "tool_use",
                    "id": ident,
                    "name": "Bash",
                    "input": {"command": command},
                }
            ],
        },
    }


def result(ident="t1", error=False):
    return {
        "type": "user",
        "message": {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "tool_use_id": ident,
                    "content": "ok",
                    "is_error": error,
                }
            ],
        },
    }


def transcript(tmp_path, *events):
    path = tmp_path / "transcript.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    return str(path)


def judge(command, tmp_path, *events, config_=None):
    event = {
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": str(tmp_path),
    }
    if events:
        event["transcript_path"] = transcript(tmp_path, *events)
    return text_guard.evaluate(event, config_ or cfg())


def create(body):
    return f"gh issue create --title t --body '{body}'"


def test_long_body_with_no_evidence_blocks_and_names_what_was_measured(tmp_path):
    verdict = judge(create(LONG), tmp_path, human(), run_event("ls"), result())
    assert verdict["decision"] == "deny"
    assert "500 characters" in verdict["reason"]
    assert "--body (inline)" in verdict["reason"]


def test_short_body_is_allowed(tmp_path):
    assert judge(create("short"), tmp_path, human())["decision"] == "allow"


def test_limit_is_a_setting(tmp_path):
    command = create("y" * 60)
    assert (
        judge(command, tmp_path, human(), config_=cfg(max_chars=50))["decision"]
        == "deny"
    )
    assert (
        judge(command, tmp_path, human(), config_=cfg(max_chars=70))["decision"]
        == "allow"
    )


def test_local_run_earlier_in_the_turn_is_evidence(tmp_path):
    events = (
        human(),
        run_event("ollama run m 'draft'"),
        result(),
        run_event("ls", "t2"),
        result("t2"),
    )
    assert judge(create(LONG), tmp_path, *events)["decision"] == "allow"


def test_local_run_before_the_last_human_message_is_not_evidence(tmp_path):
    events = (human(), run_event("ollama run m 'draft'"), result(), human("next"))
    assert judge(create(LONG), tmp_path, *events)["decision"] == "deny"


def test_failed_local_run_is_not_evidence(tmp_path):
    events = (human(), run_event("ollama run m 'draft'"), result(error=True))
    assert judge(create(LONG), tmp_path, *events)["decision"] == "deny"


def test_local_command_names_are_a_setting(tmp_path):
    events = (human(), run_event("my-drafter --in x"), result())
    assert judge(create(LONG), tmp_path, *events)["decision"] == "deny"
    allowed = cfg(local_commands=["my-drafter"])
    assert (
        judge(create(LONG), tmp_path, *events, config_=allowed)["decision"] == "allow"
    )


def test_a_mention_is_not_a_run(tmp_path):
    events = (human(), run_event("echo ollama run m"), result())
    assert judge(create(LONG), tmp_path, *events)["decision"] == "deny"


@pytest.mark.parametrize("between", [notice(), meta()])
def test_notices_and_meta_events_do_not_end_the_turn(tmp_path, between):
    events = (human(), run_event("ollama run m 'draft'"), result(), between)
    assert judge(create(LONG), tmp_path, *events)["decision"] == "allow"


def test_an_unresolved_body_accepts_a_run_earlier_in_the_turn(tmp_path):
    command = 'gh pr create --title t --body "$(cat notes.md)"'
    events = (human(), run_event("ollama run m 'draft'"), result())
    assert judge(command, tmp_path, *events)["decision"] == "allow"
    blocked = judge(command, tmp_path, human())
    assert blocked["decision"] == "deny"
    assert "could not be measured" in blocked["reason"]


def test_a_marker_is_not_honored_for_an_unresolved_body(tmp_path):
    command = '# local-llm: n/a - code change\ngh pr create --title t --body "$(cat notes.md)"'
    assert judge(command, tmp_path, human())["decision"] == "deny"


def test_marker_with_an_allowed_reason_is_honored(tmp_path):
    command = "# local-llm: n/a - implementation text\n" + create(LONG)
    assert judge(command, tmp_path, human())["decision"] == "allow"


def test_marker_with_other_reason_or_in_prose_or_fence_is_not(tmp_path):
    for text in (
        "local-llm: n/a - convenience",
        "I wrote local-llm: n/a - code but only in prose",
        "```\nlocal-llm: n/a - code\n```",
    ):
        command = create(LONG) + "\n" + text
        assert judge(command, tmp_path, human())["decision"] == "deny", text


def test_allowlist_and_marker_word_are_settings(tmp_path):
    command = "# no-llm: n/a - convenience\n" + create(LONG)
    custom = cfg(allowed_reasons=["convenience"], marker="no-llm")
    assert judge(command, tmp_path, human(), config_=custom)["decision"] == "allow"
    assert judge(command, tmp_path, human())["decision"] == "deny"


def test_verbatim_reason_needs_the_text_in_a_human_message(tmp_path):
    quote = (
        "this exact sentence came from the owner and runs to well past forty characters"
    )
    command = (
        "# local-llm: n/a - verbatim owner text\n"
        + f"gh issue comment 1 --body '{quote}{LONG}'"
    )
    assert judge(command, tmp_path, human("hello"))["decision"] == "deny"
    said = human(f"please post: {quote}{LONG}")
    assert judge(command, tmp_path, said)["decision"] == "allow"


def test_body_file_is_measured_from_the_file(tmp_path):
    (tmp_path / "b.md").write_text(LONG)
    (tmp_path / "s.md").write_text("short")
    deny = judge("gh pr create --title t --body-file b.md", tmp_path, human())
    assert deny["decision"] == "deny"
    assert "--body-file b.md" in deny["reason"]
    assert (
        judge("gh pr create --title t -F s.md", tmp_path, human())["decision"]
        == "allow"
    )


def test_heredoc_body_file_is_measured_from_the_body_never_the_command(tmp_path):
    padding = "\n".join(f"echo padding line number {n}" for n in range(60))
    short = f"cat > b.md <<'EOF'\nshort body\nEOF\n{padding}\ngh pr create --title t --body-file b.md"
    assert len(short) > 400
    assert judge(short, tmp_path, human())["decision"] == "allow"
    long = f"cat > b.md <<'EOF'\n{LONG}\nEOF\ngh pr create --title t --body-file b.md"
    verdict = judge(long, tmp_path, human())
    assert verdict["decision"] == "deny"
    assert "here-document" in verdict["reason"]
    assert "500 characters" in verdict["reason"]


def test_unreadable_body_file_written_by_this_command_blocks_with_a_reason(tmp_path):
    command = (
        "cat > b.md <<EOF\n$(date)\nEOF\ngh pr create --title t --body-file other.md"
    )
    verdict = judge(command, tmp_path, human())
    assert verdict["decision"] == "deny"
    assert "could not be measured" in verdict["reason"]


@pytest.mark.parametrize(
    "command",
    [
        "gh pr view 12 --json body",
        "gh issue list --search '" + LONG + "'",
        "git commit -m 'see gh pr create in the docs " + LONG + "'",
        "git log --grep 'gh issue comment " + LONG + "'",
        "bash -c 'gh pr view 5 && gh pr checks 5'",
        "find . -name '*.md' -exec gh pr list ';'",
    ],
)
def test_read_only_gh_and_git_text_are_not_measured_as_prose(tmp_path, command):
    assert judge(command, tmp_path, human())["decision"] == "allow"


@pytest.mark.parametrize(
    "command",
    [
        "git -c alias.x='!gh issue create --body " + LONG + "' x",
        "find . -exec gh pr comment 1 --body \"$B\" ';'",
        'eval "gh pr create --body $B"',
        "gh pr create --body-file -",
        "sh -c 'gh issue comment 1 --body \"$(cat n)\"'",
    ],
)
def test_dynamic_or_writing_gh_text_still_blocks(tmp_path, command):
    assert judge(command, tmp_path, human())["decision"] == "deny"


def test_gh_api_write_with_a_long_body_blocks(tmp_path):
    command = "gh api repos/o/r/issues/1/comments -f body='" + LONG + "'"
    assert judge(command, tmp_path, human())["decision"] == "deny"
    assert judge("gh api repos/o/r/issues/1", tmp_path, human())["decision"] == "allow"


def test_unreadable_transcript_allows_and_says_why(tmp_path):
    event = {
        "tool_name": "Bash",
        "tool_input": {"command": create(LONG)},
        "cwd": str(tmp_path),
    }
    verdict = text_guard.evaluate(event, cfg())
    assert verdict["decision"] == "allow"
    assert verdict["evidence"] == "transcript-unreadable"


def test_non_bash_and_non_gh_commands_are_ignored(tmp_path):
    assert (
        text_guard.evaluate({"tool_name": "Read", "tool_input": {}}, cfg())["decision"]
        == "allow"
    )
    assert judge("echo " + LONG, tmp_path, human())["decision"] == "allow"


def test_warn_mode_allows_and_reports(tmp_path):
    verdict = judge(create(LONG), tmp_path, human(), config_=cfg(mode="warn"))
    assert verdict["decision"] == "warn"
    assert "500 characters" in verdict["reason"]


def test_defaults_are_off_and_configurable():
    defaults = text_guard.defaults()
    assert defaults["enabled"] is False
    assert defaults["mode"] == "warn"
    assert defaults["max_chars"] == 400
    assert "ollama" in defaults["local_commands"]
    text = (
        GOOD
        + '\n[text_guard]\nenabled = true\nmode = "block"\nmax_chars = 250\nallowed_reasons = ["code"]\n'
    )
    parsed = config.parse(text)["text_guard"]
    assert parsed["enabled"] is True and parsed["max_chars"] == 250
    assert parsed["marker"] == "local-llm"


@pytest.mark.parametrize(
    "line",
    [
        "max_chars = 0",
        'max_chars = "400"',
        'mode = "deny"',
        "allowed_reasons = []",
        'allowed_reasons = ["Code Words"]',
        'local_commands = ["a b"]',
        'marker = "Local LLM"',
        "unknown = 1",
    ],
)
def test_bad_settings_are_refused(line):
    with pytest.raises(Exception) as caught:
        config.parse(GOOD + "\n[text_guard]\n" + line + "\n")
    assert type(caught.value).__name__ == "ContractError"


def make_project(tmp_path, body=""):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "config.toml").write_text(GOOD + body)
    from shit import project

    project.Project.init(str(tmp_path)).close()


def hook(monkeypatch, tmp_path, event, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        text_guard.sys,
        "stdin",
        io.TextIOWrapper(io.BytesIO(json.dumps(event).encode())),
    )
    status = text_guard.main([])
    return status, capsys.readouterr().out


def test_hook_blocks_with_the_tool_deny_format_and_logs_counts_only(
    tmp_path, monkeypatch, capsys
):
    make_project(tmp_path, '\n[text_guard]\nenabled = true\nmode = "block"\n')
    path = transcript(tmp_path, human())
    event = {
        "tool_name": "Bash",
        "tool_input": {"command": create(LONG)},
        "cwd": str(tmp_path),
        "transcript_path": path,
    }
    status, out = hook(monkeypatch, tmp_path, event, capsys)
    assert status == 0
    body = json.loads(out)["hookSpecificOutput"]
    assert (
        body["permissionDecision"] == "deny"
        and "500 characters" in body["permissionDecisionReason"]
    )
    log = (tmp_path / ".shit" / "text-guard.jsonl").read_text()
    assert LONG not in log and "deny" in log


def test_hook_is_silent_when_disabled_and_fails_open(tmp_path, monkeypatch, capsys):
    make_project(tmp_path)
    event = {
        "tool_name": "Bash",
        "tool_input": {"command": create(LONG)},
        "cwd": str(tmp_path),
    }
    assert hook(monkeypatch, tmp_path, event, capsys) == (0, "")
    monkeypatch.setattr(
        text_guard.sys, "stdin", io.TextIOWrapper(io.BytesIO(b"{not json"))
    )
    assert text_guard.main([]) == 0
    assert text_guard.main(["--bogus"]) == 0
