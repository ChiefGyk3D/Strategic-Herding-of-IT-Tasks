"""The configurable text guard (issue #295): a long issue or pull request body needs local-model evidence."""

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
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


def make_project(tmp_path, body=""):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "config.toml").write_text(GOOD + body)
    from shit import project

    project.Project.init(str(tmp_path)).close()


def hook(tmp_path, event):
    """Run the hook entry point in tmp_path with `event` on stdin; return (status, stdout)."""
    out = io.StringIO()
    previous = os.getcwd()
    os.chdir(tmp_path)
    try:
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(event).encode()))
        with (
            mock.patch.object(text_guard.sys, "stdin", stdin),
            contextlib.redirect_stdout(out),
        ):
            status = text_guard.main([])
    finally:
        os.chdir(previous)
    return status, out.getvalue()


class TextGuard(unittest.TestCase):
    def tmp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return Path(d.name)

    def test_long_body_with_no_evidence_blocks_and_names_what_was_measured(self):
        tmp_path = self.tmp()
        verdict = judge(create(LONG), tmp_path, human(), run_event("ls"), result())
        self.assertEqual(verdict["decision"], "deny")
        self.assertIn("500 characters", verdict["reason"])
        self.assertIn("--body (inline)", verdict["reason"])

    def test_short_body_is_allowed(self):
        tmp_path = self.tmp()
        self.assertEqual(judge(create("short"), tmp_path, human())["decision"], "allow")

    def test_limit_is_a_setting(self):
        tmp_path = self.tmp()
        command = create("y" * 60)
        self.assertEqual(
            judge(command, tmp_path, human(), config_=cfg(max_chars=50))["decision"],
            "deny",
        )
        self.assertEqual(
            judge(command, tmp_path, human(), config_=cfg(max_chars=70))["decision"],
            "allow",
        )

    def test_local_run_earlier_in_the_turn_is_evidence(self):
        tmp_path = self.tmp()
        events = (
            human(),
            run_event("ollama run m 'draft'"),
            result(),
            run_event("ls", "t2"),
            result("t2"),
        )
        self.assertEqual(judge(create(LONG), tmp_path, *events)["decision"], "allow")

    def test_local_run_before_the_last_human_message_is_not_evidence(self):
        tmp_path = self.tmp()
        events = (human(), run_event("ollama run m 'draft'"), result(), human("next"))
        self.assertEqual(judge(create(LONG), tmp_path, *events)["decision"], "deny")

    def test_failed_local_run_is_not_evidence(self):
        tmp_path = self.tmp()
        events = (human(), run_event("ollama run m 'draft'"), result(error=True))
        self.assertEqual(judge(create(LONG), tmp_path, *events)["decision"], "deny")

    def test_local_command_names_are_a_setting(self):
        tmp_path = self.tmp()
        events = (human(), run_event("my-drafter --in x"), result())
        self.assertEqual(judge(create(LONG), tmp_path, *events)["decision"], "deny")
        allowed = cfg(local_commands=["my-drafter"])
        self.assertEqual(
            judge(create(LONG), tmp_path, *events, config_=allowed)["decision"],
            "allow",
        )

    def test_a_mention_is_not_a_run(self):
        tmp_path = self.tmp()
        events = (human(), run_event("echo ollama run m"), result())
        self.assertEqual(judge(create(LONG), tmp_path, *events)["decision"], "deny")

    def test_notices_and_meta_events_do_not_end_the_turn(self):
        for between in (notice(), meta()):
            with self.subTest(between=between):
                tmp_path = self.tmp()
                events = (
                    human(),
                    run_event("ollama run m 'draft'"),
                    result(),
                    between,
                )
                self.assertEqual(
                    judge(create(LONG), tmp_path, *events)["decision"], "allow"
                )

    def test_an_unresolved_body_accepts_a_run_earlier_in_the_turn(self):
        tmp_path = self.tmp()
        command = 'gh pr create --title t --body "$(cat notes.md)"'
        events = (human(), run_event("ollama run m 'draft'"), result())
        self.assertEqual(judge(command, tmp_path, *events)["decision"], "allow")
        blocked = judge(command, tmp_path, human())
        self.assertEqual(blocked["decision"], "deny")
        self.assertIn("could not be measured", blocked["reason"])

    def test_a_marker_is_not_honored_for_an_unresolved_body(self):
        tmp_path = self.tmp()
        command = '# local-llm: n/a - code change\ngh pr create --title t --body "$(cat notes.md)"'
        self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")

    def test_marker_with_an_allowed_reason_is_honored(self):
        tmp_path = self.tmp()
        command = "# local-llm: n/a - implementation text\n" + create(LONG)
        self.assertEqual(judge(command, tmp_path, human())["decision"], "allow")

    def test_marker_with_other_reason_or_in_prose_or_fence_is_not(self):
        tmp_path = self.tmp()
        for text in (
            "local-llm: n/a - convenience",
            "I wrote local-llm: n/a - code but only in prose",
            "```\nlocal-llm: n/a - code\n```",
        ):
            command = create(LONG) + "\n" + text
            self.assertEqual(
                judge(command, tmp_path, human())["decision"], "deny", text
            )

    def test_allowlist_and_marker_word_are_settings(self):
        tmp_path = self.tmp()
        command = "# no-llm: n/a - convenience\n" + create(LONG)
        custom = cfg(allowed_reasons=["convenience"], marker="no-llm")
        self.assertEqual(
            judge(command, tmp_path, human(), config_=custom)["decision"], "allow"
        )
        self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")

    def test_verbatim_reason_needs_the_text_in_a_human_message(self):
        tmp_path = self.tmp()
        quote = "this exact sentence came from the owner and runs to well past forty characters"
        command = (
            "# local-llm: n/a - verbatim owner text\n"
            + f"gh issue comment 1 --body '{quote}{LONG}'"
        )
        self.assertEqual(judge(command, tmp_path, human("hello"))["decision"], "deny")
        said = human(f"please post: {quote}{LONG}")
        self.assertEqual(judge(command, tmp_path, said)["decision"], "allow")

    def test_body_file_is_measured_from_the_file(self):
        tmp_path = self.tmp()
        (tmp_path / "b.md").write_text(LONG)
        (tmp_path / "s.md").write_text("short")
        deny = judge("gh pr create --title t --body-file b.md", tmp_path, human())
        self.assertEqual(deny["decision"], "deny")
        self.assertIn("--body-file b.md", deny["reason"])
        self.assertEqual(
            judge("gh pr create --title t -F s.md", tmp_path, human())["decision"],
            "allow",
        )

    def test_heredoc_body_file_is_measured_from_the_body_never_the_command(self):
        tmp_path = self.tmp()
        padding = "\n".join(f"echo padding line number {n}" for n in range(60))
        short = f"cat > b.md <<'EOF'\nshort body\nEOF\n{padding}\ngh pr create --title t --body-file b.md"
        self.assertGreater(len(short), 400)
        self.assertEqual(judge(short, tmp_path, human())["decision"], "allow")
        long = (
            f"cat > b.md <<'EOF'\n{LONG}\nEOF\ngh pr create --title t --body-file b.md"
        )
        verdict = judge(long, tmp_path, human())
        self.assertEqual(verdict["decision"], "deny")
        self.assertIn("here-document", verdict["reason"])
        self.assertIn("501 characters", verdict["reason"])  # includes the final newline

    def test_unreadable_body_file_written_by_this_command_blocks_with_a_reason(self):
        tmp_path = self.tmp()
        command = "cat > b.md <<EOF\n$(date)\nEOF\ngh pr create --title t --body-file other.md"
        verdict = judge(command, tmp_path, human())
        self.assertEqual(verdict["decision"], "deny")
        self.assertIn("could not be measured", verdict["reason"])

    def test_unresolvable_body_files_and_heredocs_block_until_a_local_run(self):
        tmp_path = self.tmp()
        stamp = "gh pr create --title t --body-file "
        cases = {
            "missing file": stamp + "missing.md",
            "tilde": stamp + "~/long.md",
            "glob": stamp + "b*.md",
            "cd first": "cd sub && " + stamp + "b.md",
            "two writes": (
                "cat > b.md <<'EOF'\nshort\nEOF\n"
                f"cat >> b.md <<'EOF'\n{LONG}\nEOF\n" + stamp + "b.md"
            ),
            "unquoted heredoc expands": (
                "cat > b.md <<EOF\n$(cat long.md)\nEOF\n" + stamp + "b.md"
            ),
        }
        for name, command in cases.items():
            with self.subTest(case=name):
                self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")
        # negative case: a short quoted here-document with one write stays allowed
        ok = "cat > b.md <<'EOF'\nshort $x\nEOF\n" + stamp + "b.md"
        self.assertEqual(judge(ok, tmp_path, human())["decision"], "allow")

    def test_heredoc_final_newline_counts_toward_the_limit(self):
        tmp_path = self.tmp()
        body = "x" * 400
        command = (
            f"cat > b.md <<'EOF'\n{body}\nEOF\ngh pr create --title t --body-file b.md"
        )
        self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")

    def test_gh_global_hostname_option_does_not_hide_the_body(self):
        tmp_path = self.tmp()
        command = (
            "gh --hostname api.example issue create --title t --body '" + LONG + "'"
        )
        self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")

    def test_oversized_command_with_gh_in_the_omitted_middle_blocks(self):
        tmp_path = self.tmp()
        middle = "gh issue create --body x\n"
        command = "echo a\n" * 40000 + middle + "echo b\n" * 40000
        self.assertGreater(len(command), text_guard.MAX_INPUT)
        self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")
        plain = "echo a\n" * 80000
        self.assertEqual(judge(plain, tmp_path, human())["decision"], "allow")

    def test_read_only_gh_and_git_text_are_not_measured_as_prose(self):
        for command in (
            "gh pr view 12 --json body",
            "gh issue list --search '" + LONG + "'",
            "git commit -m 'see gh pr create in the docs " + LONG + "'",
            "git log --grep 'gh issue comment " + LONG + "'",
            "bash -c 'gh pr view 5 && gh pr checks 5'",
            "find . -name '*.md' -exec gh pr list ';'",
        ):
            with self.subTest(command=command):
                tmp_path = self.tmp()
                self.assertEqual(judge(command, tmp_path, human())["decision"], "allow")

    def test_dynamic_or_writing_gh_text_still_blocks(self):
        for command in (
            "git -c alias.x='!gh issue create --body " + LONG + "' x",
            "find . -exec gh pr comment 1 --body \"$B\" ';'",
            'eval "gh pr create --body $B"',
            "gh pr create --body-file -",
            "sh -c 'gh issue comment 1 --body \"$(cat n)\"'",
        ):
            with self.subTest(command=command):
                tmp_path = self.tmp()
                self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")

    def test_gh_api_write_with_a_long_body_blocks(self):
        tmp_path = self.tmp()
        command = "gh api repos/o/r/issues/1/comments -f body='" + LONG + "'"
        self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")
        self.assertEqual(
            judge("gh api repos/o/r/issues/1", tmp_path, human())["decision"],
            "allow",
        )

    def test_unreadable_transcript_allows_and_says_why(self):
        tmp_path = self.tmp()
        event = {
            "tool_name": "Bash",
            "tool_input": {"command": create(LONG)},
            "cwd": str(tmp_path),
        }
        verdict = text_guard.evaluate(event, cfg())
        self.assertEqual(verdict["decision"], "allow")
        self.assertEqual(verdict["evidence"], "transcript-unreadable")

    def test_non_bash_and_non_gh_commands_are_ignored(self):
        tmp_path = self.tmp()
        self.assertEqual(
            text_guard.evaluate({"tool_name": "Read", "tool_input": {}}, cfg())[
                "decision"
            ],
            "allow",
        )
        self.assertEqual(judge("echo " + LONG, tmp_path, human())["decision"], "allow")

    def test_warn_mode_allows_and_reports(self):
        tmp_path = self.tmp()
        verdict = judge(create(LONG), tmp_path, human(), config_=cfg(mode="warn"))
        self.assertEqual(verdict["decision"], "warn")
        self.assertIn("500 characters", verdict["reason"])

    def test_defaults_are_off_and_configurable(self):
        defaults = text_guard.defaults()
        self.assertIs(defaults["enabled"], False)
        self.assertEqual(defaults["mode"], "warn")
        self.assertEqual(defaults["max_chars"], 400)
        self.assertIn("ollama", defaults["local_commands"])
        text = (
            GOOD
            + '\n[text_guard]\nenabled = true\nmode = "block"\nmax_chars = 250\nallowed_reasons = ["code"]\n'
        )
        parsed = config.parse(text)["text_guard"]
        self.assertIs(parsed["enabled"], True)
        self.assertEqual(parsed["max_chars"], 250)
        self.assertEqual(parsed["marker"], "local-llm")

    def test_bad_settings_are_refused(self):
        for line in (
            "max_chars = 0",
            'max_chars = "400"',
            'mode = "deny"',
            "allowed_reasons = []",
            'allowed_reasons = ["Code Words"]',
            'local_commands = ["a b"]',
            'marker = "Local LLM"',
            "unknown = 1",
        ):
            with self.subTest(line=line):
                with self.assertRaises(Exception) as caught:
                    config.parse(GOOD + "\n[text_guard]\n" + line + "\n")
                self.assertEqual(type(caught.exception).__name__, "ContractError")

    def test_hook_blocks_with_the_tool_deny_format_and_logs_counts_only(self):
        tmp_path = self.tmp()
        make_project(tmp_path, '\n[text_guard]\nenabled = true\nmode = "block"\n')
        path = transcript(tmp_path, human())
        event = {
            "tool_name": "Bash",
            "tool_input": {"command": create(LONG)},
            "cwd": str(tmp_path),
            "transcript_path": path,
        }
        status, out = hook(tmp_path, event)
        self.assertEqual(status, 0)
        body = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(body["permissionDecision"], "deny")
        self.assertIn("500 characters", body["permissionDecisionReason"])
        log = (tmp_path / ".shit" / "text-guard.jsonl").read_text()
        self.assertNotIn(LONG, log)
        self.assertIn("deny", log)

    def test_hook_judges_an_event_larger_than_the_read_bound(self):
        tmp_path = self.tmp()
        make_project(tmp_path, '\n[text_guard]\nenabled = true\nmode = "block"\n')
        path = transcript(tmp_path, human())
        command = "echo a\n" * 80000 + "gh issue create --body x\n" + "echo b\n" * 80000
        event = {
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": str(tmp_path),
            "transcript_path": path,
        }
        status, out = hook(tmp_path, event)
        self.assertEqual(status, 0)
        self.assertEqual(
            json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny"
        )
        # negative case: an oversized event that never mentions gh stays silent
        event["tool_input"]["command"] = "echo a\n" * 200000
        self.assertEqual(hook(tmp_path, event), (0, ""))

    def test_hook_is_silent_when_disabled_and_fails_open(self):
        tmp_path = self.tmp()
        make_project(tmp_path)
        event = {
            "tool_name": "Bash",
            "tool_input": {"command": create(LONG)},
            "cwd": str(tmp_path),
        }
        self.assertEqual(hook(tmp_path, event), (0, ""))
        with mock.patch.object(
            text_guard.sys, "stdin", io.TextIOWrapper(io.BytesIO(b"{not json"))
        ):
            self.assertEqual(text_guard.main([]), 0)
        self.assertEqual(text_guard.main(["--bogus"]), 0)


if __name__ == "__main__":
    unittest.main()
