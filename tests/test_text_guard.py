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


def subagent_starts():
    return (
        {"type": "session_start"},
        {"type": "system", "subtype": "init"},
        {"type": "system", "subtype": "session_start"},
        {"type": "system", "content": "Start task"},
        {"type": "system", "message": {"role": "system", "content": "Start task"}},
        human("Start task") | {"origin": {"kind": "parent"}},
        human("Start task") | {"origin": {"kind": "delegated"}},
    )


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

    def test_direct_model_evidence_requires_a_successful_result(self):
        tmp_path = self.tmp()
        names = set(cfg()["local_commands"])
        for command, metadata, accepted in (
            ('ollama run llama3.2 "draft issue"', {}, True),
            ("llm-local --wait 60 < prompt.txt", {}, True),
            ("/usr/local/bin/llm-local draft", {"exit_code": 0}, True),
            ("ollama run llama3.2", {"is_error": True}, False),
            ("ollama run llama3.2", {"exit_code": 1}, False),
            ("ollama run llama3.2", {"metadata": {"exitCode": 2}}, False),
            ("false && ollama run llama3.2", {}, False),
            ("ollama run llama3.2; gh issue list", {}, False),
            ("ollama run llama3.2 &", {}, False),
        ):
            with self.subTest(command=command, metadata=metadata):
                response = result()
                response["message"]["content"][0].update(metadata)
                events = human(), run_event(command), response
                path = transcript(tmp_path, *events)
                self.assertIs(text_guard.local_run_this_turn(path, "", names), accepted)
                verdict = judge(create(LONG), tmp_path, *events)
                self.assertEqual(verdict["decision"], "allow" if accepted else "deny")
        self.assertTrue(text_guard.invokes_local(["ollama", "run", "model"], names))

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

    def test_delegated_start_ends_the_human_turn(self):
        tmp_path = self.tmp()
        start = human("Start task") | {"origin": {"kind": "delegated"}}
        events = (human(), run_event("ollama run m"), result(), start)
        self.assertEqual(judge(create(LONG), tmp_path, *events)["decision"], "deny")

    def test_flagged_delegated_prompt_ends_the_human_turn(self):
        tmp_path = self.tmp()
        prior = (human(), run_event("ollama run m"), result())
        for kind in ("parent", "delegated"):
            for flag in ("isMeta", "isSynthetic"):
                with self.subTest(kind=kind, flag=flag):
                    start = human("Start task") | {"origin": {"kind": kind}, flag: True}
                    verdict = judge(create(LONG), tmp_path, *prior, start)
                    self.assertEqual(verdict["decision"], "deny")

    def test_flagged_session_start_cannot_carry_over_local_evidence(self):
        tmp_path = self.tmp()
        for flag in ("isMeta", "isSynthetic"):
            with self.subTest(flag=flag):
                start = {"type": "session_start"}
                events = (
                    start,
                    run_event("ollama run m"),
                    result(),
                    start | {flag: True},
                )
                self.assertEqual(
                    judge(create(LONG), tmp_path, *events)["decision"], "deny"
                )

    def test_flagged_system_start_rejects_prior_and_fresh_local_runs(self):
        tmp_path = self.tmp()
        run = (run_event("ollama run m"), result())
        for flag in ("isMeta", "isSynthetic"):
            start = {"type": "system", "content": "Start task", flag: True}
            for position, events in (
                ("before", (*run, start)),
                ("after", (start, *run)),
            ):
                with self.subTest(flag=flag, run=position):
                    verdict = judge(create(LONG), tmp_path, human(), *events)
                    self.assertEqual(verdict["decision"], "deny")

    def test_malformed_turn_flags_reject_local_runs_on_either_side(self):
        tmp_path = self.tmp()
        run = (run_event("ollama run m"), result())
        for start in (*subagent_starts(), human("next")):
            for flag in ("isMeta", "isSynthetic"):
                for value in (0, "", "false", None):
                    event = start | {flag: value}
                    for position, events in (
                        ("before", (*run, event)),
                        ("after", (event, *run)),
                    ):
                        with self.subTest(event=event, run=position):
                            verdict = judge(create(LONG), tmp_path, human(), *events)
                            self.assertEqual(verdict["decision"], "deny")

    def test_only_a_run_after_the_latest_subagent_start_counts(self):
        tmp_path = self.tmp()
        for start in subagent_starts():
            events = (start, run_event("ollama run m"), result(), start)
            with self.subTest(start=start, fresh_run=False):
                self.assertEqual(
                    judge(create(LONG), tmp_path, *events)["decision"], "deny"
                )
            with self.subTest(start=start, fresh_run=True):
                fresh = (run_event("ollama run m", "t2"), result("t2"))
                verdict = judge(create(LONG), tmp_path, *events, *fresh)
                self.assertEqual(verdict["decision"], "allow")
                self.assertEqual(verdict["evidence"], "local-run")

    def test_subagent_needs_a_completed_local_run_after_its_start(self):
        tmp_path = self.tmp()
        run = run_event("ollama run m 'draft'")
        for start in subagent_starts():
            self.assertFalse(text_guard.is_human_turn_start(start))
            for events, decision in (
                ((run, result(), run_event("ls", "t2"), result("t2")), "allow"),
                ((run_event("ls"), result()), "deny"),
                ((run,), "deny"),
                ((result(), run), "deny"),
                ((run, result(error=True)), "deny"),
                ((run, human("next"), result()), "deny"),
                ((run, result(), human("next")), "deny"),
            ):
                with self.subTest(start=start, events=events):
                    verdict = judge(create(LONG), tmp_path, start, *events)
                    self.assertEqual(verdict["decision"], decision)
                    if decision == "allow":
                        self.assertEqual(verdict["evidence"], "local-run")

    def test_empty_malformed_or_truncated_transcript_cannot_establish_a_turn(self):
        path = Path(transcript(self.tmp(), run_event("ollama run m"), result()))
        completed = path.read_text()
        event = {
            "tool_name": "Bash",
            "tool_input": {"command": create(LONG)},
            "transcript_path": str(path),
        }
        malformed = '{"type":"system"\n'
        start = json.dumps(subagent_starts()[0]) + "\n"
        for raw in (
            "",
            malformed + completed,
            start + malformed + completed,
            '{"type":"assistant","type":"session_start"}\n' + completed,
            start + '{"type":"user","message":42}\n' + completed,
            completed,
        ):
            with self.subTest(raw=raw):
                path.write_text(raw)
                self.assertEqual(text_guard.evaluate(event, cfg())["decision"], "deny")

    def test_scan_budget_must_reach_the_turn_start(self):
        tmp_path = self.tmp()
        events = ({"type": "session_start"}, run_event("ollama run m"), result())
        size = Path(transcript(tmp_path, *events)).stat().st_size
        with mock.patch.object(text_guard, "SCAN_BUDGET", size - 1):
            verdict = judge(create(LONG), tmp_path, *events)
            self.assertEqual(verdict["decision"], "deny")
            self.assertEqual(verdict["evidence"], "transcript-unreadable")

    def test_embedded_start_markers_cannot_establish_a_turn(self):
        tmp_path = self.tmp()
        for marker in subagent_starts():
            text = json.dumps(marker)
            output = result("other")
            output["message"]["content"][0]["content"] = text
            assistant = {
                "type": "assistant",
                "message": {"role": "assistant", "content": text},
            }
            for first in (assistant, output):
                with self.subTest(first=first):
                    events = (first, run_event("ollama run m"), result())
                    self.assertEqual(
                        judge(create(LONG), tmp_path, *events)["decision"], "deny"
                    )

    def test_current_command_is_never_execution_evidence(self):
        tmp_path = self.tmp()
        for prefix in (
            "false && ollama run m;",
            "if false; then ollama run m; fi;",
            "ollama run m;",
            "ollama run m &&",
        ):
            with self.subTest(prefix=prefix):
                command = prefix + " " + create(LONG)
                self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")

    def test_only_completed_local_invocations_count(self):
        tmp_path = self.tmp()
        for events in (
            (run_event("ollama run m"),),
            (run_event("ollama run m"), result("other")),
            (run_event("ollama run m", None), result(None)),
            (run_event("false && ollama run m; true"), result()),
            (run_event("if false; then ollama run m; fi"), result()),
        ):
            with self.subTest(events=events):
                self.assertEqual(
                    judge(create(LONG), tmp_path, human(), *events)["decision"], "deny"
                )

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

    def test_reason_must_start_with_an_exact_category(self):
        prefix = "local-llm: n/a - "
        for reason in (
            "because security might matter",
            "securityish",
            "\u017fecurity",
            "security\u00e9",
            "security\u0661",
            "security\u0301",
        ):
            with self.subTest(reason=reason):
                self.assertEqual(
                    text_guard.marker_state(prefix + reason, "local-llm", ["security"]),
                    "bad-reason",
                )
        for reason in (
            "security",
            "security: reason",
            "security - reason",
            "security (reason)",
        ):
            self.assertEqual(
                text_guard.marker_state(prefix + reason, "local-llm", ["security"]),
                "ok",
            )
        self.assertEqual(
            text_guard.marker_state(prefix + "anything", "local-llm", []), "bad-reason"
        )
        self.assertIsNone(text_guard.marker_state("ordinary body", "local-llm", []))

    def test_only_body_text_supplies_markers(self):
        tmp_path = self.tmp()
        marker = "local-llm: n/a - security: reason"
        body = marker + "\n" + LONG
        path = tmp_path / "body.md"
        file_command = "gh issue create --body-file body.md"
        path.write_text(LONG)
        for prefix in ("# " + marker, "echo '" + marker + "'"):
            self.assertEqual(
                judge(prefix + "\n" + file_command, tmp_path, human())["decision"],
                "deny",
            )
        path.write_text(body)
        for command in (
            create(body),
            "echo verbatim; " + file_command,
            f"gh pr create -b '{body}'",
            f"gh api issues -f 'body={body}'",
            f"cat > draft.md <<'EOF' && gh issue create -F draft.md\n{body}\nEOF\n",
        ):
            with self.subTest(command=command):
                self.assertEqual(
                    judge(command, tmp_path, human())["evidence"], "marker"
                )

    def test_marker_with_other_reason_or_in_prose_or_fence_is_not(self):
        tmp_path = self.tmp()
        for text in (
            "local-llm: n/a - convenience",
            "I wrote local-llm: n/a - code but only in prose",
            "```\nlocal-llm: n/a - code\n```",
        ):
            command = create(LONG + "\n" + text)
            self.assertEqual(
                judge(command, tmp_path, human())["decision"], "deny", text
            )

    def test_allowlist_and_marker_word_are_settings(self):
        tmp_path = self.tmp()
        command = create("no-llm: n/a - convenience\n" + LONG)
        custom = cfg(allowed_reasons=["convenience"], marker="no-llm")
        self.assertEqual(
            judge(command, tmp_path, human(), config_=custom)["decision"], "allow"
        )
        self.assertEqual(judge(command, tmp_path, human())["decision"], "deny")

    def test_verbatim_reason_needs_the_text_in_a_human_message(self):
        tmp_path = self.tmp()
        quote = "this exact sentence came from the owner and runs to well past forty characters"
        body = f"local-llm: n/a - verbatim owner text\n{quote}{LONG}"
        command = f"gh issue comment 1 --body '{body}'"
        self.assertEqual(judge(command, tmp_path, human("hello"))["decision"], "deny")
        said = human(f"please post: {body}")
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

    def test_pending_file_writes_take_precedence_over_disk_markers(self):
        tmp_path = self.tmp()
        path = tmp_path / "body.md"
        path.write_text("local-llm: n/a - security\n" + LONG)
        gh = "gh issue create --body-file body.md"
        self.assertEqual(judge(gh, tmp_path, human())["evidence"], "marker")
        self.assertEqual(
            judge("echo ok > other.md; " + gh, tmp_path, human())["evidence"], "marker"
        )
        (tmp_path / "alias.md").symlink_to(path)
        (tmp_path / "linked.md").hardlink_to(path)
        for writer in (
            "echo new >linked.md",
            "echo new >alias.md",
            "cp other body.md >log",
            "printf 'x%.0s' {1..400} > body.md",
            "echo extra >> body.md",
            "cat other>|./body.md",
            "exec <>body.md",
            f"tee '{path}'",
            "printf 'x' | sponge body.md",
            "./rewrite.sh body.md",
            "tar -xf payload.tar",
            "unzip -o payload.zip",
            "mv other body.md",
            "cp other body.md",
            "dd if=other of=body.md",
            "install other body.md",
            """python -c "open('body.md', 'w').write('data')" """,
            "cat <<'EOF' >> body.md\nshort\nEOF\ntrue",
            "cat <<'EOF' > body.md\nshort\nEOF\necho more >>body.md",
        ):
            with self.subTest(writer=writer):
                verdict = judge(writer + "; " + gh, tmp_path, human())
                self.assertEqual(verdict["decision"], "deny")
                self.assertIn("could not be measured", verdict["reason"])
        marked = create("local-llm: n/a - security\n" + LONG)
        mixed = f"{marked}; echo more >> body.md; {gh}"
        self.assertEqual(judge(mixed, tmp_path, human())["decision"], "deny")
        for consumer in (
            gh,
            "gh api issues --input body.md",
            "gh api issues -F body=@body.md",
        ):
            for body in (LONG, "short"):
                with self.subTest(consumer=consumer, length=len(body)):
                    command = f"cat <<'EOF' > ./body.md && {consumer}\n{body}\nEOF\n"
                    verdict = judge(command, tmp_path, human())
                    self.assertEqual(verdict["body_len"], len(body) + 1)
                    self.assertEqual(
                        verdict["decision"], "deny" if body == LONG else "allow"
                    )

    def test_body_file_uses_only_writes_before_each_read(self):
        tmp_path = self.tmp()
        path = tmp_path / "body.txt"
        path.write_text(LONG)
        gh = "gh issue create --body-file body.txt"
        write = f"cat > body.txt <<'EOF'\nlocal-llm: n/a - security\n{LONG}\nEOF\n"
        verdict = judge(f"{gh}\n{write}", tmp_path, human())
        self.assertEqual(verdict["decision"], "deny")
        self.assertEqual(verdict["body_len"], len(LONG))
        # A second read of the marked file must not excuse the first read.
        self.assertEqual(
            judge(f"{gh}\n{write}{gh}", tmp_path, human())["decision"], "deny"
        )
        # Overwriting an existing file without && fails closed (e.g. under set -C).
        self.assertEqual(
            judge("set -C; " + write + gh, tmp_path, human())["decision"], "deny"
        )
        self.assertEqual(judge(write + gh, tmp_path, human())["decision"], "deny")
        chained = (
            f"cat > body.txt <<'EOF' && {gh}\nlocal-llm: n/a - security\n{LONG}\nEOF\n"
        )
        for prefix in ("", "true; ", "true && "):
            with self.subTest(prefix=prefix):
                verdict = judge(prefix + chained, tmp_path, human())
                self.assertEqual(verdict["decision"], "allow")
                self.assertEqual(verdict["evidence"], "marker")
        path.write_text("short")
        self.assertEqual(
            judge(f"{gh}; echo new > body.txt", tmp_path, human())["decision"], "allow"
        )
        self.assertEqual(
            judge(f"{gh}; echo new > body.txt; {gh}", tmp_path, human())["decision"],
            "deny",
        )

    def test_too_many_subcommands_fails_closed_without_quadratic_scan(self):
        tmp_path = self.tmp()
        (tmp_path / "body.md").write_text("short")
        command = "gh issue create -F body.md; " * (text_guard.MAX_COMMANDS + 10)
        verdict = judge(command, tmp_path, human())
        self.assertEqual(verdict["decision"], "deny")
        self.assertIn("subcommands", verdict["reason"])

    def test_uncertain_heredoc_never_uses_marker_or_stale_disk(self):
        tmp_path = self.tmp()
        (tmp_path / "body.txt").write_text("local-llm: n/a - security\n" + LONG)
        gh = "gh issue create --body-file body.txt"
        write = f"cat > body.txt <<'EOF'\nlocal-llm: n/a - security\n{LONG}\nEOF\n"
        for command in (
            "false && " + write,
            "true || " + write,
            "if false; then " + write + "fi\n",
            "if false; then\n" + write + "fi\n",
            "while false; do\n" + write + "done\n",
            "(" + write + ")\n",
            "echo data | " + write,
        ):
            with self.subTest(command=command):
                verdict = judge(command + gh, tmp_path, human())
                self.assertEqual(verdict["decision"], "deny")
                self.assertIn("could not be measured", verdict["reason"])

    def test_heredoc_body_file_is_measured_from_the_body_never_the_command(self):
        tmp_path = self.tmp()
        padding = " && ".join(f"echo padding line number {n}" for n in range(60))
        short = f"cat > b.md <<'EOF' && {padding} && gh pr create --title t --body-file b.md\nshort body\nEOF\n"
        self.assertGreater(len(short), 400)
        self.assertEqual(judge(short, tmp_path, human())["decision"], "allow")
        long = f"cat > b.md <<'EOF' && gh pr create --title t --body-file b.md\n{LONG}\nEOF\n"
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
        # negative case: a short quoted here-document chained with && stays allowed
        ok = "cat > b.md <<'EOF' && " + stamp + "b.md\nshort $x\nEOF\n"
        self.assertEqual(judge(ok, tmp_path, human())["decision"], "allow")

    def test_heredoc_final_newline_counts_toward_the_limit(self):
        tmp_path = self.tmp()
        body = "x" * 400
        command = f"cat > b.md <<'EOF' && gh pr create --title t --body-file b.md\n{body}\nEOF\n"
        verdict = judge(command, tmp_path, human())
        self.assertEqual(verdict["decision"], "deny")
        self.assertEqual(verdict["body_len"], 401)

    def test_control_flow_after_closing_paren_is_preserved(self):
        tmp_path = self.tmp()
        (tmp_path / "body.md").write_text(LONG)
        marked = f"local-llm: n/a - security\n{LONG}"
        for prefix in ("(true) || ", "(false) && ", "(true) | "):
            with self.subTest(prefix=prefix):
                command = (
                    f"{prefix}cat > body.md <<'EOF' && gh issue create --body-file body.md\n"
                    f"{marked}\nEOF\n"
                )
                verdict = judge(command, tmp_path, human())
                self.assertEqual(verdict["decision"], "deny")
                self.assertIn("could not be measured", verdict["reason"])

    def test_preceding_gh_file_writing_subcommands_fail_closed(self):
        tmp_path = self.tmp()
        (tmp_path / "body.md").write_text("local-llm: n/a - security\n" + LONG)
        gh = "gh issue create --body-file body.md"
        for prior in (
            "gh release download --clobber --output body.md",
            "gh run download",
            "gh pr checkout 1",
            "gh repo clone owner/repo",
            "gh api repos/o/r",
        ):
            with self.subTest(prior=prior):
                verdict = judge(f"{prior}; {gh}", tmp_path, human())
                self.assertEqual(verdict["decision"], "deny")
                self.assertIn("could not be measured", verdict["reason"])
        # Known strictly read-only gh query still allows reading body.md.
        ok = judge(f"gh issue view 1 && {gh}", tmp_path, human())
        self.assertEqual(ok["decision"], "allow")
        self.assertEqual(ok["evidence"], "marker")

    def test_heredoc_writer_requires_and_and_even_when_target_absent(self):
        tmp_path = self.tmp()
        marked = f"local-llm: n/a - security\n{LONG}"
        for command in (
            f"cat > absent.md <<'EOF'\n{marked}\nEOF\ngh issue create --body-file absent.md",
            f"cat > absent.md <<'EOF'; gh issue create --body-file absent.md\n{marked}\nEOF\n",
        ):
            with self.subTest(command=command[:40]):
                verdict = judge(command, tmp_path, human())
                self.assertEqual(verdict["decision"], "deny")
                self.assertIn("could not be measured", verdict["reason"])
        ok = f"cat > absent.md <<'EOF' && gh issue create --body-file absent.md\n{marked}\nEOF\n"
        self.assertEqual(judge(ok, tmp_path, human())["evidence"], "marker")

    def test_duplicate_body_sources_and_split_marker_rejected(self):
        tmp_path = self.tmp()
        (tmp_path / "long.md").write_text(LONG)
        for command in (
            f"gh issue create --body 'local-llm: n/a - security' --body '{LONG}'",
            "gh issue create --body 'local-llm: n/a - security' --body-file long.md",
            f"gh api repos/o/r/issues/1/comments -f 'body=local-llm: n/a - security' -f 'body={LONG}'",
            f"gh api graphql -f 'query=mutation {{ x }}\nlocal-llm: n/a - security' -f 'body={LONG}'",
        ):
            with self.subTest(command=command[:60]):
                verdict = judge(command, tmp_path, human())
                self.assertEqual(verdict["decision"], "deny")

    def test_oversized_body_file_blocks_even_when_max_chars_exceeds_file_cap(self):
        tmp_path = self.tmp()
        huge = tmp_path / "huge.md"
        huge.write_text(
            "local-llm: n/a - security\n" + "x" * (text_guard.MAX_BODY_FILE + 100)
        )
        high_limit = cfg(max_chars=text_guard.MAX_BODY_FILE + 1000)
        verdict = judge(
            "gh issue create --body-file huge.md",
            tmp_path,
            human(),
            config_=high_limit,
        )
        self.assertEqual(verdict["decision"], "deny")
        self.assertIn("body file over 256 KB", verdict["reason"])
        # An earlier local-model run in the same turn still satisfies evidence.
        events = (human(), run_event("ollama run m 'draft'"), result())
        allowed = judge(
            "gh issue create --body-file huge.md",
            tmp_path,
            *events,
            config_=high_limit,
        )
        self.assertEqual(allowed["decision"], "allow")
        self.assertEqual(allowed["evidence"], "local-run")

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

    def test_unreadable_transcript_follows_mode(self):
        tmp_path = self.tmp()
        for mode, decision in (("block", "deny"), ("warn", "warn")):
            for path in ("", str(tmp_path / "missing"), str(tmp_path)):
                with self.subTest(mode=mode, path=path):
                    event = {
                        "tool_name": "Bash",
                        "tool_input": {"command": create(LONG)},
                        "transcript_path": path,
                    }
                    verdict = text_guard.evaluate(event, cfg(mode=mode))
                    self.assertEqual(verdict["decision"], decision)
                    self.assertEqual(verdict["evidence"], "transcript-unreadable")
                    self.assertIn(mode, verdict["reason"])

    def test_hook_evaluation_failure_follows_mode(self):
        event = {"tool_name": "Bash", "tool_input": {"command": create(LONG)}}
        for mode in ("block", "warn"):
            tmp_path = self.tmp()
            make_project(tmp_path, f'\n[text_guard]\nenabled = true\nmode = "{mode}"\n')
            with mock.patch.object(
                text_guard, "evaluate", side_effect=RuntimeError(LONG)
            ):
                status, out = hook(tmp_path, event)
            self.assertEqual(status, 0)
            self.assertNotIn(LONG, out)
            if mode == "block":
                self.assertEqual(
                    json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny"
                )
            else:
                self.assertIn("systemMessage", json.loads(out))

    def test_hook_rejects_invalid_config_for_gh_only(self):
        tmp_path = self.tmp()
        make_project(tmp_path, "\n[text_guard]\nallowed_reasons = []\n")
        event = {"tool_name": "Bash", "tool_input": {"command": create(LONG)}}
        status, out = hook(tmp_path, event)
        self.assertEqual(status, 0)
        decision = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(decision["hookEventName"], "PreToolUse")
        self.assertEqual(decision["permissionDecision"], "deny")
        self.assertEqual(hook(tmp_path, dict(event, tool_name="Read")), (0, ""))
        self.assertEqual(
            hook(tmp_path, dict(event, tool_input={"command": "ls"})), (0, "")
        )
        with mock.patch.object(config, "read_in", side_effect=OSError):
            self.assertEqual(
                json.loads(hook(tmp_path, event)[1])["hookSpecificOutput"][
                    "permissionDecision"
                ],
                "deny",
            )
        with mock.patch.object(config, "read_in", return_value=None):
            self.assertEqual(hook(tmp_path, event), (0, ""))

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

    def test_hook_is_silent_when_disabled_or_input_is_malformed(self):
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
