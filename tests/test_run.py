import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _bootstrap
from _helpers import BRIEF

from shit import adapters, brief, cli, project, run, store, store_tasks
from shit.errors import ContractError, ShitError


class RunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        _bootstrap.make_git_dir(self.repo / ".git")
        self.proj = project.Project.init(self.repo)
        self.addCleanup(self.proj.close)
        store.init_store(self.proj)
        store_tasks.create_task(
            self.proj,
            task_id="t1",
            title="TITLE_SENTINEL",
            summary="SUMMARY_SENTINEL",
            owner="human",
            actor="human",
        )
        (self.repo / ".shit" / "briefs").mkdir()
        self.proj.create_exclusive("briefs/t1.md", BRIEF.encode())

    def test_validated_brief_and_refusals(self):
        plan = run.resolve_plan(self.proj, "t1", "codex", ["--skip-git-repo-check"])
        self.assertIn("Do the thing.", plan.stdin)
        self.assertNotIn("TITLE_SENTINEL", plan.stdin)
        self.assertIn("--skip-git-repo-check", plan.argv)
        with self.assertRaises(ContractError):
            run.resolve_plan(self.proj, "t1", "codex", ["--full-auto"])
        with self.assertRaises(ContractError):
            run.resolve_plan(self.proj, "t1", "unknown", [])
        with self.assertRaises(ShitError):
            run.resolve_plan(self.proj, "missing", "codex", [])
        path = self.repo / ".shit" / "briefs" / "t1.md"
        path.write_text("invalid")
        with self.assertRaises(ContractError):
            run.resolve_plan(self.proj, "t1", "codex", [])
        path.write_bytes(b"x" * (brief.MAX_BYTES + 1))
        with self.assertRaises(ShitError):
            run.resolve_plan(self.proj, "t1", "codex", [])
        path.rename(path.with_suffix(".missing"))
        with self.assertRaises(ShitError):
            run.resolve_plan(self.proj, "t1", "codex", [])

    def test_export_exactness_and_secret(self):
        original = adapters.get("codex")
        nasty = "space ; $(touch nope) 'quoted'"

        class Tiny(type(original)):
            def command(self, fields, prompt, extra):
                return ("tool", nasty, *extra), prompt

        old = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, old)

        def invoke(*args):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["run", "t1", "--adapter", "codex", *args])
            return code, out.getvalue(), err.getvalue()

        with (
            patch("shit.run.adapters.get", return_value=Tiny()),
            patch.dict(os.environ, {"SECRET_TEST": "secret-value"}),
        ):
            code, encoded, _ = invoke("--json", "--override=--skip-git-repo-check")
            alias_code, alias, _ = invoke(
                "--dry-run", "--json", "--override=--skip-git-repo-check"
            )
            plain_code, plain, _ = invoke("--override=--skip-git-repo-check")
        self.assertEqual((code, alias_code, plain_code), (0, 0, 0))
        self.assertEqual(encoded, alias)
        data = json.loads(encoded)
        self.assertEqual(data["argv"], ["tool", nasty, "--skip-git-repo-check"])
        self.assertEqual(
            [json.loads(line) for line in plain.splitlines()[1:4]], data["argv"]
        )
        self.assertEqual(data["cwd"], str(self.repo))
        self.assertTrue(data["stdin"])
        plan = run.resolve_plan(self.proj, "t1", "codex", [])
        self.assertEqual(data["stdin_bytes"], len(plan.stdin.encode()))
        self.assertIn("Do the thing.", plan.stdin)
        self.assertNotIn("Do the thing.", str(data["argv"]))
        self.assertEqual(data["timeout"], 600)
        self.assertEqual(data["overrides"], ["--skip-git-repo-check"])
        self.assertIn("PATH", data["environment"])
        self.assertNotIn("SECRET_TEST", encoded)
        self.assertNotIn("secret-value", encoded + plain)

    def test_configured_timeout_bounds(self):
        from shit import config

        for value in (1, 86400):
            with patch(
                "shit.run.config.read_in",
                return_value={
                    "run": {"timeout": value},
                    "store": {"backend": "sqlite", "busy_timeout_ms": 60000},
                },
            ):
                self.assertEqual(
                    run.resolve_plan(self.proj, "t1", "codex", []).timeout, value
                )
        for value in (0, 86401, True):
            with self.assertRaises(ContractError):
                config._check_value("run_timeout", value)
