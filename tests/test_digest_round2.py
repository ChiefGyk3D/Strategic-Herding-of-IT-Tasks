import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import _bootstrap  # noqa: F401
from test_config import GOOD

from shit import config, digest, project
from shit.errors import ContractError


class DigestRoundThree(unittest.TestCase):
    def test_exact_passthrough_and_no_store(self):
        with TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", tmp], check=True)
            project.Project.init(tmp).close()
            data = b"\xff\x00\r\nno newline"
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
            run = subprocess.run(
                [sys.executable, "-m", "shit.cli", "digest"],
                input=data,
                cwd=tmp,
                env=env,
                capture_output=True,
                check=False,
            )
            self.assertEqual((run.returncode, run.stdout), (0, data))
            self.assertFalse((Path(tmp) / ".shit/digests").exists())

    def test_terms_and_cap(self):
        cfg = dict(
            config.DEFAULTS["digest"],
            threshold_bytes=1,
            max_output_bytes=1024,
            digest_highlight_terms=["CUSTOM"],
        )
        data = (
            b"head\n"
            + b"noise\n" * 300
            + b"CUSTOM alert\nerror removed\n"
            + b"noise\n" * 300
        )
        result = digest.render(data, cfg, name="t", exit_code=1)
        self.assertIn("| CUSTOM alert", result.text.split("shit-digest: output")[0])
        self.assertNotIn("error removed", result.text.split("shit-digest: output")[0])
        self.assertLessEqual(len(result.text.encode()), 1024)
        result = digest.render(b"\xff" * 9000 + b"CUSTOM", cfg, name="t", exit_code=1)
        self.assertNotIn("first-failures", result.text)
        self.assertLessEqual(len(result.text.encode()), 1024)

    def test_invalid_terms(self):
        for value in (
            '[""]',
            '["bad\\tterm"]',
            '["' + "a" * 129 + '"]',
            "[" + ",".join(['"a"'] * 65) + "]",
            "1",
        ):
            with self.subTest(value=value), self.assertRaises(ContractError):
                config.parse(
                    GOOD + "\n[digest]\ndigest_highlight_terms = " + value + "\n"
                )

    def test_invalid_config_does_not_read_input(self):
        with TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", tmp], check=True)
            project.Project.init(tmp).close()
            (Path(tmp) / "config.toml").write_text(
                GOOD + '\n[digest]\ndigest_highlight_terms = [""]\n'
            )
            old = os.getcwd()
            os.chdir(tmp)
            self.addCleanup(os.chdir, old)
            from shit import cli

            stream = mock.Mock()
            out, err = io.StringIO(), io.StringIO()
            with (
                mock.patch("sys.stdin", type("Input", (), {"buffer": stream})()),
                mock.patch("sys.stdout", out),
                mock.patch("sys.stderr", err),
            ):
                code = cli.main(["digest"])
            self.assertNotEqual(code, 0)
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue())
            stream.read.assert_not_called()

    def test_read_and_save_fail_visibly(self):
        with TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", tmp], check=True)
            project.Project.init(tmp).close()
            old = os.getcwd()
            os.chdir(tmp)
            self.addCleanup(os.chdir, old)
            from contextlib import redirect_stderr, redirect_stdout

            from shit import cli

            class Input:
                buffer = mock.Mock()

            out, err = io.StringIO(), io.StringIO()
            Input.buffer.read.side_effect = OSError("private")
            with (
                mock.patch("sys.stdin", Input()),
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                code = cli.main(["digest"])
            self.assertNotEqual(code, 0)
            self.assertTrue(err.getvalue())
            self.assertNotIn("private", err.getvalue())
            out, err = io.StringIO(), io.StringIO()
            with (
                mock.patch(
                    "sys.stdin",
                    type("Input", (), {"buffer": io.BytesIO(b"x" * 3000)})(),
                ),
                mock.patch.object(
                    project.Project, "create_exclusive", side_effect=OSError("private")
                ),
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                code = cli.main(["digest"])
            self.assertNotEqual(code, 0)
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue())


if __name__ == "__main__":
    unittest.main()
