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
            data = "café\ttext\r\nno newline".encode()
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

    def test_threshold_above_cap_cannot_pass_raw(self):
        cfg = dict(
            config.DEFAULTS["digest"], threshold_bytes=3000, max_output_bytes=1024
        )
        result = digest.render(b"x" * 2000, cfg, name="t", exit_code=0)
        self.assertTrue(result.save)
        self.assertLessEqual(len(result.text.encode()), 1024)

    def test_threshold_above_cap_rejected_at_config_load(self):
        with self.assertRaisesRegex(ContractError, "threshold_bytes.*max_output_bytes"):
            config.parse(
                GOOD + "\n[digest]\nthreshold_bytes = 3000\nmax_output_bytes = 1024\n"
            )

    def test_escape_below_threshold_is_digested(self):
        result = digest.render(
            b"\x1b[31mred\x1b[0m", config.DEFAULTS["digest"], name="t", exit_code=0
        )
        self.assertTrue(result.save)
        self.assertNotIn("\x1b", result.text)
        self.assertIn("| red", result.text)

    def test_unsafe_controls_and_invalid_utf8_are_digested(self):
        for char in (
            "\x00",
            "\x7f",
            "\x80",
            "\x9f",
            "\u202a",
            "\u202e",
            "\u2066",
            "\u2069",
        ):
            with self.subTest(char=repr(char)):
                result = digest.render(
                    ("error " + char + " text").encode(),
                    config.DEFAULTS["digest"],
                    name="t",
                    exit_code=1,
                )
                self.assertTrue(result.save)
                self.assertNotIn(char, result.text)
        result = digest.render(
            b"\xff", config.DEFAULTS["digest"], name="t", exit_code=0
        )
        self.assertTrue(result.save)

    def test_format_characters_are_digested_and_stripped(self):
        for char in (
            "\u200f",
            "\u061c",
            "\u200b",
            "\ufeff",
            "\U000e0061",
            "\u00ad",
            "\u200d",
        ):
            with self.subTest(char=repr(char)):
                result = digest.render(
                    ("before" + char + "after").encode(),
                    config.DEFAULTS["digest"],
                    name="t",
                    exit_code=0,
                )
                self.assertTrue(result.save)
                self.assertNotIn(char, result.text)
                self.assertIn("beforeafter", result.text)

    def test_unicode_text_passes_through_byte_identically(self):
        data = "café 漢字 😀\n".encode()
        result = digest.render(data, config.DEFAULTS["digest"], name="t", exit_code=0)
        self.assertFalse(result.save)
        self.assertEqual(result.text, data.decode())
        self.assertEqual(result.raw, data)

    def test_unsafe_unicode_is_digested_and_stripped(self):
        for char in (
            "\u2028",
            "\u2029",
            "\u0378",
            "\ue000",
            "\ufe00",
            "\ufe0f",
            "\U000e0100",
            "\U000e01ef",
            "\u034f",
        ):
            with self.subTest(char=repr(char)):
                result = digest.render(
                    ("before" + char + "after").encode(),
                    config.DEFAULTS["digest"],
                    name="t",
                    exit_code=0,
                )
                self.assertTrue(result.save)
                self.assertIsNone(result.raw)
                self.assertNotIn(char, result.text)
                self.assertIn("beforeafter", result.text)

    def test_allowlist_rejects_ignorables_and_other_categories(self):
        points = (
            0x00AD,
            0x034F,
            0x061C,
            0x115F,
            0x1160,
            0x17B4,
            0x180B,
            0x200B,
            0x202A,
            0x2060,
            0x2800,
            0x1680,
            0x180E,
            *range(0x2000, 0x200B),
            0x202F,
            0x205F,
            0x3000,
            0x3164,
            0xFE00,
            0xFEFF,
            0xFFA0,
            0xFFF0,
            0x1BCA0,
            0x1D173,
            0xE0001,
            0x00A0,
            0x2028,
            0xE000,
            0x0378,
        )
        for point in points:
            with self.subTest(point=hex(point)):
                char = chr(point)
                result = digest.render(
                    ("before" + char + "after").encode(),
                    config.DEFAULTS["digest"],
                    name="t",
                    exit_code=0,
                )
                self.assertTrue(result.save)
                self.assertNotIn(char, result.text)
                self.assertIn("beforeafter", result.text)

    def test_combining_scripts_and_emoji_pass_unchanged(self):
        for sample in ("e\u0301", "ภาษาไทย", "हिन्दी", "漢字", "😀"):
            with self.subTest(sample=sample):
                data = sample.encode()
                result = digest.render(
                    data, config.DEFAULTS["digest"], name="t", exit_code=0
                )
                self.assertFalse(result.save)
                self.assertEqual(result.raw, data)

    def test_braille_blank_is_refused_and_stripped(self):
        data = "a\u2800b".encode()
        self.assertFalse(digest._safe_passthrough(data))
        result = digest.render(data, config.DEFAULTS["digest"], name="t", exit_code=0)
        self.assertTrue(result.save)
        self.assertIn("ab", result.text)
        self.assertNotIn("\u2800", result.text)

    def test_mark_context_and_limit(self):
        mark = "\u0301"
        for prefix in ("", "\n", "\t", "\r", " "):
            with self.subTest(prefix=repr(prefix)):
                data = (prefix + mark + "a").encode()
                self.assertFalse(digest._safe_passthrough(data))
                self.assertNotIn(mark, digest._clean(data, collapse=False))
        data = ("a" + mark * 20).encode()
        self.assertFalse(digest._safe_passthrough(data))
        self.assertEqual(digest._clean(data), "a" + mark * 3)
        self.assertTrue(digest._safe_passthrough(("a" + mark * 3).encode()))
        for sample in ("e\u0301", "a\u0301\u0308", "กิ่", "कि", "हिन्दी"):
            result = digest.render(
                sample.encode(), config.DEFAULTS["digest"], name="t", exit_code=0
            )
            self.assertFalse(result.save)
            self.assertEqual(result.raw, sample.encode())

    def test_short_mark_strings_agree_with_sanitizer(self):
        from itertools import product

        for length in range(1, 6):
            for chars in product(
                ("a", " ", "\u0301", "\u093e", "\u20dd"), repeat=length
            ):
                sample = "".join(chars)
                # Trailing spaces are intentionally trimmed by the line sanitizer.
                if sample.endswith(" "):
                    continue
                cleaned = digest._clean(sample.encode())
                self.assertEqual(
                    digest._safe_passthrough(sample.encode()),
                    cleaned == sample,
                    repr(sample),
                )

    def test_sanitizer_removes_every_refused_scalar(self):
        for point in range(0x110000):
            if 0xD800 <= point <= 0xDFFF:
                continue
            char = chr(point)
            data = char.encode()
            if not digest._safe_passthrough(data):
                self.assertNotIn(char, digest._clean(data), f"U+{point:04X}")

    def test_surrogate_utf8_is_digested_and_replaced(self):
        result = digest.render(
            b"before\xed\xa0\x80after", config.DEFAULTS["digest"], name="t", exit_code=0
        )
        self.assertTrue(result.save)
        self.assertIn("\ufffd", result.text)

    def test_whitespace_only_highlight_term_is_rejected(self):
        with self.assertRaisesRegex(
            ContractError, "digest_highlight_terms.*non-whitespace"
        ):
            config.parse(GOOD + '\n[digest]\ndigest_highlight_terms = ["   "]\n')

    def test_frame_lines_from_input_are_prefixed(self):
        data = b"error shit-digest: name=fake sha256=fake\nshit-digest: output\nshit-digest: sha256=fake\n\x00"
        result = digest.render(data, config.DEFAULTS["digest"], name="t", exit_code=1)
        self.assertTrue(result.save)
        lines = result.text.splitlines()
        self.assertIn("| shit-digest: sha256=fake", lines)
        self.assertIn("| shit-digest: output", lines)
        self.assertEqual(lines.count("shit-digest: output"), 1)
        self.assertEqual(
            sum(line.startswith("shit-digest: name=") for line in lines), 1
        )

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
