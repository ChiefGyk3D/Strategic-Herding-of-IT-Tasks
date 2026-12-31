"""Tests for the project configuration contract (templates/config.toml, shit/config.py). Standard library only.

Run: python3 -m unittest discover -s tests -v

Each rule has a case that is accepted and a case that is refused, so a guard that stops biting shows up.
Refusals are checked by exit code (docs/exit-codes.md): 3 record rejected, 7 input limit.
"""

import re
import unittest

import _bootstrap

from shit import config
from shit.errors import ContractError

ROOT = _bootstrap.ROOT
TEMPLATES = ROOT / "templates"

GOOD = """\
schema_version = 1

[project]
name = "example-project"

[tracker]
repository = "example-owner/example-repo"

[roles]
names = ["implementer", "reviewer", "researcher", "planner"]

[review]
destination = "reviewer role, report to the lead"

[storage]
root = ".shit"

[log]
file = ".shit/events.jsonl"

[privacy]
scan = true

[local_model]
context_tokens = 32768
"""


def code_of(fn, *args):
    try:
        fn(*args)
    except ContractError as e:
        return e.code
    return None


WATCH = """
[merge_watch]
gate = "CI green"
method = "squash"
forge_cli = "fake-forge"
required_checks = ["CI green"]
"""


class ApprovalConfigTests(unittest.TestCase):
    def test_prompt_timeout_seconds(self):
        self.assertEqual(config.parse(GOOD)["approval"]["prompt_timeout_seconds"], 60)
        prefix = GOOD + "\n[approval]\nprompt_timeout_seconds = "
        for seconds in (1, 300):
            with self.subTest(seconds=seconds):
                approval = config.parse(prefix + str(seconds))["approval"]
                self.assertEqual(approval["prompt_timeout_seconds"], seconds)
        for value in ("0", "-1", "301", "true", "1.0", '"60"'):
            with self.subTest(value=value):
                self.assertEqual(code_of(config.parse, prefix + value), 3)

    def test_non_interactive_defaults_off(self):
        for suffix in ("", "\n[approval]\nno_key_ack_days = 30"):
            with self.subTest(suffix=suffix):
                self.assertIs(
                    config.parse(GOOD + suffix)["approval"]["non_interactive"], False
                )

    def test_non_interactive_requires_boolean(self):
        prefix = GOOD + "\n[approval]\nnon_interactive = "
        for value, expected in (("true", True), ("false", False)):
            with self.subTest(value=value):
                approval = config.parse(prefix + value)["approval"]
                self.assertIs(approval["non_interactive"], expected)
        for value in ('"true"', '"false"', "1", "0", "[]", "{}"):
            with self.subTest(value=value):
                self.assertEqual(code_of(config.parse, prefix + value), 3)


class TextGuardConfigTests(unittest.TestCase):
    def test_allowed_reasons_are_bounded_ascii_words(self):
        prefix = GOOD + "\n[text_guard]\nallowed_reasons = "
        words = ["a" * 32] + [f"word{i}" for i in range(31)]
        parsed = config.parse(prefix + repr(words))
        self.assertEqual(parsed["text_guard"]["allowed_reasons"], words)
        for value in ([], [1], [""], ["\u017fecurity"], ["a" * 33], words + ["extra"]):
            with self.subTest(value=value), self.assertRaises(ContractError):
                config.parse(prefix + repr(value))


class MergeWatchTests(unittest.TestCase):
    def test_valid_and_defaults(self):
        watch = config.parse(GOOD + WATCH)["merge_watch"]
        self.assertEqual((watch["threads"], watch["wait_seconds"]), ("refuse", 60))
        self.assertEqual(
            config.parse(GOOD + WATCH + 'env_pass = ["TOKEN"]\n')["merge_watch"][
                "env_pass"
            ],
            ["TOKEN"],
        )

    def test_protected_path_validation(self):
        self.assertEqual(config.parse(GOOD + WATCH)["merge_watch"]["protect_paths"], [])
        self.assertEqual(
            config.parse(GOOD + WATCH + 'protect_paths = ["a/b", "dir/"]\n')[
                "merge_watch"
            ]["protect_paths"],
            ["a/b", "dir/"],
        )
        values = [
            "1",
            "[1]",
            '[""]',
            '["/a"]',
            '["a//b"]',
            '["a/../b"]',
            '["é"]',
            '["a\\u0000b"]',
            '["' + "x" * 201 + '"]',
            '["a", "a"]',
            "[" + ",".join('"x' + str(i) + '"' for i in range(65)) + "]",
        ]
        for value in values:
            with self.subTest(value=value), self.assertRaises(ContractError):
                config.parse(GOOD + WATCH + "protect_paths = " + value + "\n")

    def test_grammar_defaults_and_coverage(self):
        off = config.parse(GOOD + WATCH)["merge_watch"]
        self.assertEqual(off["gate_files"], [])
        self.assertNotIn("grammar_interpreters", off)
        for key in (
            "grammar_flags",
            "grammar_setup_installers",
            "grammar_max_bytes",
            "grammar_max_lines",
        ):
            self.assertNotIn(key, off)
        for protected in ("a/b.yml", "a/", "a/./b.yml", "./"):
            watch = config.parse(
                GOOD
                + WATCH
                + f'protect_paths = ["{protected}"]\ngate_files = ["a/b.yml"]\n'
            )["merge_watch"]
            self.assertEqual(watch["grammar_interpreters"], ["python3", "bash"])
            self.assertEqual(watch["grammar_flags"], ["-e"])
            self.assertEqual(watch["grammar_setup_installers"], [])
            self.assertEqual(
                (watch["grammar_max_bytes"], watch["grammar_max_lines"]), (65536, 2000)
            )
        for protected in (
            "",
            'protect_paths = ["ab/"]\n',
            'protect_paths = ["config.toml", "scripts/merge_watch.py"]\n',
        ):
            with (
                self.subTest(protected=protected),
                self.assertRaises(ContractError) as error,
            ):
                config.parse(GOOD + WATCH + protected + 'gate_files = ["a/b.yml"]\n')
            self.assertEqual(
                str(error.exception), str(error.exception).replace("a/b.yml", "")
            )

    def test_grammar_lists(self):
        cases = {
            "gate_files": [
                1,
                [1],
                [""],
                ["/a"],
                ["a//b"],
                ["a/../b"],
                ["a/"],
                ["."],
                ["a/."],
                ["./"],
                ["é"],
                ["a\x00b"],
                ["x" * 201],
                ["a", "a"],
                [str(i) for i in range(17)],
            ],
            "grammar_interpreters": [
                1,
                [1],
                ["Bad"],
                ["a_b"],
                ["x" * 65],
                ["a", "a"],
                [str(i) for i in range(17)],
            ],
            "grammar_flags": [
                1,
                [1],
                ["e"],
                ["-"],
                ["--"],
                ["-a_b"],
                ["-" + "a" * 64],
                ["-e", "-e"],
                ["-" + str(i) for i in range(17)],
                *[
                    [flag]
                    for flag in (
                        "-ex",
                        "-mfoo",
                        "-cpass",
                        "--foo=bar",
                        "--Upper",
                        "-W",
                        "-X",
                        "-O",
                        "-p",
                        "-c",
                        "-m",
                        "-s",
                        "-i",
                        "--command",
                        "--module",
                        "--rcfile",
                        "--init-file",
                    )
                ],
            ],
            "grammar_setup_installers": [
                1,
                [1],
                ["Bad"],
                ["a_b"],
                ["x" * 65],
                ["a", "a"],
                [str(i) for i in range(9)],
            ],
        }
        for kind, values in cases.items():
            for value in values:
                with self.subTest(kind=kind, value=value):
                    self.assertEqual(code_of(config._check_value, kind, value), 3)
        for kind, value in (
            ("gate_files", ["a/b"]),
            ("grammar_interpreters", ["python3"]),
            ("grammar_flags", ["-e", "-x", "-u", "-9", "--quiet", "--no-cache"]),
            ("grammar_setup_installers", ["apt-get"]),
        ):
            self.assertEqual(config._check_value(kind, value), value)
        with self.assertRaises(ContractError):
            config.parse(GOOD + WATCH + "grammar_unknown = []\n")

    def test_setup_installer_closed_set(self):
        allowed = ("apt", "apt-get", "aptitude", "dnf", "yum", "zypper", "apk")
        for name in allowed:
            self.assertEqual(
                config._check_value("grammar_setup_installers", [name]), [name]
            )
        for name in ("python3", "bash", "env", "/usr/bin/apt-get", "sudo", "", "pip"):
            with self.subTest(name=name), self.assertRaises(ContractError) as error:
                config._check_value("grammar_setup_installers", [name])
            self.assertIn("apt-get", str(error.exception))

    def test_grammar_denied_entries_and_allowed_defaults(self):
        flags = (
            "-c",
            "-m",
            "-s",
            "-i",
            "-W",
            "-X",
            "-O",
            "-p",
            "--command",
            "--module",
            "--rcfile",
            "--init-file",
            "-n",
            "-h",
            "-V",
            "--help",
            "--version",
            "--check",
            "--dry-run",
            "--noexec",
            "--syntax-only",
            "--compile",
            "--list",
            "-l",
            "-t",
            "-D",
            "-d",
        )
        interpreters = (
            "true",
            "false",
            "echo",
            "cat",
            "test",
            "printf",
            "exit",
            ":",
            "read",
            "type",
            "command",
            "builtin",
            "env",
            "sudo",
            "time",
            "nice",
            "nohup",
            "xargs",
            "timeout",
            "eval",
            "exec",
            "source",
            ".",
            "sh/bash",
            "python3.11",
        )
        for kind, entries in (
            ("grammar_flags", flags),
            ("grammar_interpreters", interpreters),
        ):
            for entry in entries:
                with self.subTest(kind=kind, entry=entry):
                    self.assertEqual(
                        code_of(config._check_value, kind, [entry]), 3, entry
                    )
        for kind, entries in (
            ("grammar_flags", ["-e", "-x", "-u", "-v", "--quiet"]),
            ("grammar_interpreters", ["python3", "bash", "perl"]),
        ):
            for entry in entries:
                with self.subTest(kind=kind, entry=entry):
                    self.assertEqual(config._check_value(kind, [entry]), [entry])
        watch = config.parse(
            GOOD + WATCH + 'protect_paths = ["a/"]\ngate_files = ["a/b.yml"]\n'
        )["merge_watch"]
        for kind in ("grammar_flags", "grammar_interpreters"):
            self.assertEqual(config._check_value(kind, watch[kind]), watch[kind])

    def test_grammar_limits(self):
        for kind, low, high in (
            ("grammar_max_bytes", 1024, 262144),
            ("grammar_max_lines", 10, 20000),
        ):
            for value in (True, False, 1.5, "1000", low - 1, high + 1):
                with self.subTest(kind=kind, value=value):
                    self.assertEqual(code_of(config._check_value, kind, value), 3)
            for value in (low, high):
                self.assertEqual(config._check_value(kind, value), value)

    def test_check_list_guards_independently(self):
        for value in ([], ["CI green"] + [f"x{i}" for i in range(64)]):
            with self.subTest(value=value):
                self.assertEqual(code_of(config._check_value, "check_names", value), 3)

    def test_invalid_settings(self):
        cases = []
        for line in WATCH.splitlines()[2:]:
            cases.append(
                ("missing " + line.split(" =")[0], WATCH.replace(line + "\n", ""))
            )
        for key, values in {
            "gate": ["1", '"bad!"', '"other"', '"' + "a" * 101 + '"'],
            "method": ["1", '"invalid"'],
            "forge_cli": ["1", '"Bad"', '"a' + "b" * 64 + '"'],
            "required_checks": [
                "1",
                "[]",
                '["CI green", "CI green"]',
                '["CI green",' + ",".join(f'"x{i}"' for i in range(64)) + "]",
                '["CI green", "bad!"]',
                '["CI green", 1]',
            ],
        }.items():
            line = next(
                line for line in WATCH.splitlines() if line.startswith(key + " =")
            )
            for value in values:
                cases.append(
                    (key + " " + value, WATCH.replace(line, key + " = " + value))
                )
        for key, values in {
            "wait_seconds": ["0", "3601", "1.5", "true"],
            "threads": ["1", '"invalid"'],
            "env_pass": [
                "1",
                '["LD_PRELOAD"]',
                '["PYTHONPATH"]',
                '["PATH"]',
                '["HOME"]',
                '["lower"]',
                '["1BAD"]',
                '["BAD-NAME"]',
                '["' + "A" * 65 + '"]',
                "[1]",
                '["TOKEN", "TOKEN"]',
                "[" + ",".join(f'"X{i}"' for i in range(33)) + "]",
            ],
            "unknown": ["true"],
        }.items():
            for value in values:
                cases.append((key + " " + value, WATCH + key + " = " + value + "\n"))
        cases.append(("repository", WATCH))
        for label, watch in cases:
            with self.subTest(label=label):
                base = (
                    GOOD.replace("example-owner/example-repo", "-bad/repo")
                    if label == "repository"
                    else GOOD
                )
                self.assertEqual(code_of(config.parse, base + watch), 3)


class ConfigValidTests(unittest.TestCase):
    def test_valid_file_passes(self):
        parsed = config.parse(GOOD)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["project"]["name"], "example-project")
        self.assertEqual(parsed["tracker"]["repository"], "example-owner/example-repo")
        self.assertEqual(
            parsed["roles"]["names"],
            ["implementer", "reviewer", "researcher", "planner"],
        )
        self.assertEqual(parsed["storage"]["root"], ".shit")
        self.assertEqual(parsed["log"]["file"], ".shit/events.jsonl")
        self.assertIs(parsed["privacy"]["scan"], True)
        self.assertEqual(parsed["local_model"]["context_tokens"], 32768)

    def test_repository_component_rules(self):
        for name in ("-repo", ".", ".."):
            with self.subTest(name=name):
                self.assertEqual(
                    code_of(
                        config.parse,
                        GOOD.replace("example-owner/example-repo", "owner/" + name),
                    ),
                    3,
                )
        for name in (".github", "my.repo", "a_b"):
            with self.subTest(name=name):
                self.assertEqual(
                    config.parse(
                        GOOD.replace("example-owner/example-repo", "owner/" + name)
                    )["tracker"]["repository"],
                    "owner/" + name,
                )

    def test_64k_is_the_only_opt_in_window(self):
        self.assertEqual(
            config.parse(GOOD.replace("32768", "65536"))["local_model"][
                "context_tokens"
            ],
            65536,
        )
        for bad in ("131072", "16384", "4096"):
            with self.subTest(bad=bad):
                self.assertEqual(code_of(config.parse, GOOD.replace("32768", bad)), 3)

    def test_privacy_scan_missing_fails_closed_to_on(self):
        parsed = config.parse(GOOD.replace("[privacy]\nscan = true\n", ""))
        self.assertIs(parsed["privacy"]["scan"], True)

    def test_privacy_scan_may_be_turned_off_explicitly(self):
        parsed = config.parse(GOOD.replace("scan = true", "scan = false"))
        self.assertIs(parsed["privacy"]["scan"], False)

    def test_model_output_defaults_are_fail_closed(self):
        self.assertEqual(
            config.parse(GOOD)["model_output"],
            {
                "max_bytes": 65536,
                "max_depth": 20,
                "allow_links": False,
                "allow_markup": False,
                "on_reject": "block",
            },
        )

    def test_model_output_settings_are_configurable(self):
        parsed = config.parse(
            GOOD
            + "\n[model_output]\nmax_bytes = 4096\nmax_depth = 8\n"
            + 'allow_links = true\nallow_markup = true\non_reject = "flag"\n'
        )
        self.assertEqual(parsed["model_output"]["max_bytes"], 4096)
        self.assertEqual(parsed["model_output"]["max_depth"], 8)
        self.assertIs(parsed["model_output"]["allow_links"], True)
        self.assertIs(parsed["model_output"]["allow_markup"], True)
        self.assertEqual(parsed["model_output"]["on_reject"], "flag")


class ConfigRejectionTests(unittest.TestCase):
    def test_unknown_top_level_key_is_rejected(self):
        self.assertEqual(
            code_of(
                config.parse,
                GOOD.replace("schema_version = 1\n", "schema_version = 1\nextra = 1\n"),
            ),
            3,
        )

    def test_unknown_key_inside_a_table_is_rejected(self):
        self.assertEqual(
            code_of(
                config.parse, GOOD.replace("scan = true", "scan = true\nextra = 1")
            ),
            3,
        )

    def test_unknown_model_output_key_is_rejected(self):
        self.assertEqual(
            code_of(config.parse, GOOD + "\n[model_output]\nunknown = true\n"), 3
        )

    def test_wrong_model_output_types_and_values_are_rejected(self):
        cases = (
            'max_bytes = "4096"',
            "max_depth = true",
            'allow_links = "false"',
            'allow_markup = "false"',
            'on_reject = "allow"',
            "max_bytes = 0",
            "max_depth = 0",
        )
        for setting in cases:
            with self.subTest(setting=setting):
                self.assertEqual(
                    code_of(config.parse, GOOD + f"\n[model_output]\n{setting}\n"),
                    3,
                )

    def test_unknown_table_is_rejected(self):
        self.assertEqual(code_of(config.parse, GOOD + "\n[surprise]\nx = 1\n"), 3)

    def test_wrong_type_is_rejected(self):
        cases = {
            "schema_version as string": GOOD.replace(
                "schema_version = 1", 'schema_version = "1"'
            ),
            "schema_version as boolean": GOOD.replace(
                "schema_version = 1", "schema_version = true"
            ),
            "scan as string": GOOD.replace("scan = true", 'scan = "true"'),
            "context_tokens as string": GOOD.replace(
                "context_tokens = 32768", 'context_tokens = "32768"'
            ),
            "roles as string": GOOD.replace(
                'names = ["implementer", "reviewer", "researcher", "planner"]',
                'names = "implementer"',
            ),
            "name as integer": GOOD.replace('name = "example-project"', "name = 7"),
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                self.assertEqual(code_of(config.parse, text), 3)

    def test_missing_schema_version_is_rejected(self):
        self.assertEqual(
            code_of(config.parse, GOOD.replace("schema_version = 1\n", "")), 3
        )

    def test_unknown_schema_version_is_rejected(self):
        self.assertEqual(
            code_of(
                config.parse, GOOD.replace("schema_version = 1", "schema_version = 2")
            ),
            3,
        )

    def test_missing_required_key_is_rejected(self):
        self.assertEqual(
            code_of(
                config.parse,
                GOOD.replace('destination = "reviewer role, report to the lead"\n', ""),
            ),
            3,
        )

    def test_duplicate_key_is_rejected(self):
        self.assertEqual(
            code_of(
                config.parse,
                GOOD.replace('name = "example-project"', 'name = "a"\nname = "b"'),
            ),
            3,
        )

    def test_invalid_toml_is_rejected(self):
        self.assertEqual(code_of(config.parse, "schema_version = "), 3)

    def test_storage_must_be_the_fixed_root(self):
        for bad in ("/etc", "../outside", "~/.shit", ".shit/../x", "other"):
            with self.subTest(bad=bad):
                self.assertEqual(
                    code_of(
                        config.parse, GOOD.replace('root = ".shit"', f'root = "{bad}"')
                    ),
                    3,
                )

    def test_log_must_stay_under_the_fixed_root(self):
        for bad in (
            "/var/log/events.jsonl",
            ".shit/../events.jsonl",
            "events.jsonl",
            ".shit/a b.jsonl",
        ):
            with self.subTest(bad=bad):
                self.assertEqual(
                    code_of(
                        config.parse,
                        GOOD.replace('file = ".shit/events.jsonl"', f'file = "{bad}"'),
                    ),
                    3,
                )

    def test_tracker_reference_must_name_owner_and_repo(self):
        for bad in ("example-repo", "owner/repo#10", "owner/repo/extra"):
            with self.subTest(bad=bad):
                self.assertEqual(
                    code_of(
                        config.parse,
                        GOOD.replace('"example-owner/example-repo"', f'"{bad}"'),
                    ),
                    3,
                )

    def test_role_names_must_be_slugs(self):
        self.assertEqual(
            code_of(config.parse, GOOD.replace('"planner"', '"Planner"')), 3
        )

    def test_unfilled_placeholder_is_rejected(self):
        self.assertEqual(
            code_of(
                config.parse, GOOD.replace('"example-project"', '"<project name>"')
            ),
            3,
        )

    def test_hostile_character_is_rejected(self):
        zero_width_space = chr(0x200B)
        self.assertEqual(
            code_of(
                config.parse,
                GOOD.replace(
                    "example-project", "example" + zero_width_space + "-project"
                ),
            ),
            3,
        )

    def test_non_text_input_is_rejected(self):
        self.assertEqual(code_of(config.parse, b"schema_version = 1"), 3)

    def test_error_message_never_echoes_the_value(self):
        secret = "SECRET-VALUE-123"
        try:
            config.parse(
                GOOD.replace('"example-project"', f'"{secret}"').replace(
                    "scan = true", f'scan = "{secret}"'
                )
            )
        except ContractError as e:
            self.assertNotIn(secret, str(e))
        else:
            self.fail("expected a rejection")


class ConfigSizeTests(unittest.TestCase):
    def test_oversize_file_is_rejected_with_the_limit_code(self):
        text = GOOD + "#" + "x" * config.MAX_BYTES
        self.assertEqual(code_of(config.parse, text), 7)

    def test_file_at_the_limit_is_not_rejected_for_size(self):
        text = GOOD + "#" + "x" * (config.MAX_BYTES - len(GOOD.encode("utf-8")) - 1)
        self.assertEqual(len(text.encode("utf-8")), config.MAX_BYTES)
        self.assertEqual(config.parse(text)["schema_version"], 1)


class ConfigLimitsTests(unittest.TestCase):
    LIMITS = '\n[limits]\ninstruction_max_bytes = 8000\nlisted_roles_max = 6\non_exceed = "fail"\n'

    def test_limits_parse(self):
        self.assertEqual(
            config.parse(GOOD + self.LIMITS)["limits"],
            {"instruction_max_bytes": 8000, "listed_roles_max": 6, "on_exceed": "fail"},
        )

    def test_absent_limits_leave_sizes_unset_and_mode_warn(self):
        self.assertEqual(config.parse(GOOD)["limits"], {"on_exceed": "warn"})

    def test_bad_limit_values_are_rejected(self):
        for bad in ("0", "-1", "true", "1.5", '"9"', "10000001"):
            with self.subTest(bad=bad):
                text = GOOD + f"\n[limits]\ninstruction_max_bytes = {bad}\n"
                self.assertEqual(code_of(config.parse, text), 3)

    def test_bad_mode_and_unknown_limit_key_are_rejected(self):
        self.assertEqual(
            code_of(config.parse, GOOD + '\n[limits]\non_exceed = "ignore"\n'), 3
        )
        self.assertEqual(code_of(config.parse, GOOD + "\n[limits]\nsurprise = 1\n"), 3)

    def test_template_documents_limits_as_comments(self):
        text = (TEMPLATES / "config.toml").read_text(encoding="utf-8")
        for key in ("instruction_max_bytes", "listed_roles_max", "on_exceed"):
            self.assertRegex(text, rf"(?m)^# {key} = ")


class ConfigStoreTests(unittest.TestCase):
    def test_backend_defaults_to_sqlite_and_refuses_removed_file_protocol(self):
        self.assertEqual(config.parse(GOOD)["store"]["backend"], "sqlite")
        parsed = config.parse(GOOD + '\n[store]\nbackend = "sqlite"\n')
        self.assertEqual(parsed["store"]["backend"], "sqlite")
        for bad in ('"files"', '"other"', "true", "1"):
            with self.subTest(bad=bad):
                self.assertEqual(
                    code_of(config.parse, GOOD + f"\n[store]\nbackend = {bad}\n"), 3
                )

    def test_default_wait_matches_the_store(self):
        from shit import store

        self.assertEqual(
            config.parse(GOOD)["store"],
            {"backend": "sqlite", "busy_timeout_ms": store.DEFAULT_BUSY_TIMEOUT_MS},
        )
        self.assertEqual(
            config.parse(GOOD + "\n[store]\nbusy_timeout_ms = 0\n")["store"][
                "busy_timeout_ms"
            ],
            0,
        )
        self.assertEqual(
            config.parse(GOOD + "\n[store]\nbusy_timeout_ms = 600000\n")["store"][
                "busy_timeout_ms"
            ],
            store.MAX_BUSY_TIMEOUT_MS,
        )

    def test_bad_wait_values_are_rejected(self):
        for bad in ("-1", "600001", "true", "1.5", '"9"'):
            with self.subTest(bad=bad):
                self.assertEqual(
                    code_of(
                        config.parse, GOOD + f"\n[store]\nbusy_timeout_ms = {bad}\n"
                    ),
                    3,
                )
        self.assertEqual(code_of(config.parse, GOOD + "\n[store]\nsurprise = 1\n"), 3)

    def test_template_documents_the_store_wait_as_a_comment(self):
        text = (TEMPLATES / "config.toml").read_text(encoding="utf-8")
        self.assertRegex(text, r'(?m)^# backend = "sqlite"')
        self.assertRegex(text, r"(?m)^# busy_timeout_ms = 60000")


class ConfigTemplateTests(unittest.TestCase):
    def setUp(self):
        self.text = (TEMPLATES / "config.toml").read_text(encoding="utf-8")

    def test_template_fails_until_every_placeholder_is_filled(self):
        self.assertEqual(code_of(config.parse, self.text), 3)

    def test_template_names_every_key_the_validator_reads(self):
        for key in (
            "schema_version",
            "name",
            "repository",
            "names",
            "destination",
            "root",
            "file",
            "scan",
            "context_tokens",
        ):
            self.assertRegex(self.text, rf"(?m)^{key} = ", key)

    def test_every_key_line_has_a_comment_above_it(self):
        lines = self.text.split("\n")
        for i, line in enumerate(lines):
            if re.match(r"[a-z_]+ = ", line):
                with self.subTest(line=line):
                    self.assertTrue(lines[i - 1].startswith("#"), line)

    def test_template_has_no_vendor_or_person_specific_term(self):
        lower = self.text.lower()
        for term in (
            "claude",
            "sonnet",
            "opus",
            "haiku",
            "codex",
            "copilot",
            "doia",
            "department-of",
            "callsign",
            "hostname",
        ):
            self.assertNotIn(term, lower)

    def test_provenance_says_config_is_new_content_not_imported(self):
        text = (TEMPLATES / "PROVENANCE.md").read_text(encoding="utf-8")
        self.assertRegex(text, r"`config\.toml`[^\n]*NEW content")
        self.assertRegex(text, r"Stage 1 docs")
        self.assertNotRegex(text, r"Not imported: `config\.toml`")


class ConfigBudgetsTests(unittest.TestCase):
    def test_valid_budgets_section_parses_and_roundtrips(self):
        from shit import budgets

        section = """
[budgets]
max_turns = 25
max_tool_calls = 120
max_wall_minutes = 30
max_cost_per_task = 2.5
max_tokens = 50000
max_subagents = 4
max_retries = 3
soft_warn_pct = 80
"""
        parsed = config.parse(GOOD + section)["budgets"]
        self.assertEqual(parsed["max_turns"], 25)
        self.assertEqual(parsed["max_tool_calls"], 120)
        self.assertEqual(parsed["max_wall_minutes"], 30)
        self.assertEqual(parsed["max_wall_seconds"], 1800)
        self.assertEqual(parsed["max_cost_per_task"], 2.5)
        self.assertEqual(parsed["max_cost_microunits"], 2_500_000)
        self.assertEqual(parsed["max_tokens"], 50000)
        self.assertEqual(parsed["max_subagents"], 4)
        self.assertEqual(parsed["max_retries"], 3)
        self.assertEqual(parsed["soft_warn_pct"], 80)
        self.assertEqual(parsed["hard_pause_pct"], 100)
        limits = budgets.limits_from_config(parsed)
        self.assertEqual(limits.max_wall_seconds, 1800)
        self.assertEqual(limits.max_cost_microunits, 2_500_000)

    def test_budgets_default_soft_warn_pct_is_75_and_optional_when_absent(self):
        self.assertNotIn("budgets", config.parse(GOOD))
        parsed = config.parse(GOOD + "\n[budgets]\nmax_turns = 10\n")["budgets"]
        self.assertEqual(parsed["soft_warn_pct"], 75)
        self.assertEqual(parsed["hard_pause_pct"], 100)
        self.assertIsNone(parsed["max_cost_per_task"])

    def test_budgets_rejects_booleans_unknown_keys_empty_and_conflicts(self):
        bad_sections = [
            "[budgets]\n",
            "[budgets]\nsoft_warn_pct = 75\n",
            "[budgets]\nmax_turns = true\n",
            "[budgets]\nmax_tool_calls = false\n",
            "[budgets]\nmax_wall_minutes = true\n",
            "[budgets]\nmax_cost_per_task = true\n",
            "[budgets]\nmax_turns = 10\nsoft_warn_pct = true\n",
            "[budgets]\nmax_turns = 0\n",
            "[budgets]\nmax_turns = -1\n",
            "[budgets]\nmax_turns = 1.5\n",
            "[budgets]\nmax_cost_per_task = 0\n",
            "[budgets]\nmax_cost_per_task = -2.0\n",
            "[budgets]\nmax_cost_per_task = nan\n",
            "[budgets]\nmax_cost_per_task = inf\n",
            "[budgets]\nmax_turns = 5\nsoft_warn_pct = 0\n",
            "[budgets]\nmax_turns = 5\nsoft_warn_pct = 100\n",
            "[budgets]\nmax_wall_minutes = 5\nmax_wall_seconds = 300\n",
            "[budgets]\nmax_cost_per_task = 1.0\nmax_cost_microunits = 1000000\n",
            "[budgets]\nmax_turns = 5\nunknown_field = 1\n",
        ]
        for section in bad_sections:
            with self.subTest(section=section):
                self.assertEqual(code_of(config.parse, GOOD + "\n" + section), 3)


if __name__ == "__main__":
    unittest.main()
