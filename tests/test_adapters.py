"""Tests for the tool adapters (issue #12). Standard library only.

Run: python3 -m unittest discover -s tests -v

Every guard has an accepted case and a refused case, so a guard that stops biting shows up.
"""

import os
import tempfile
import unittest

import _bootstrap

from shit import adapters, brief
from shit.adapters import base
from shit.errors import ContractError

ROOT = _bootstrap.ROOT

GOOD_BRIEF = {
    "issue": "ChiefGyk3D/Strategic-Herding-of-IT-Tasks#12",
    "role": "implementer",
    "model": "example-model-1",
    "packs": ["review-protocol"],
    "objective": "Write the adapter layer.",
    "scope": ["shit/adapters/base.py"],
    "constraints": ["Standard library only."],
    "acceptance": ["Tests pass."],
    "data_class": "internal",
    "cleanup_duty": "Remove scratch.",
    "evidence": "Paste the test output.",
    "review_destination": "reviewer",
}

GOOD_REPORT = """ROLE: implementer   MODEL: example-model-1
HEAD: abc1234   BASE: def5678
GATE: python3 -m unittest  exit=0
OTHER GATES: lint: pass
PACKS LOADED: none
TREE: clean (git status empty)
NOT VERIFIED: none
LOCAL-LLM: n/a - code work

Free text after the header.
"""


def brief_text(**changes):
    fields = dict(GOOD_BRIEF)
    fields.update(changes)
    return brief.render(fields)


class RegistryTests(unittest.TestCase):
    def test_five_adapters_registered(self):
        self.assertEqual(
            sorted(adapters.names()),
            ["antigravity", "claude", "codex", "copilot", "prompt"],
        )

    def test_config_run_adapter_matches_registry(self):
        from shit import config

        for name in adapters.names():
            self.assertEqual(config._check_value("run_adapter", name), name)
        with self.assertRaises(ContractError):
            config._check_value("run_adapter", "unknown-adapter")

    def test_unknown_name_is_usage_error(self):
        with self.assertRaises(ContractError) as cm:
            adapters.get("nope")
        self.assertEqual(cm.exception.code, 2)

    def test_non_string_name_is_usage_error(self):
        with self.assertRaises(ContractError) as cm:
            adapters.get(["claude"])
        self.assertEqual(cm.exception.code, 2)

    def test_self_description(self):
        infos = adapters.doctor()
        self.assertEqual(len(infos), 5)
        caps = adapters.capabilities()
        for info in infos:
            self.assertTrue(info["name"])
            self.assertTrue(info["needs"])
            self.assertTrue(info["never"])
            self.assertIn("invoke", " ".join(info["never"]))
            self.assertIn("network", " ".join(info["never"]))
            self.assertEqual(info["controls"], caps[info["name"]])
            self.assertEqual(set(info["controls"]), set(adapters.CONTROLS))
            self.assertTrue(
                all(v in adapters.CAPABILITY_LEVELS for v in info["controls"].values())
            )


class ArgvTests(unittest.TestCase):
    def test_antigravity_exact_argv(self):
        plan = adapters.get("antigravity").prepare(brief_text())
        self.assertEqual(
            plan.argv[:8],
            (
                "agy",
                "--mode",
                "plan",
                "--sandbox",
                "--output-format",
                "text",
                "--model",
                "example-model-1",
            ),
        )
        self.assertEqual(plan.argv[8], "-p")
        self.assertEqual(plan.argv[9], plan.prompt)
        self.assertEqual(len(plan.argv), 10)
        self.assertEqual(plan.stdin, "")

    def test_antigravity_never_combines_stdin_with_prompt_flag(self):
        for config in (None, {"extra_args": ["--disable-slash-commands"]}):
            plan = adapters.get("antigravity").prepare(brief_text(), config=config)
            self.assertIn("--mode", plan.argv)
            self.assertEqual(plan.argv[plan.argv.index("--mode") + 1], "plan")
            self.assertIn("--sandbox", plan.argv)
            self.assertIn("-p", plan.argv)
            self.assertEqual(plan.argv[plan.argv.index("-p") + 1], plan.prompt)
            self.assertEqual(plan.stdin, "")

    def test_antigravity_disable_slash_commands_is_a_safe_extra_arg(self):
        plan = adapters.get("antigravity").prepare(
            brief_text(), config={"extra_args": ["--disable-slash-commands"]}
        )
        self.assertIn("--disable-slash-commands", plan.argv)
        self.assertLess(
            plan.argv.index("--disable-slash-commands"), plan.argv.index("-p")
        )
        self.assertEqual(plan.overrides, ())

    def test_claude_exact_argv(self):
        plan = adapters.get("claude").prepare(brief_text())
        self.assertEqual(plan.argv, ("claude", "-p", "--permission-mode", "plan", "--output-format", "text",
                                     "--model", "example-model-1"))
        self.assertEqual(plan.stdin, plan.prompt)

    def test_codex_exact_argv(self):
        plan = adapters.get("codex").prepare(brief_text())
        self.assertEqual(plan.argv, ("codex", "exec", "--sandbox", "read-only", "--model", "example-model-1",
                                     "-"))
        self.assertEqual(plan.stdin, plan.prompt)

    def test_copilot_exact_argv(self):
        plan = adapters.get("copilot").prepare(brief_text())
        self.assertEqual(plan.argv[:3], ("copilot", "--model", "example-model-1"))
        self.assertEqual(plan.argv[3], "-p")
        self.assertEqual(plan.argv[4], plan.prompt)
        self.assertEqual(len(plan.argv), 5)
        self.assertEqual(plan.stdin, "")

    def test_copilot_never_combines_stdin_with_prompt_flag(self):
        # Vendor docs: standard input is ignored when -p is given, so a brief sent there would be lost.
        for config in (None, {"extra_args": ["--no-ask-user"]}):
            plan = adapters.get("copilot").prepare(brief_text(), config=config)
            self.assertIn("-p", plan.argv)
            self.assertEqual(plan.stdin, "")
        # Negative case: an adapter that uses stdin does not pass the prompt as an argument.
        codex = adapters.get("codex").prepare(brief_text())
        self.assertNotEqual(codex.stdin, "")
        self.assertNotIn("-p", codex.argv)

    def test_copilot_no_ask_user_is_a_safe_extra_arg(self):
        plan = adapters.get("copilot").prepare(brief_text(), config={"extra_args": ["--no-ask-user"]})
        self.assertIn("--no-ask-user", plan.argv)
        self.assertLess(plan.argv.index("--no-ask-user"), plan.argv.index("-p"))

    def test_copilot_permissions_text_makes_no_unproven_claim(self):
        text = adapters.get("copilot").prepare(brief_text()).permissions
        self.assertNotIn("no tool permission is granted", text)
        self.assertIn("no allow flag passed", text)

    def test_no_model_means_no_model_flag(self):
        fields = dict(GOOD_BRIEF)
        del fields["model"]
        text = brief.render(fields)
        for name in ("antigravity", "claude", "codex", "copilot"):
            self.assertNotIn("--model", adapters.get(name).prepare(text).argv)

    def test_prompt_adapter_has_no_argv(self):
        plan = adapters.get("prompt").prepare(brief_text())
        self.assertIsNone(plan.argv)
        self.assertIn("Write the adapter layer.", plan.prompt)

    def test_default_permissions_are_least_capable(self):
        agy_perms = adapters.get("antigravity").prepare(brief_text()).permissions
        self.assertIn("plan", agy_perms)
        self.assertIn("sandbox", agy_perms)
        self.assertIn("plan", adapters.get("claude").prepare(brief_text()).permissions)
        self.assertIn("read-only", adapters.get("codex").prepare(brief_text()).permissions)
        self.assertIn("no allow flag passed", adapters.get("copilot").prepare(brief_text()).permissions)

    def test_argv_is_a_tuple_of_strings(self):
        for name in ("antigravity", "claude", "codex", "copilot"):
            plan = adapters.get(name).prepare(brief_text())
            self.assertIsInstance(plan.argv, tuple)
            self.assertTrue(all(isinstance(a, str) for a in plan.argv))


class HostileTitleTests(unittest.TestCase):
    """A malicious task title cannot become shell syntax: it stays inside one prompt text."""

    PAYLOADS = ("$(touch pwned)", "`touch pwned`", "; rm -rf / ;", "x' && touch pwned #", "| cat /etc/passwd",
                "--dangerously-skip-permissions", "-s danger-full-access", "${IFS}pwned", "&& echo hi")

    def test_payload_never_becomes_an_argument_or_flag(self):
        for payload in self.PAYLOADS:
            text = brief_text(objective="Fix " + payload)
            for name in ("claude", "codex"):
                plan = adapters.get(name).prepare(text)
                self.assertNotIn(payload, " ".join(plan.argv))
                self.assertIn(payload, plan.stdin)
            plan = adapters.get("copilot").prepare(text)
            self.assertEqual(plan.argv[4], plan.prompt)  # the whole prompt is exactly one element
            self.assertIn(payload, plan.prompt)
            self.assertFalse(plan.prompt.startswith("-"))
            agy = adapters.get("antigravity").prepare(text)
            self.assertEqual(agy.argv[-2], "-p")
            self.assertEqual(agy.argv[-1], agy.prompt)
            self.assertEqual(agy.stdin, "")
            self.assertIn(payload, agy.prompt)
            self.assertFalse(agy.prompt.startswith("-"))

    def test_payload_in_model_field_is_rejected_by_contract(self):
        for payload in ("$(touch pwned)", "x; y", "--flag", "a`b`"):
            with self.assertRaises(ContractError):
                adapters.get("claude").prepare(brief_text(model=payload))

    def test_no_adapter_creates_a_file(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.getcwd()
            os.chdir(d)
            try:
                for name in adapters.names():
                    adapters.get(name).prepare(brief_text(objective="Fix $(touch pwned)"))
                self.assertEqual(os.listdir(d), [])
            finally:
                os.chdir(old)

    def test_adapter_sources_have_no_process_or_network_use(self):
        sources = [p.read_text() for p in (ROOT / "shit" / "adapters").glob("*.py")]
        self.assertGreaterEqual(len(sources), 6)
        for src in sources:
            for banned in ("import subprocess", "import socket", "import urllib", "import http", "os.system",
                           "os.popen", "shell=True"):
                self.assertNotIn(banned, src)


class InputGuardTests(unittest.TestCase):
    def test_invalid_brief_refused(self):
        with self.assertRaises(ContractError) as cm:
            adapters.get("claude").prepare("objective: missing the rest\n")
        self.assertEqual(cm.exception.code, 3)

    def test_oversize_brief_refused(self):
        with self.assertRaises(ContractError) as cm:
            adapters.get("claude").prepare("x" * (brief.MAX_BYTES + 1))
        self.assertEqual(cm.exception.code, 7)

    def test_hostile_characters_refused(self):
        for bad in ("\x1b[31m", chr(0x202E), "\x00", chr(0x200B)):
            with self.assertRaises(ContractError):
                adapters.get("prompt").prepare(brief_text() + bad)

    def test_non_text_refused(self):
        with self.assertRaises(ContractError):
            adapters.get("prompt").prepare(b"bytes")

    def test_prompt_size_is_bounded(self):
        # The largest brief the contract accepts, plus the fixed wrapper text, stays under the prompt bound.
        scope = ["s" * 480] * 130
        text = brief_text(scope=scope)
        self.assertGreater(len(text.encode()), brief.MAX_BYTES - 5000)
        self.assertLessEqual(len(text.encode()), brief.MAX_BYTES)
        plan = adapters.get("prompt").prepare(text)
        self.assertLessEqual(len(plan.prompt.encode()), base.MAX_PROMPT_BYTES)
        self.assertLessEqual(base.MAX_PROMPT_BYTES, 131072)


class ConfigTests(unittest.TestCase):
    def test_unknown_config_key_refused(self):
        with self.assertRaises(ContractError) as cm:
            adapters.get("claude").prepare(brief_text(), config={"shell": True})
        self.assertEqual(cm.exception.code, 2)

    def test_config_must_be_a_mapping(self):
        with self.assertRaises(ContractError):
            adapters.get("claude").prepare(brief_text(), config=["extra_args"])

    def test_safe_extra_arg_allowed(self):
        plan = adapters.get("claude").prepare(brief_text(), config={"extra_args": ["--verbose"]})
        self.assertIn("--verbose", plan.argv)
        self.assertEqual(plan.overrides, ())

    def test_unsafe_extra_args_need_approval(self):
        unsafe = {
            "antigravity": ["--dangerously-skip-permissions", "--mode", "agent", "--no-sandbox"],
            "claude": ["--dangerously-skip-permissions", "--permission-mode", "bypassPermissions",
                       "--allowedTools"],
            "codex": ["--dangerously-bypass-approvals-and-sandbox", "--sandbox", "danger-full-access",
                      "--full-auto"],
            "copilot": ["--allow-all-tools", "--allow-all", "--yolo", "--allow-tool"],
        }
        for name, flags in unsafe.items():
            for flag in flags:
                with self.assertRaises(ContractError) as cm:
                    adapters.get(name).prepare(brief_text(), config={"extra_args": [flag]})
                self.assertEqual(cm.exception.code, 10, (name, flag))

    def test_override_allows_and_is_recorded(self):
        plan = adapters.get("codex").prepare(
            brief_text(), config={"extra_args": ["--full-auto"]}, override=True)
        self.assertIn("--full-auto", plan.argv)
        self.assertEqual(len(plan.overrides), 1)
        self.assertIn("override", plan.describe())

    def test_antigravity_dangerous_flag_override_is_recorded(self):
        plan = adapters.get("antigravity").prepare(
            brief_text(),
            config={"extra_args": ["--dangerously-skip-permissions"]},
            override=True,
        )
        self.assertIn("--dangerously-skip-permissions", plan.argv)
        self.assertLess(
            plan.argv.index("--dangerously-skip-permissions"), plan.argv.index("-p")
        )
        self.assertEqual(len(plan.overrides), 1)
        self.assertIn("override", plan.describe())

    def test_override_must_be_literal_true(self):
        with self.assertRaises(ContractError):
            adapters.get("codex").prepare(brief_text(), config={"extra_args": ["--full-auto"]}, override="yes")

    def test_override_never_admits_control_characters(self):
        for arg in ("--x\n--y", "--x\x00", "", "a" * 300, 5):
            with self.assertRaises(ContractError):
                adapters.get("claude").prepare(brief_text(), config={"extra_args": [arg]}, override=True)

    def test_extra_args_on_prompt_adapter_refused(self):
        with self.assertRaises(ContractError):
            adapters.get("prompt").prepare(brief_text(), config={"extra_args": ["--verbose"]})

    def test_extra_args_must_be_a_short_list(self):
        for value in ("--verbose", ["--verbose"] * 20, None):
            with self.assertRaises(ContractError):
                adapters.get("claude").prepare(brief_text(), config={"extra_args": value})

    def test_timeout_default_and_bounds(self):
        self.assertEqual(adapters.get("claude").prepare(brief_text()).timeout, base.DEFAULT_TIMEOUT)
        self.assertEqual(adapters.get("claude").prepare(brief_text(), config={"timeout": 30}).timeout, 30)
        for bad in (0, -1, base.MAX_TIMEOUT + 1, True, 1.5, "30"):
            with self.assertRaises(ContractError):
                adapters.get("claude").prepare(brief_text(), config={"timeout": bad})


class EnvTests(unittest.TestCase):
    def test_only_allowlisted_variables_pass(self):
        parent = {"PATH": "/usr/bin", "HOME": "/home/x", "LANG": "C", "SECRET_TOKEN": "s3cret",
                  "ANTHROPIC_API_KEY": "k", "OPENAI_API_KEY": "k", "GH_TOKEN": "k"}
        env = base.clean_env(parent)
        self.assertEqual(env, {"PATH": "/usr/bin", "HOME": "/home/x", "LANG": "C"})

    def test_plan_declares_allowlist_only(self):
        plan = adapters.get("claude").prepare(brief_text())
        self.assertEqual(set(plan.env_allow), set(base.ENV_ALLOW))
        self.assertNotIn("GH_TOKEN", plan.env_allow)

    def test_control_characters_in_values_dropped(self):
        env = base.clean_env({"PATH": "/usr/bin\nINJECT=1", "HOME": "/h"})
        self.assertEqual(env, {"HOME": "/h"})


class OutputTests(unittest.TestCase):
    def test_header_parsed_for_every_adapter(self):
        for name in adapters.names():
            header = adapters.get(name).parse_output(GOOD_REPORT)
            self.assertEqual(header["role"], "implementer")
            self.assertEqual(header["gate_exit"], 0)

    def test_header_found_after_prose_and_fence(self):
        text = "Here is my answer.\n\n```\n" + GOOD_REPORT.split("\n\n")[0] + "\n```\n"
        header = adapters.get("prompt").parse_output(text)
        self.assertEqual(header["head"], "abc1234")

    def test_crlf_from_paste_accepted(self):
        header = adapters.get("prompt").parse_output(GOOD_REPORT.replace("\n", "\r\n"))
        self.assertEqual(header["role"], "implementer")

    def test_no_header_is_rejected(self):
        with self.assertRaises(ContractError) as cm:
            adapters.get("prompt").parse_output("I did the work, trust me.\n")
        self.assertEqual(cm.exception.code, 3)

    def test_bad_header_rejected_by_contract(self):
        with self.assertRaises(ContractError) as cm:
            adapters.get("claude").parse_output(GOOD_REPORT.replace("exit=0", "exit=999"))
        self.assertEqual(cm.exception.code, 3)

    def test_oversize_output_refused(self):
        with self.assertRaises(ContractError) as cm:
            adapters.get("codex").parse_output(GOOD_REPORT + "x" * base.MAX_OUTPUT_BYTES)
        self.assertEqual(cm.exception.code, 7)

    def test_hostile_output_refused(self):
        for bad in ("\x1b]0;title\x07", chr(0x202E), "\x00", chr(0x200B)):
            with self.assertRaises(ContractError):
                adapters.get("copilot").parse_output(GOOD_REPORT + bad)

    def test_hostile_text_before_header_refused(self):
        with self.assertRaises(ContractError):
            adapters.get("prompt").parse_output("\x1b[2J\n" + GOOD_REPORT)

    def test_non_text_output_refused(self):
        with self.assertRaises(ContractError):
            adapters.get("prompt").parse_output(b"ROLE: x")

    def test_error_never_echoes_value(self):
        marker = "SENTINEL-VALUE-123"
        try:
            adapters.get("prompt").parse_output(GOOD_REPORT.replace("abc1234", marker))
        except ContractError as exc:
            self.assertNotIn(marker, str(exc))
        else:
            self.fail("expected rejection")

    def test_second_header_in_answer_is_not_read(self):
        text = GOOD_REPORT + "\nROLE: reviewer   MODEL: other\n"
        self.assertEqual(adapters.get("prompt").parse_output(text)["role"], "implementer")


class DescribeTests(unittest.TestCase):
    def test_dry_run_text_shows_exact_argv_permissions_and_files(self):
        plan = adapters.get("codex").prepare(brief_text())
        text = plan.describe()
        self.assertIn("codex exec --sandbox read-only", text)
        self.assertIn("permissions:", text)
        self.assertIn("files:", text)
        self.assertIn("timeout:", text)
        self.assertIn("environment:", text)

    def test_paste_in_describe_says_nothing_is_run(self):
        self.assertIn("nothing is run", adapters.get("prompt").prepare(brief_text()).describe())


if __name__ == "__main__":
    unittest.main()


class RoutedLaunchTests(unittest.TestCase):
    """The launch boundary runs the model router; a model the caller names must be the router's result."""

    CYBER = "cyber-model-x"
    TEXT = (
        'schema_version = 1\n[project]\nname = "example-project"\n[tracker]\nrepository = "example-owner/example-repo"\n'
        '[review]\ndestination = "reviewer"\n[storage]\nroot = ".shit"\n[log]\nfile = ".shit/events.jsonl"\n'
        '[local_model]\ncontext_tokens = 32768\n[routing]\nmodels = ["model-a", "cyber-model-x"]\n'
        'cyber_model = "cyber-model-x"\n[routing.tasks.adversarial-security-review]\nmodels = ["cyber-model-x"]\n'
        '[routing.tasks.lead]\nmodels = ["model-a"]\n'
    )

    def setUp(self):
        from shit import config

        self.settings = config.parse(self.TEXT)

    def prepare(self, name, task_class, model=None, settings=None):
        fields = dict(GOOD_BRIEF)
        if model is None:
            fields.pop("model")
        else:
            fields["model"] = model
        return adapters.get(name).prepare(
            brief.render(fields), settings=self.settings if settings is None else settings,
            task_class=task_class)

    def test_security_class_gets_the_cyber_model_for_every_tool(self):
        for name in ("antigravity", "claude", "codex", "copilot"):
            for named in (None, self.CYBER):
                with self.subTest(adapter=name, named=named):
                    argv = self.prepare(name, "adversarial-security-review", named).argv
                    self.assertEqual(argv[argv.index("--model") + 1], self.CYBER)

    def test_general_class_naming_the_cyber_model_is_refused(self):
        for name in ("antigravity", "claude", "codex", "copilot", "prompt"):
            for spelling in (self.CYBER, "CYBER-MODEL-X", "cybermodelx"):
                with self.subTest(adapter=name, spelling=spelling):
                    with self.assertRaises(ContractError) as cm:
                        self.prepare(name, "lead", spelling)
                    self.assertEqual(cm.exception.code, 3)

    def test_security_class_naming_another_model_is_refused(self):
        for name in ("antigravity", "claude", "codex", "copilot", "prompt"):
            for other in ("model-a", "CYBER-MODEL-X", self.CYBER + " "):
                with self.subTest(adapter=name, other=other):
                    with self.assertRaises(ContractError) as cm:
                        self.prepare(name, "adversarial-security-review", other)
                    self.assertEqual(cm.exception.code, 3)

    def test_general_class_uses_its_routed_model(self):
        argv = self.prepare("codex", "lead", "model-a").argv
        self.assertEqual(argv[argv.index("--model") + 1], "model-a")
        with self.assertRaises(ContractError):
            self.prepare("codex", "lead", "model-b")

    def test_unknown_or_missing_class_is_refused_when_cyber_is_configured(self):
        for bad in (None, "nope", "", ["lead"]):
            with self.subTest(task_class=bad):
                with self.assertRaises(ContractError) as cm:
                    self.prepare("claude", bad)
                self.assertEqual(cm.exception.code, 3)

    def test_security_class_without_cyber_model_configured_is_refused(self):
        with self.assertRaises(ContractError):
            self.prepare("claude", "security-review", None, settings={})

    def test_no_cyber_model_configured_leaves_general_work_unchanged(self):
        argv = self.prepare("claude", None, "example-model-1", settings={}).argv
        self.assertEqual(argv[argv.index("--model") + 1], "example-model-1")
        argv = self.prepare("claude", "lead", "example-model-1", settings={}).argv
        self.assertEqual(argv[argv.index("--model") + 1], "example-model-1")

    # A general class with no route resolves to the any-model sentinel; the deny check still has to hold.

    def test_sentinel_result_refuses_a_named_cyber_model(self):
        for name in ("antigravity", "claude", "codex", "copilot", "prompt"):
            for spelling in (self.CYBER, "CYBER-MODEL-X", " cyber-model-x", "cybermodelx"):
                with self.subTest(adapter=name, spelling=spelling), self.assertRaises(ContractError) as cm:
                    self.prepare(name, "public-voice", spelling)
                self.assertEqual(cm.exception.code, 3)

    def test_sentinel_result_refuses_an_unnamed_model_when_cyber_is_configured(self):
        for name in ("antigravity", "claude", "codex", "copilot", "prompt"):
            with self.subTest(adapter=name), self.assertRaises(ContractError) as cm:
                self.prepare(name, "public-voice", None)
            self.assertEqual(cm.exception.code, 3)

    def test_sentinel_result_allows_another_named_model(self):
        argv = self.prepare("codex", "public-voice", "model-b").argv
        self.assertEqual(argv[argv.index("--model") + 1], "model-b")

    def test_sentinel_result_unchanged_without_a_cyber_model(self):
        plan = self.prepare("codex", "public-voice", None, settings={})
        self.assertNotIn("--model", plan.argv)


class WebReadLaunchTests(unittest.TestCase):
    def test_role_checked_at_launch(self):
        from test_routing import ROUTING_CONFIG

        from shit import config
        settings = config.parse(ROUTING_CONFIG.replace(
            "pace_threshold = 1.0",
            'pace_threshold = 1.0\nweb_read_roles = ["researcher"]',
        ) + '\n[routing.tasks.web-read]\nmodels = ["model-a"]\n')
        adapter = adapters.get("prompt")
        adapter.prepare(brief_text(role="researcher", model="model-a"),
                        settings=settings, task_class="web-read")
        with self.assertRaisesRegex(ContractError, "researcher"):
            adapter.prepare(brief_text(role="implementer", model="model-a"),
                            settings=settings, task_class="web-read")


class CapabilityTests(unittest.TestCase):
    """Per-client control capability declarations: explicit, complete, no silent defaults."""

    def test_capabilities_lists_all_clients_and_controls(self):
        table = adapters.capabilities()
        self.assertEqual(
            sorted(table), ["antigravity", "claude", "codex", "copilot", "prompt"]
        )
        for client in ("claude", "codex", "antigravity", "copilot", "prompt"):
            self.assertIn(client, table)
            self.assertEqual(tuple(table[client]), adapters.CONTROLS)
            for control, level in table[client].items():
                self.assertIn(level, adapters.CAPABILITY_LEVELS, (client, control))
        self.assertEqual(table["antigravity"]["pre_action_hook"], "prevention")
        self.assertEqual(table["antigravity"]["hook_fail_closed"], "detection")
        self.assertEqual(table["antigravity"]["agent_identity"], "prevention")
        self.assertEqual(table["antigravity"]["sandbox_network_off"], "prevention")
        self.assertEqual(table["antigravity"]["usage_meter"], "detection")
        table["antigravity"]["hook_fail_closed"] = "prevention"
        self.assertEqual(
            adapters.capabilities()["antigravity"]["hook_fail_closed"], "detection"
        )

    def test_capabilities_table_matches_docs(self):
        page = (ROOT / "docs" / "adapters.md").read_text(encoding="utf-8")
        section = page.split("## Control capabilities", 1)[1].split("\n## ", 1)[0]
        rows = [line for line in section.splitlines() if line.startswith("| `")]
        self.assertEqual(len(rows), len(adapters.names()))
        header = next(
            line for line in section.splitlines() if line.startswith("| Client |")
        )
        cols = [cell.strip().strip("`") for cell in header.strip("|").split("|")[1:]]
        self.assertEqual(tuple(cols), adapters.CONTROLS)
        documented = {}
        for row in rows:
            cells = [cell.strip().strip("`") for cell in row.strip("|").split("|")]
            documented[cells[0]] = dict(zip(cols, cells[1:], strict=True))
        self.assertEqual(documented, adapters.capabilities())

    def test_registration_fails_loudly_on_missing_or_invalid_controls(self):
        complete = adapters.capabilities()["antigravity"]

        class BaseFake(adapters.Adapter):
            name = "fake"

            def command(self, fields, prompt, extra):
                return None, ""

        cases = [
            ("omitted", None),
            ("non-mapping", ["prevention"]),
            ("extra-control", {**complete, "SENTINEL-CONTROL": "prevention"}),
            ("unknown-level", {**complete, "usage_meter": "SENTINEL-LEVEL"}),
            ("wrong-case-level", {**complete, "usage_meter": "DETECTION"}),
            ("bool-level", {**complete, "usage_meter": True}),
            ("none-level", {**complete, "usage_meter": None}),
        ]
        for control in adapters.CONTROLS:
            incomplete = dict(complete)
            del incomplete[control]
            cases.append((f"missing-{control}", incomplete))

        for label, bad_controls in cases:
            with self.subTest(case=label):
                fake_cls = type("Fake", (BaseFake,), {"controls": bad_controls})
                with self.assertRaises(ContractError) as cm:
                    adapters._build_registry((fake_cls(),))
                self.assertEqual(cm.exception.code, 2)
                self.assertNotIn("SENTINEL", str(cm.exception))
                with self.assertRaises(ContractError) as info_cm:
                    fake_cls().info()
                self.assertEqual(info_cm.exception.code, 2)

    def test_validate_capabilities_and_overrides_accept_complete_override(self):
        org_agy = dict(adapters.capabilities()["antigravity"])
        org_agy["hook_fail_closed"] = "prevention"
        validated = adapters.validate_capabilities({"antigravity": org_agy})
        self.assertEqual(validated, {"antigravity": org_agy})
        merged = adapters.capabilities(overrides={"antigravity": org_agy})
        self.assertEqual(merged["antigravity"]["hook_fail_closed"], "prevention")
        self.assertEqual(
            adapters.capabilities()["antigravity"]["hook_fail_closed"], "detection"
        )

    def test_validate_capabilities_and_overrides_reject_incomplete_or_unknown(self):
        complete = adapters.capabilities()["antigravity"]
        bad_tables = [
            ("empty", {}),
            ("non-mapping", ["antigravity"]),
            ("unknown-client", {"SENTINEL-CLIENT": complete}),
            ("mixed-non-string-client", {123: complete, "antigravity": complete}),
            ("non-mapping-controls", {"antigravity": ["prevention"]}),
            ("single-control-partial", {"antigravity": {"hook_fail_closed": "prevention"}}),
            ("extra-control", {"antigravity": {**complete, "SENTINEL-CTRL": "prevention"}}),
            ("unknown-level", {"antigravity": {**complete, "usage_meter": "SENTINEL-LVL"}}),
            ("non-string-level", {"antigravity": {**complete, "usage_meter": 1}}),
        ]
        for control in adapters.CONTROLS:
            missing = dict(complete)
            del missing[control]
            bad_tables.append((f"missing-{control}", {"antigravity": missing}))

        for label, bad in bad_tables:
            with self.subTest(case=label):
                with self.assertRaises(ContractError) as cm:
                    adapters.validate_capabilities(bad)
                self.assertEqual(cm.exception.code, 2)
                self.assertNotIn("SENTINEL", str(cm.exception))
                with self.assertRaises(ContractError) as ov_cm:
                    adapters.capabilities(overrides=bad)
                self.assertEqual(ov_cm.exception.code, 2)
                self.assertNotIn("SENTINEL", str(ov_cm.exception))
