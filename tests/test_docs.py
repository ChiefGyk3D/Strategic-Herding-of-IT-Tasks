"""Documentation matches the code (issue #124): every command route, config key and doc link is covered.

The checks take their text as arguments so each has a negative case proving it bites.
"""

import ast
import re
import unittest
from pathlib import Path
from unittest.mock import patch

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)

from shit import cli, config, dispatch, store

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

_SHIT_WORD = re.compile(r"`shit ([a-z][a-z-]*)")
_LINK = re.compile(r"\]\(([^)#\s]+)(?:#[^)\s]*)?\)")

ROADMAP_REVIEW_TEXT = (
    "is an MVP option, recommended by default.",
    "A person without a key confirms that and accepts the risks.",
    "The macOS test set (#278), after the gate hands-on (#221)",
    "the pilots (#15 and #22) and sync (#23)",
    "Stage 3 delegation, routing and optional sync (epic #7)",
    "git-bouncer pre-clone check (epic #123), pinned to the inspected build",
    "tools/mvp_percent.py",
)


def missing_from_readme(readme, routes):
    """Route names the README does not list as `name` in backticks."""
    return [name for name in routes if f"`{name}`" not in readme]


def missing_from_table(commands_page, routes):
    """Routes without a row of the form | `shit NAME ...` | in the command reference."""
    return [
        name
        for name in routes
        if not re.search(
            rf"^\| `shit {re.escape(name)}[ `]", commands_page, re.MULTILINE
        )
    ]


def unknown_command_words(text, routes):
    """`shit WORD` mentions in code spans whose WORD is not a route."""
    return sorted({w for w in _SHIT_WORD.findall(text) if w not in routes})


def missing_config_keys(page, schema):
    """Config keys the page does not document under its `[table]` heading (top-level keys: `key`)."""
    gaps = []
    for table, keys in schema.items():
        if table and f"## `[{table}]`" not in page:
            gaps.append(f"[{table}]")
            continue
        for key in keys:
            if f"`{key}`" not in page:
                gaps.append(f"{table}.{key}")
    return gaps


def routing_doc_keys(page):
    """The key names in the first column of the two tables under the `[routing]` heading, as two sets."""
    section = page.split("## `[routing]`", 1)[1].split("\n## ", 1)[0]
    top, _, route = section.partition("### ")
    cell = re.compile(r"^\| `([a-z_]+)` \|", re.MULTILINE)
    return set(cell.findall(top)), set(cell.findall(route))


def routing_key_gaps(page, routing_keys, route_keys):
    """Keys documented but not accepted, or accepted but not documented, for both routing tables."""
    top, route = routing_doc_keys(page)
    return {
        "routing": (sorted(set(routing_keys) - top), sorted(top - set(routing_keys))),
        "route": (sorted(set(route_keys) - route), sorted(route - set(route_keys))),
    }


def broken_links(page_path, text):
    """Relative links in a docs page (any folder under docs/) that point at nothing."""
    bad = []
    here = DOCS / page_path
    for target in _LINK.findall(text):
        if re.match(r"[A-Za-z][A-Za-z0-9+.-]*:|//", target):
            continue
        if not (here.parent / target).resolve().exists():
            bad.append(f"{page_path}: {target}")
    return bad


class Coverage(unittest.TestCase):
    def test_roadmap_scope_and_registration(self):
        page = (DOCS / "roadmap.md").read_text(encoding="utf-8")
        for text in (
            "epic #1",
            "epic #6",
            "epic #138",
            "#214",
            "#220 through #223",
            "#278",
            "epic #7",
            "60 minutes",
            "30 minutes",
            "every case in a fixed fixture set",
            "zero network calls",
            "Epic: #N",
            "no weighting",
            "not a quality score",
        ):
            with self.subTest(text=text):
                self.assertIn(text, page)
        for path, link in (
            (ROOT / "README.md", "docs/roadmap.md"),
            (DOCS / "home.md", "roadmap.md"),
            (DOCS / "_sidebar.md", "roadmap.md"),
        ):
            with self.subTest(path=path):
                self.assertIn(f"]({link})", path.read_text(encoding="utf-8"))

    def test_roadmap_export_command_is_complete(self):
        page = (DOCS / "roadmap.md").read_text(encoding="utf-8")
        command = re.search(r"`(gh issue list [^`]+)`", page).group(1)
        self.assertRegex(command, r"--state(?:=|\s+)all\b")
        self.assertRegex(command, r"--limit(?:=|\s+)\d+\b")

    def test_roadmap_review_requirements(self):
        page = (DOCS / "roadmap.md").read_text(encoding="utf-8")
        for text in ROADMAP_REVIEW_TEXT:
            self.assertIn(text, page)
        self.assertNotIn("open owner question", page.lower())

    def test_roadmap_review_requirements_bite(self):
        original = Path.read_text
        for text in ROADMAP_REVIEW_TEXT:

            def read_without_requirement(path, *args, text=text, **kwargs):
                content = original(path, *args, **kwargs)
                return (
                    content.replace(text, "")
                    if path == DOCS / "roadmap.md"
                    else content
                )

            with (
                self.subTest(text=text),
                patch.object(Path, "read_text", read_without_requirement),
                self.assertRaises(AssertionError),
            ):
                self.test_roadmap_review_requirements()

    def test_gate_documented_reasons_match_code(self):
        page = (DOCS / "design/hardware-key-gate-stage2-plan.md").read_text()
        section = page.split("<!-- gate-reasons -->", 1)[1].split(
            "<!-- /gate-reasons -->", 1
        )[0]
        documented = set(re.findall(r"`([^`]+)`", section))
        reasons = set()
        helper_reasons = set()
        for path, name in (
            (ROOT / "tools/verify_ssh_approval.py", "VerificationError"),
            (ROOT / "shit/gate_verify.py", "GateVerifyError"),
            (ROOT / "shit/gate_store.py", "GateStoreError"),
            (ROOT / "shit/gate_signature.py", "SignatureError"),
        ):
            tree = ast.parse(path.read_text())
            found = {
                node.args[0].value
                for node in ast.walk(tree)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == name
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            }
            reasons.update(found)
            if name == "VerificationError":
                helper_reasons = found
        self.assertTrue(documented)
        self.assertEqual(documented - reasons, set())
        self.assertEqual(helper_reasons - documented, set())
        self.assertNotIn("`no-fd-exec`", page)

    def test_gate_schema_version_lists_match_ddl(self):
        page = (DOCS / "store.md").read_text()
        for version, ddl in (
            (3, store.gate_schema_statements()),
            (4, [store.gate_actions_schema()]),
        ):
            section = page.split(f"<!-- gate-schema-{version} -->", 1)[1].split(
                f"<!-- /gate-schema-{version} -->", 1
            )[0]
            documented = set(re.findall(r"`(gate_[a-z_]+)`", section))
            actual = {
                match.group(1)
                for statement in ddl
                if (match := re.match(r"CREATE TABLE (gate_[a-z_]+) ", statement))
            }
            self.assertTrue(actual)
            self.assertEqual(documented, actual)

    def test_store_docs_distinguish_task_adoption_and_provider_capacity(self):
        page = (DOCS / "store.md").read_text(encoding="utf-8")
        self.assertIn(
            "An interrupted task body may be adopted with its original timestamp", page
        )
        self.assertIn(
            "Provider caps are enforced when a validated provider policy is supplied",
            page,
        )
        old_claims = (
            "If a body already exists, byte-for-byte equality permits adoption after a prior interrupted publication; different bytes are refused.",
            "caps are not yet enforced",
        )
        for claim in old_claims:
            self.assertNotIn(claim, page)
        for path in DOCS.rglob("*"):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for claim in old_claims:
                self.assertNotIn(claim, text, str(path))

    def test_superseded_store_claims_are_rejected(self):
        original = Path.read_text
        old_claims = (
            "If a body already exists, byte-for-byte equality permits adoption after a prior interrupted publication; different bytes are refused.",
            "caps are not yet enforced",
        )
        for claim in old_claims:

            def read_with_old_claim(path, *args, claim=claim, **kwargs):
                text = original(path, *args, **kwargs)
                return text + claim if path == DOCS / "store.md" else text

            with (
                self.subTest(claim=claim),
                patch.object(Path, "read_text", read_with_old_claim),
                self.assertRaises(AssertionError),
            ):
                self.test_store_docs_distinguish_task_adoption_and_provider_capacity()

    def test_dispatch_trigger_defaults_documented(self):
        for name in ("queue.md", "config.md", "commands.md"):
            page = (DOCS / name).read_text(encoding="utf-8")
            self.assertIn(
                f"CLI and idle: {dispatch.DEFAULT_LIMIT} items and {dispatch.DEFAULT_SECONDS} seconds; report: {dispatch.REPORT_LIMIT} items and {dispatch.REPORT_SECONDS} seconds",
                page,
                name,
            )

    def setUp(self):
        self.readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.commands = (DOCS / "commands.md").read_text(encoding="utf-8")
        self.routes = list(cli.ROUTES)

    def test_routes_were_collected(self):
        self.assertGreaterEqual(len(self.routes), 15)
        self.assertIn("assets", self.routes)

    def test_readme_lists_every_route(self):
        self.assertEqual(missing_from_readme(self.readme, self.routes), [])

    def test_readme_has_one_complete_install_command_list(self):
        install = self.readme.split("## Install\n", 1)[1].split("\n## ", 1)[0]
        self.assertEqual(install.count("The commands are "), 1)
        command_list = install.split("The commands are ", 1)[1].split(";", 1)[0]
        self.assertEqual(missing_from_readme(command_list, self.routes), [])

    def test_command_reference_has_a_row_for_every_route(self):
        self.assertEqual(missing_from_table(self.commands, self.routes), [])

    def test_every_summary_in_the_help_text_appears_in_the_reference(self):
        for name in self.routes:
            self.assertIn(cli.SUMMARY[name], self.commands, name)

    def test_no_document_names_a_command_that_does_not_exist(self):
        texts = {"README.md": self.readme}
        texts.update({p.name: p.read_text(encoding="utf-8") for p in DOCS.glob("*.md")})
        self.assertGreater(len(texts), 5)
        for name, text in texts.items():
            self.assertEqual(unknown_command_words(text, self.routes), [], name)

    def test_the_old_task_parser_name_is_gone_from_the_docs(self):
        for page in DOCS.glob("*.md"):
            self.assertNotIn("shit-tasks", page.read_text(encoding="utf-8"), page.name)

    def test_config_page_documents_every_setting(self):
        page = (DOCS / "config.md").read_text(encoding="utf-8")
        self.assertEqual(missing_config_keys(page, config.SCHEMA), [])
        gaps = routing_key_gaps(page, config.ROUTING_KEYS, config.ROUTE_KEYS)
        self.assertEqual(gaps, {"routing": ([], []), "route": ([], [])})
        self.assertGreaterEqual(len(config.ROUTING_KEYS), 6)
        self.assertIn("SHIT_DENY_FILE", page)

    def test_every_docs_page_links_only_to_files_that_exist(self):
        pages = sorted(DOCS.rglob("*.md"))
        self.assertGreater(len(pages), 10)
        self.assertTrue(
            any(p.parent != DOCS for p in pages), "no page below docs/ was collected"
        )
        bad = []
        for page in pages:
            bad += broken_links(
                page.relative_to(DOCS).as_posix(), page.read_text(encoding="utf-8")
            )
        self.assertEqual(bad, [])

    def test_faq_exists_and_is_linked_from_the_reference(self):
        self.assertTrue((DOCS / "faq.md").is_file())
        self.assertIn("faq.md", self.commands + self.readme)


class Negative(unittest.TestCase):
    """Each guard must fail on a deliberately broken input."""

    def test_readme_check_bites(self):
        self.assertEqual(
            missing_from_readme("`init` and `task`", ["init", "task", "assets"]),
            ["assets"],
        )

    def test_table_check_bites(self):
        page = "| `shit init` | x |\n| `shit task create` | y |\n"
        self.assertEqual(missing_from_table(page, ["init", "task", "close"]), ["close"])

    def test_table_check_wants_the_row_start(self):
        self.assertEqual(
            missing_from_table("see `shit close` here", ["close"]), ["close"]
        )

    def test_unknown_word_check_bites(self):
        self.assertEqual(
            unknown_command_words("run `shit frobnicate` now", ["init"]), ["frobnicate"]
        )
        self.assertEqual(unknown_command_words("run `shit init` now", ["init"]), [])

    def test_config_check_bites(self):
        schema = {"": {"schema_version": 1}, "idle": {"mode": 1, "capacity": 1}}
        page = "`schema_version`\n## `[idle]`\n`mode`\n"
        self.assertEqual(missing_config_keys(page, schema), ["idle.capacity"])
        self.assertEqual(missing_config_keys("`schema_version`", schema), ["[idle]"])

    def test_link_check_bites(self):
        self.assertEqual(
            broken_links("x.md", "[a](no-such-page.md)"), ["x.md: no-such-page.md"]
        )
        self.assertEqual(
            broken_links("x.md", "[a](https://example.org/z.md) [b](faq.md)"), []
        )
        # a link written for the docs folder is broken from a page one level down
        self.assertEqual(
            broken_links("design/x.md", "[b](faq.md)"), ["design/x.md: faq.md"]
        )
        self.assertEqual(broken_links("design/x.md", "[b](../faq.md)"), [])

    def test_routing_key_check_bites(self):
        page = "## `[routing]`\n| `models` | x |\n| `extra` | y |\n### route\n| `fallbacks` | z |\n"
        gaps = routing_key_gaps(page, ["models", "tasks"], ["fallbacks", "evidence"])
        self.assertEqual(gaps["routing"], (["tasks"], ["extra"]))
        self.assertEqual(gaps["route"], (["evidence"], []))


if __name__ == "__main__":
    unittest.main()


class QueueProviderDocs(unittest.TestCase):
    def test_caps_are_enforced(self):
        page = (DOCS / "config.md").read_text()
        section = page.split("## `[queue_providers]`", 1)[1].split("\n## ", 1)[0]
        for sentence in (
            "Caps are enforced from stage 4.",
            "A missing cap means unlimited; leave it out for unlimited.",
            "A cap of 0 refuses every new claim for that instance.",
            "Once any cap is set, a claim without a provider is refused for AI and script workers.",
        ):
            self.assertIn(sentence, section)
