"""Documentation matches the code (issue #124): every command route, config key and doc link is covered.

The checks take their text as arguments so each has a negative case proving it bites.
"""

import re
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)

from shit import cli, config

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"

_SHIT_WORD = re.compile(r"`shit ([a-z][a-z-]*)")
_LINK = re.compile(r"\]\(([^)#\s]+)(?:#[^)\s]*)?\)")


def missing_from_readme(readme, routes):
    """Route names the README does not list as `name` in backticks."""
    return [name for name in routes if f"`{name}`" not in readme]


def missing_from_table(commands_page, routes):
    """Routes without a row of the form | `shit NAME ...` | in the command reference."""
    return [
        name
        for name in routes
        if not re.search(rf"^\| `shit {re.escape(name)}[ `]", commands_page, re.MULTILINE)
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


def broken_links(page_name, text):
    """Relative links in a docs page that point at nothing."""
    bad = []
    for target in _LINK.findall(text):
        if re.match(r"[A-Za-z][A-Za-z0-9+.-]*:|//", target):
            continue
        if not (DOCS / target).resolve().exists():
            bad.append(f"{page_name}: {target}")
    return bad


class Coverage(unittest.TestCase):
    def setUp(self):
        self.readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.commands = (DOCS / "commands.md").read_text(encoding="utf-8")
        self.routes = list(cli.ROUTES)

    def test_routes_were_collected(self):
        self.assertGreaterEqual(len(self.routes), 15)
        self.assertIn("assets", self.routes)

    def test_readme_lists_every_route(self):
        self.assertEqual(missing_from_readme(self.readme, self.routes), [])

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
        for key in ("models", "local_models", "cyber_model", "gated_models", "pace_threshold", "tasks"):
            self.assertIn(f"`{key}`", page, key)
        self.assertIn("SHIT_DENY_FILE", page)

    def test_every_docs_page_links_only_to_files_that_exist(self):
        pages = sorted(DOCS.glob("*.md"))
        self.assertGreater(len(pages), 10)
        bad = []
        for page in pages:
            bad += broken_links(page.name, page.read_text(encoding="utf-8"))
        self.assertEqual(bad, [])

    def test_faq_exists_and_is_linked_from_the_reference(self):
        self.assertTrue((DOCS / "faq.md").is_file())
        self.assertIn("faq.md", self.commands + self.readme)


class Negative(unittest.TestCase):
    """Each guard must fail on a deliberately broken input."""

    def test_readme_check_bites(self):
        self.assertEqual(missing_from_readme("`init` and `task`", ["init", "task", "assets"]), ["assets"])

    def test_table_check_bites(self):
        page = "| `shit init` | x |\n| `shit task create` | y |\n"
        self.assertEqual(missing_from_table(page, ["init", "task", "close"]), ["close"])

    def test_table_check_wants_the_row_start(self):
        self.assertEqual(missing_from_table("see `shit close` here", ["close"]), ["close"])

    def test_unknown_word_check_bites(self):
        self.assertEqual(unknown_command_words("run `shit frobnicate` now", ["init"]), ["frobnicate"])
        self.assertEqual(unknown_command_words("run `shit init` now", ["init"]), [])

    def test_config_check_bites(self):
        schema = {"": {"schema_version": 1}, "idle": {"mode": 1, "capacity": 1}}
        page = "`schema_version`\n## `[idle]`\n`mode`\n"
        self.assertEqual(missing_config_keys(page, schema), ["idle.capacity"])
        self.assertEqual(missing_config_keys("`schema_version`", schema), ["[idle]"])

    def test_link_check_bites(self):
        self.assertEqual(broken_links("x.md", "[a](no-such-page.md)"), ["x.md: no-such-page.md"])
        self.assertEqual(broken_links("x.md", "[a](https://example.org/z.md) [b](faq.md)"), [] if (DOCS / "faq.md").exists() else ["x.md: faq.md"])


if __name__ == "__main__":
    unittest.main()
