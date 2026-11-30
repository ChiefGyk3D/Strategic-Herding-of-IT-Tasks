"""scripts/gen_wiki.py mirrors docs/ into a flat wiki tree and refuses anything that could damage the result."""

import contextlib
import importlib.util
import io
import os
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHA = "0123456789abcdef0123456789abcdef01234567"
URL = "https://example.org/team/proj"


def load_script():
    spec = importlib.util.spec_from_file_location("gen_wiki", ROOT / "scripts" / "gen_wiki.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gw = load_script()

HOME = "# Home\n\nStart with [Guide](guide.md#top) and the [design](design/plan.md).\n"
GUIDE = "# Guide\n\nBack to [home](home.md). A `[code](missing.md)` span stays.\n\n```text\n[fenced](nope.md)\n```\n"
SIDEBAR = "**Start**\n\n- [Home](home.md)\n- [Guide](guide.md)\n"


class Fixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.addCleanup(self._tmp.cleanup)
        self.repo = Path(self._tmp.name).resolve() / "repo"
        self.docs = self.repo / "docs"
        (self.docs / "design").mkdir(parents=True)
        (self.docs / "design" / "plan.md").write_text("# Plan\n")
        self.write("home.md", HOME)
        self.write("guide.md", GUIDE)
        self.write("_sidebar.md", SIDEBAR)

    def write(self, name, text):
        (self.docs / name).write_text(text, encoding="utf-8")

    def run_gen(self, out=None, commit=SHA, url=URL, **kw):
        return gw.generate(self.repo, out or self.repo / "wiki-out", commit, url, **kw)

    def read_out(self, out=None):
        out = out or self.repo / "wiki-out"
        return {p.name: p.read_text(encoding="utf-8") for p in sorted(out.iterdir())}


class Rendering(Fixture):
    def test_pages_are_named_and_links_rewritten(self):
        self.assertEqual(self.run_gen(), ["Guide.md", "Home.md", "_Sidebar.md"])
        files = self.read_out()
        self.assertEqual(len(files), 3)
        self.assertIn("[Guide](Guide#top)", files["Home.md"])
        self.assertIn(f"[design]({URL}/blob/{SHA}/docs/design/plan.md)", files["Home.md"])
        self.assertTrue(files["Home.md"].startswith("> Generated from docs/home.md at 0123456."))

    def test_code_is_left_alone(self):
        text = self.read_out_after()["Guide.md"]
        self.assertIn("`[code](missing.md)`", text)
        self.assertIn("[fenced](nope.md)", text)
        self.assertIn("[home](Home)", text)

    def read_out_after(self):
        self.run_gen()
        return self.read_out()

    def test_sidebar_comes_from_the_source_file(self):
        side = self.read_out_after()["_Sidebar.md"]
        self.assertEqual(side, "**Start**\n\n- [Home](Home)\n- [Guide](Guide)\n")

    def test_a_link_wrapped_over_two_lines_is_rewritten(self):
        self.write("guide.md", "# Guide\n\nsee [the\nhome page](home.md) now\n")
        self.assertIn("home page](Home)", self.read_out_after()["Guide.md"])

    def test_output_is_deterministic(self):
        first = self.read_out_after()
        self.run_gen()
        self.assertEqual(first, self.read_out())

    def test_the_real_docs_generate_and_every_page_is_in_the_sidebar(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as scratch:
            out = Path(scratch) / "wiki-out"
            pages = gw.generate(ROOT, out, SHA, URL)
            self.assertGreater(len(pages), 20)
            self.assertIn("Home.md", pages)
            self.assertIn("Commands.md", pages)
            side = (out / "_Sidebar.md").read_text(encoding="utf-8")
            for page in pages:
                if page != "_Sidebar.md":
                    self.assertIn(f"]({page.removesuffix('.md')})", side, page)
            for page_file in out.iterdir():
                self.assertNotIn("](docs/", page_file.read_text(encoding="utf-8"), page_file.name)


class Refusals(Fixture):
    """Negative cases: each guard must bite."""

    def fails(self, fragment, **kw):
        with self.assertRaises(gw.WikiError) as caught:
            self.run_gen(**kw)
        self.assertIn(fragment, str(caught.exception))

    def test_sidebar_missing_a_page(self):
        self.write("_sidebar.md", "- [Home](home.md)\n")
        self.fails("does not list guide.md")

    def test_sidebar_linking_a_missing_page(self):
        self.write("_sidebar.md", SIDEBAR + "- [Ghost](ghost.md)\n")
        self.fails("ghost.md, which is not a page")

    def test_sidebar_listing_a_page_twice(self):
        self.write("_sidebar.md", SIDEBAR + "- [Again](guide.md)\n")
        self.fails("more than once")

    def test_sidebar_file_is_required(self):
        (self.docs / "_sidebar.md").unlink()
        self.fails("_sidebar.md")

    def test_link_to_a_missing_file(self):
        self.write("guide.md", "[x](no-such.md)\n")
        self.fails("does not exist")

    def test_link_to_the_sidebar_source_is_not_a_page(self):
        self.write("guide.md", "[x](_sidebar.md)\n")
        self.fails("not a wiki page")

    def test_link_out_of_docs_needs_a_repo_url(self):
        self.fails("--repo-url", url=None)

    def test_link_out_of_the_repository(self):
        self.write("guide.md", "[x](../../outside.md)\n")
        self.fails("leaves the repository")

    def test_home_page_is_required(self):
        (self.docs / "home.md").unlink()
        (self.docs / "_sidebar.md").write_text("- [Guide](guide.md)\n")
        self.fails("home.md is missing")

    def test_html_link_attributes_are_refused(self):
        self.write("guide.md", '<a href="home.md">x</a>\n')
        self.fails("HTML link attribute")

    def test_a_link_title_is_refused_not_guessed(self):
        self.write("guide.md", '[x](home.md "title")\n')
        self.fails("cannot read a link")

    def test_symbolic_link_in_docs(self):
        os.symlink(self.docs / "guide.md", self.docs / "alias.md")
        self.fails("symbolic link")

    def test_page_names_that_collide_ignoring_case(self):
        self.write("Guide.md", "# G\n")
        self.fails("already uses")

    def test_bad_commit(self):
        self.fails("40 hex", commit="abc")

    def test_out_outside_the_repository(self):
        with tempfile.TemporaryDirectory() as other:
            self.fails("inside the repository", out=Path(other) / "w")

    def test_out_that_is_the_repository(self):
        self.fails("inside the repository", out=self.repo)

    def test_out_that_is_a_symbolic_link(self):
        target = self.repo / "real"
        target.mkdir()
        os.symlink(target, self.repo / "wiki-out")
        self.fails("symbolic link")

    def test_non_empty_out_without_a_record(self):
        out = self.repo / "wiki-out"
        out.mkdir()
        (out / "keep.md").write_text("mine\n")
        self.fails("not written by gen_wiki")
        self.assertEqual((out / "keep.md").read_text(), "mine\n")

    def test_edited_output_is_not_overwritten(self):
        self.run_gen()
        (self.repo / "wiki-out" / "Home.md").write_text("edited\n")
        self.fails("changed since gen_wiki wrote it")

    def test_extra_file_in_output(self):
        self.run_gen()
        (self.repo / "wiki-out" / "Extra.md").write_text("x\n")
        self.fails("not written by gen_wiki")

    def test_a_deleted_generated_page_is_refused_without_a_crash(self):
        self.run_gen()
        (self.repo / "wiki-out" / "Guide.md").unlink()
        self.fails("missing since gen_wiki wrote it")
        self.assertTrue((self.repo / "wiki-out" / "Home.md").is_file())

    def test_a_page_vanishing_during_the_run_is_not_a_crash(self):
        self.run_gen()
        real = gw._check_target

        def vanish(out, root):
            owned = real(out, root)
            (self.repo / "wiki-out" / "Guide.md").unlink()
            return owned

        gw._check_target = vanish
        self.addCleanup(setattr, gw, "_check_target", real)
        self.run_gen()
        self.assertEqual(sorted(self.read_out()), ["Guide.md", "Home.md", "_Sidebar.md"])

    def test_a_rerun_replaces_only_what_it_owns(self):
        self.run_gen()
        self.write("guide.md", "# Guide\n\nnew\n")
        self.run_gen()
        self.assertIn("new", self.read_out()["Guide.md"])
        (self.docs / "guide.md").unlink()
        self.write("_sidebar.md", "- [Home](home.md)\n")
        self.write("home.md", "# Home\n")
        self.run_gen()
        self.assertEqual(sorted(self.read_out()), ["Home.md", "_Sidebar.md"])


class Confinement(Fixture):
    """--docs, --sidebar and --home may never reach outside the docs folder (items of PR 130)."""

    def fails(self, fragment, **kw):
        with self.assertRaises(gw.WikiError) as caught:
            self.run_gen(**kw)
        self.assertIn(fragment, str(caught.exception))

    def test_sidebar_with_a_parent_reference(self):
        (self.repo / "outside.md").write_text("- [Home](home.md)\n- [Guide](guide.md)\n")
        self.fails("plain file name", sidebar="../outside.md")

    def test_sidebar_with_a_subfolder(self):
        self.fails("plain file name", sidebar="design/plan.md")

    def test_sidebar_absolute(self):
        self.fails("plain file name", sidebar=str(self.docs / "_sidebar.md"))

    def test_sidebar_that_is_a_symbolic_link(self):
        (self.repo / "real.md").write_text(SIDEBAR)
        (self.docs / "_sidebar.md").unlink()
        os.symlink(self.repo / "real.md", self.docs / "_sidebar.md")
        self.fails("_sidebar.md", sidebar="_sidebar.md")

    def test_home_with_a_parent_reference_or_path(self):
        self.fails("plain file name", home="../home.md")
        self.fails("plain file name", home="design/plan.md")

    def test_docs_absolute(self):
        self.fails("relative", docs=self.docs)

    def test_docs_with_a_parent_reference(self):
        self.fails("..", docs=Path("docs/../docs"))

    def test_docs_that_is_a_symbolic_link(self):
        os.symlink(self.docs, self.repo / "docs-link")
        self.fails("symbolic link", docs=Path("docs-link"))

    def test_docs_below_a_symbolic_link(self):
        elsewhere = self.repo / "real"
        elsewhere.mkdir()
        os.symlink(elsewhere, self.repo / "via")
        os.symlink(self.docs, elsewhere / "d")
        self.fails("symbolic link", docs=Path("via/d"))

    def test_a_plain_relative_docs_folder_still_works(self):
        self.assertEqual(self.run_gen(docs=Path("docs")), ["Guide.md", "Home.md", "_Sidebar.md"])


class Command(Fixture):
    def test_main_writes_and_reports(self):
        with contextlib.redirect_stdout(io.StringIO()):
            code = gw.main(["--out", str(self.repo / "wiki-out"), "--commit", SHA, "--repo-url", URL], root=self.repo)
        self.assertEqual(code, 0)
        self.assertTrue((self.repo / "wiki-out" / "Home.md").is_file())

    def test_main_returns_one_on_error(self):
        (self.docs / "_sidebar.md").unlink()
        with contextlib.redirect_stderr(io.StringIO()):
            code = gw.main(["--out", str(self.repo / "wiki-out")], root=self.repo)
        self.assertEqual(code, 1)

    def test_default_repo_url_comes_from_the_environment(self):
        old = {k: os.environ.get(k) for k in ("GITHUB_REPOSITORY", "GITHUB_SERVER_URL")}
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v) for k, v in old.items()])
        os.environ["GITHUB_REPOSITORY"] = "team/proj"
        os.environ["GITHUB_SERVER_URL"] = "https://example.org"
        self.assertEqual(gw._default_repo_url(), URL)
        os.environ["GITHUB_REPOSITORY"] = "not a repo"
        self.assertIsNone(gw._default_repo_url())

    def test_the_script_names_no_machine_or_person(self):
        text = (ROOT / "scripts" / "gen_wiki.py").read_text(encoding="utf-8")
        self.assertNotIn("/home/", text)
        self.assertNotIn("ChiefGyk3D", text)


class WorkflowPin(unittest.TestCase):
    def test_wiki_workflow_pins_the_shared_workflow_by_commit_with_a_version_comment(self):
        text = (ROOT / ".github" / "workflows" / "wiki.yml").read_text(encoding="utf-8")
        line = next(x for x in text.splitlines() if "wiki-publish.yml@" in x)
        self.assertRegex(line, r"@[0-9a-f]{40} # v\d+\.\d+\.\d+$")
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        pins = set(re.findall(r"git-your-ship-together/\S+@([0-9a-f]{40}) # (v[\d.]+)", ci))
        self.assertEqual(len(pins), 1)
        self.assertIn(re.search(r"@([0-9a-f]{40}) # (v[\d.]+)", line).groups(), pins)


if __name__ == "__main__":
    unittest.main()
