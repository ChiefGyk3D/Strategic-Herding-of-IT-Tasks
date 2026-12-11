"""The optional `tui` extra (issue #215): every dependency in its transitive tree is pinned exactly,
the core install stays dependency-free, the 7 day hold is recorded, and Dependabot holds new releases."""

import re
import tomllib
import unittest
from datetime import date

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)
from _bootstrap import ROOT

HOLD_DAYS = 7
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9]+(?:\.[0-9]+)*)$")
ROW = re.compile(r"^\| ([A-Za-z0-9._-]+) \| ([0-9][0-9.]*) \| (\d{4}-\d{2}-\d{2}) \| (\d+) \|", re.M)
READ = re.compile(r"Measurement read on (\d{4}-\d{2}-\d{2})")


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def pin_problems(requirements):
    """Names of requirement strings that are not an exact `name==version` pin."""
    return [r for r in requirements if not PIN.match(r)]


def load():
    return tomllib.loads((ROOT / "pyproject.toml").read_text())


def pins():
    reqs = load()["project"]["optional-dependencies"]["tui"]
    return {norm(PIN.match(r).group(1)): PIN.match(r).group(2) for r in reqs}


def record():
    text = (ROOT / "docs/design/tui-framework.md").read_text()
    return text, {norm(n): (v, date.fromisoformat(d), int(s)) for n, v, d, s in ROW.findall(text)}


class Extra(unittest.TestCase):
    def test_core_install_has_no_dependencies(self):
        self.assertEqual(load()["project"]["dependencies"], [])

    def test_tui_extra_exists_and_is_nonempty(self):
        self.assertIn("textual", pins())
        self.assertGreaterEqual(len(pins()), 9)

    def test_every_entry_is_an_exact_pin(self):
        self.assertEqual(pin_problems(load()["project"]["optional-dependencies"]["tui"]), [])

    def test_guard_bites_on_unpinned_entries(self):
        bad = ["textual>=8", "rich", "pygments~=2.21", "x==1.*", "y==1.0 ; python_version>'3'"]
        self.assertEqual(pin_problems(bad + ["ok==1.0.0"]), bad)

    def test_no_other_extra_is_unpinned(self):
        for name, reqs in load()["project"].get("optional-dependencies", {}).items():
            self.assertEqual(pin_problems(reqs), [], name)


class Record(unittest.TestCase):
    def test_record_covers_exactly_the_pins_with_the_same_versions(self):
        _, rec = record()
        self.assertEqual({k: v[0] for k, v in rec.items()}, pins())

    def test_every_pin_was_held_at_least_seven_days_on_the_read_date(self):
        text, rec = record()
        read = date.fromisoformat(READ.search(text).group(1))
        for name, (_, uploaded, _) in rec.items():
            self.assertGreaterEqual((read - uploaded).days, HOLD_DAYS, name)

    def test_installed_size_is_recorded(self):
        text, rec = record()
        self.assertGreater(sum(s for _, _, s in rec.values()), 0)
        self.assertRegex(text, r"Installed size of the extra: [0-9.]+ MiB")


class DependabotHold(unittest.TestCase):
    def test_pip_updates_wait_seven_days(self):
        text = (ROOT / ".github/dependabot.yml").read_text()
        m = re.search(r"package-ecosystem: pip\b(.*?)(?=\n  - package-ecosystem|\Z)", text, re.S)
        self.assertIsNotNone(m, "no pip ecosystem in dependabot.yml")
        days = re.search(r"default-days:\s*(\d+)", m.group(1))
        self.assertIsNotNone(days)
        self.assertGreaterEqual(int(days.group(1)), HOLD_DAYS)


if __name__ == "__main__":
    unittest.main()
