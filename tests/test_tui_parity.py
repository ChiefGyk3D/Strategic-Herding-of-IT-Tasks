"""TUI parity (issue #216): every TUI action is a CLI command and behaves exactly like it.

The registry (`shit.tui.registry.ACTIONS`) is the single list of TUI actions. For each action this proves
the same code path (the route module's `main` gets the same arguments from the registry runner and from
the CLI entry), and the same exit code, stdout and stderr for the same input in fixture repositories
(no network). A guard fails when an action is added without a CLI route or without a case here.
Needs no Textual, so it runs with or without the optional `tui` extra."""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)
from _bootstrap import make_git_dir

from shit import cli, cli_tasks
from shit.tui import registry


def fixture_empty(repo):
    """A bare repository marker with no shit store."""


def fixture_store(repo):
    """A repository with an initialized store."""
    with contextlib.redirect_stdout(io.StringIO()):
        assert cli_tasks.main(["init"], cwd=str(repo)) == 0


# One entry per registry action id: the fixtures it is compared in. Add the case with the action.
PARITY_CASES = {
    "doctor": (fixture_empty, fixture_store),
}


def unmapped(actions):
    """Ids of actions whose argv does not start with a CLI route."""
    return [a.id for a in actions if not a.argv or a.argv[0] not in cli.ROUTES]


def uncovered(actions, cases):
    """Ids of actions with no parity case, case ids that match no action, and actions with no fixture."""
    ids = {a.id for a in actions}
    empty = sorted(i for i in ids & set(cases) if not cases[i])
    return sorted(ids - set(cases)), sorted(set(cases) - ids), empty


def capture(call, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = call(*args)
    return code, out.getvalue(), err.getvalue()


@contextlib.contextmanager
def fresh_repo(fixture):
    """A new temporary repository prepared by `fixture`, made the working directory."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        make_git_dir(repo / ".git")
        fixture(repo)
        old = os.getcwd()
        os.chdir(repo)
        try:
            yield repo
        finally:
            os.chdir(old)


class Guards(unittest.TestCase):
    def test_actions_are_collected(self):
        self.assertTrue(registry.ACTIONS)

    def test_every_action_has_a_cli_route(self):
        self.assertEqual(unmapped(registry.ACTIONS), [])

    def test_every_action_has_a_parity_case(self):
        self.assertEqual(uncovered(registry.ACTIONS, PARITY_CASES), ([], [], []))

    def test_guard_bites_on_an_action_without_a_route(self):
        extra = registry.Action("ghost", "Ghost", "g", ("no-such-command",))
        self.assertEqual(unmapped(registry.ACTIONS + (extra,)), ["ghost"])
        with self.assertRaises(ValueError):
            registry.validate(registry.ACTIONS + (extra,))

    def test_guard_bites_on_an_action_without_a_case(self):
        extra = registry.Action("newone", "New", "n", ("doctor",))
        self.assertEqual(
            uncovered(registry.ACTIONS + (extra,), PARITY_CASES), (["newone"], [], [])
        )

    def test_guard_bites_on_an_action_with_no_fixture(self):
        self.assertEqual(
            uncovered(registry.ACTIONS, {**PARITY_CASES, "doctor": ()}),
            ([], [], ["doctor"]),
        )

    def test_guard_bites_on_a_stale_case(self):
        self.assertEqual(
            uncovered(registry.ACTIONS, {**PARITY_CASES, "gone": ()}),
            ([], ["gone"], []),
        )


class SameCodePath(unittest.TestCase):
    def test_runner_and_cli_reach_the_same_route_with_the_same_arguments(self):
        for action in registry.ACTIONS:
            with self.subTest(action=action.id):
                module, _ = cli.ROUTES[action.argv[0]]
                spy = mock.Mock(return_value=5)
                with mock.patch.object(module, "main", spy):
                    via_registry = registry.run(action)
                    via_cli = cli.main(list(action.argv))
                self.assertEqual((via_registry, via_cli), (5, 5))
                self.assertEqual(spy.call_count, 2)
                self.assertEqual(spy.call_args_list[0], spy.call_args_list[1])


def observe(action, fixture):
    """Run the action through the registry and through the CLI, each in its own fresh fixture repository."""
    with fresh_repo(fixture):
        via_registry = capture(registry.run, action)
    with fresh_repo(fixture):
        via_cli = capture(cli.main, list(action.argv))
    return via_registry, via_cli


class BehaviorParity(unittest.TestCase):
    def test_same_exit_code_and_output_for_every_action_and_fixture(self):
        for action in registry.ACTIONS:
            fixtures = PARITY_CASES[action.id]
            self.assertTrue(fixtures, f"{action.id} has no fixture")
            for fixture in fixtures:
                with self.subTest(action=action.id, fixture=fixture.__name__):
                    via_registry, via_cli = observe(action, fixture)
                    self.assertEqual(via_registry, via_cli)

    def test_a_silent_action_is_allowed(self):
        action = registry.get("doctor")
        with mock.patch.object(cli, "main", lambda argv=None: 0):
            via_registry, via_cli = observe(action, fixture_empty)
        self.assertEqual(via_registry, (0, "", ""))
        self.assertEqual(via_registry, via_cli)

    def test_a_repo_mutating_action_sees_the_same_start_state_on_both_sides(self):
        def mutating(argv=None):
            marker = Path("marker")
            print("seen" if marker.exists() else "fresh")
            marker.write_text("x")
            return 0

        action = registry.get("doctor")
        with mock.patch.object(cli, "main", mutating):
            via_registry, via_cli = observe(action, fixture_empty)
        self.assertEqual(via_registry, (0, "fresh\n", ""))
        self.assertEqual(via_registry, via_cli)

    def test_comparison_bites_when_the_runner_diverges(self):
        action = registry.get("doctor")
        with fresh_repo(fixture_empty):
            with mock.patch.object(cli, "main", lambda argv=None: 9):
                diverged = capture(registry.run, action)
            real = capture(cli.main, list(action.argv))
        self.assertNotEqual(diverged, real)


if __name__ == "__main__":
    unittest.main()
