"""The TUI action registry: the single source of every action the terminal interface offers.

Plain data, no Textual import. The app builds its key bindings from `ACTIONS` and runs an action by
calling the unified CLI entry with the action's `argv`, so an action and its CLI command are the same
code path by construction. The parity test (issue #216) enumerates `ACTIONS` and checks each
`argv[0]` is a route of `shit.cli.ROUTES`. Add a TUI action here and nowhere else."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Action:
    id: str  # stable name, unique
    label: str  # shown to the user
    key: str  # the key binding, unique
    argv: (
        tuple  # the CLI arguments after `shit`; argv[0] is a command in shit.cli.ROUTES
    )


def validate(actions):
    """Raise ValueError unless every action is complete, unique by id and key, and maps to a CLI route."""
    from ..cli import ROUTES

    ids, keys = set(), set()
    for a in actions:
        if not (a.id and a.label and a.key and a.argv) or not isinstance(a.argv, tuple):
            raise ValueError(f"action {a.id!r} has an empty field or a non-tuple argv")
        if a.argv[0] not in ROUTES:
            raise ValueError(f"action {a.id!r} maps to no CLI command: {a.argv[0]!r}")
        if a.id in ids or a.key in keys:
            raise ValueError(f"action {a.id!r} repeats an id or a key")
        ids.add(a.id)
        keys.add(a.key)


ACTIONS = (Action("doctor", "Check project readiness", "d", ("doctor",)),)
validate(ACTIONS)  # a bad registry fails at import, not at the key press


def get(action_id):
    for action in ACTIONS:
        if action.id == action_id:
            return action
    raise KeyError(action_id)


def run(action):
    """Run the action's CLI command in-process and return its exit code."""
    from .. import cli

    return cli.main(list(action.argv))
