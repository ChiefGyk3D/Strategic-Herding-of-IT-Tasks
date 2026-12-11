"""The optional terminal interface (docs/design/tui-framework.md; install with `pip install .[tui]`).

Nothing here imports Textual at import time: the core install is dependency-free and the plain CLI
never loads this package's app module. `launch()` imports it on demand."""

import sys

MISSING = "shit: the terminal interface needs the optional extra: pip install 'shit-tasks[tui]'"


def launch():
    """Run the terminal interface. Exit code 2 with a fixed message when Textual is not installed."""
    try:
        from .app import ShitApp
    except ModuleNotFoundError as error:
        if (
            error.name != "textual"
        ):  # a broken install is not a missing extra: let it surface
            raise
        print(MISSING, file=sys.stderr)
        return 2
    ShitApp().run()
    return 0
