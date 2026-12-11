"""The Textual app. Dark mode only: there is no light theme, no theme switcher and no command palette.

Imported only by `shit.tui.launch()`, so a missing Textual never affects the plain CLI."""

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.theme import Theme
from textual.widgets import Footer, Static

from . import registry


class ShitApp(App):
    TITLE = "shit"
    ENABLE_COMMAND_PALETTE = (
        False  # no palette, so no theme search and no other palette entries
    )
    BINDINGS = [Binding("q", "quit", "Quit")] + [
        Binding(a.key, f"cli('{a.id}')", a.label) for a in registry.ACTIONS
    ]

    def __init__(self, runner=None):
        self._locked = False
        super().__init__()  # registers the built-in themes; the light ones are skipped below
        self._locked = True
        self._runner = runner or self._run_suspended
        self.theme = "textual-dark"

    def register_theme(self, theme: Theme) -> None:
        if not theme.dark:
            if self._locked:
                raise ValueError(
                    "light themes are not allowed: this interface is dark mode only"
                )
            return  # a built-in light theme during construction: never registered
        super().register_theme(theme)

    def action_change_theme(self) -> None:
        """Inert: the theme cannot be changed."""

    def search_themes(self) -> None:
        """Inert: there is no theme search."""

    def compose(self) -> ComposeResult:
        yield Static("\n".join(f"{a.key}  {a.label}" for a in registry.ACTIONS))
        yield Footer()

    def action_cli(self, action_id: str) -> None:
        self._runner(registry.get(action_id))

    def _run_suspended(self, action):
        with self.suspend():
            return registry.run(action)
