"""Proof for issue #217: the Textual app cannot leave dark mode, tested headless with Pilot.

Needs the optional `tui` extra; without it the class is skipped (the core install stays dependency-free).
CI adapter: install the extra before the tests (`python -m pip install .[tui]`), otherwise these skip."""

import unittest

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)

try:
    import textual
except (
    ModuleNotFoundError
) as error:  # the extra is optional; any other import failure must fail
    if error.name != "textual":
        raise
    textual = None

from shit.tui import registry


@unittest.skipIf(textual is None, "optional tui extra not installed")
class DarkLock(unittest.IsolatedAsyncioTestCase):
    def make(self, runner=None):
        from shit.tui.app import ShitApp

        return ShitApp(runner=runner)

    async def test_starts_dark_and_only_dark_themes_exist(self):
        app = self.make()
        async with app.run_test():
            self.assertTrue(app.current_theme.dark)
            self.assertTrue(app.available_themes)
            self.assertTrue(all(t.dark for t in app.available_themes.values()))

    async def test_theme_switch_to_light_is_refused(self):
        from textual.app import InvalidThemeError
        from textual.theme import BUILTIN_THEMES

        light = [n for n, t in BUILTIN_THEMES.items() if not t.dark]
        self.assertTrue(light, "guard needs at least one built-in light theme to try")
        app = self.make()
        async with app.run_test():
            before = app.theme
            for name in light:
                with self.assertRaises(InvalidThemeError):
                    app.theme = name
                self.assertEqual(app.theme, before)
            self.assertTrue(app.current_theme.dark)

    async def test_registering_a_light_theme_is_refused_too(self):
        from textual.theme import BUILTIN_THEMES

        light = next(t for t in BUILTIN_THEMES.values() if not t.dark)
        app = self.make()
        async with app.run_test():
            with self.assertRaises(ValueError):
                app.register_theme(light)
            self.assertNotIn(light.name, app.available_themes)

    async def test_no_command_palette_and_theme_actions_are_inert(self):
        app = self.make()
        self.assertFalse(app.ENABLE_COMMAND_PALETTE)
        async with app.run_test() as pilot:
            await pilot.press("ctrl+p")
            await pilot.pause()
            self.assertEqual(len(app.screen_stack), 1)
            app.action_change_theme()
            app.search_themes()
            await pilot.pause()
            self.assertEqual(len(app.screen_stack), 1)
            self.assertTrue(app.current_theme.dark)

    async def test_registered_action_key_runs_the_cli_entry_headless(self):
        calls = []
        action = registry.ACTIONS[0]
        app = self.make(runner=lambda a: calls.append(a) or 0)
        async with app.run_test() as pilot:
            await pilot.press(action.key)
            await pilot.pause()
        self.assertEqual(calls, [action])

    async def test_quit_key_exits(self):
        app = self.make()
        async with app.run_test() as pilot:
            await pilot.press("q")
            await pilot.pause()
            self.assertFalse(app.is_running)


if __name__ == "__main__":
    unittest.main()
