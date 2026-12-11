# Design: TUI framework decision

Issue: ChiefGyk3D/Strategic-Herding-of-IT-Tasks#139  
Epic: #138  
Status: decided; dark-only lock and headless test proven in #217 (see Dark-only lock and the action registry).

## Context and constraints

SHIT needs an optional terminal interface. macOS and Linux are primary targets; Windows support is best effort. The interface is dark theme only. Python 3.11 or later is required. The existing CLI must work without the TUI or its dependencies, and every TUI action must have full CLI parity. The plain CLI is the accessible primary path; this is a requirement of the TUI epic, not a claim that every terminal or assistive technology combination has been verified.

The interface must be testable without a real terminal. All dependencies must be pinned, and new releases must be held at least seven days before merging. Installed size and the complete transitive dependency tree were measured under issue #215 (see Measurement).

## Comparison

Sources in every row were read on 2026-12-06. VERIFIED identifies the supplied research findings; INFERRED identifies a conclusion that still needs validation. Wheel sizes are download sizes, not installed sizes.

| Candidate | Evidence and fit | Source (read 2026-12-06) |
| --- | --- | --- |
| Textual 8.2.8 | VERIFIED: released 2026-06-30 (160 days old on the read date); MIT; wheel 731.4 kB; direct dependencies `markdown-it-py[linkify]`, `mdit-py-plugins`, `platformdirs`, `pygments`, `rich>=14.2.0`, and `typing-extensions`; classifiers list Windows 10 and 11. `run_test()` and Pilot provide headless testing. Its theme API has a dark flag and `textual-dark`. No published advisories; no documented screen-reader support found. INFERRED: a dark-only lock is possible, but needs a spike. | [PyPI release](https://pypi.org/project/textual/8.2.8/), [testing](https://textual.textualize.io/guide/testing/), [design](https://textual.textualize.io/guide/design/), [advisories](https://github.com/Textualize/textual/security/advisories) |
| urwid 5.2.1 | VERIFIED: released 2026-11-25; LGPL-2.1-only; wheel 775.1 kB; depends on `wcwidth`; Windows support is partial (Windows 10+, UTF-8 only). No documented headless test API found. Five published advisories include one High in July 2026 and two in November 2026, mostly affecting the web display backend. INFERRED: that backend would not be used. | [PyPI release](https://pypi.org/project/urwid/5.2.1/), [manual](https://urwid.org/manual/), [advisories](https://github.com/urwid/urwid/security/advisories) |
| prompt_toolkit 3.0.53 | VERIFIED: released 2026-07-26; BSD; wheel 392.3 kB; one dependency, `wcwidth`. Headless testing uses `create_pipe_input` and `DummyOutput` (Windows uses `Win32PipeInput`). No published advisories; no screen-reader statement found. | [PyPI release](https://pypi.org/project/prompt-toolkit/3.0.53/), [testing documentation](https://python-prompt-toolkit.readthedocs.io/en/stable/pages/advanced_topics/unit_testing.html), [advisories](https://github.com/prompt-toolkit/python-prompt-toolkit/security/advisories) |
| curses (stdlib) | VERIFIED: documented as Unix-only; no headless mode described. INFERRED: Windows would need a third-party package. | [Python curses documentation](https://docs.python.org/3/library/curses.html) |
| blessed 1.53.0 | VERIFIED: released 2026-11-20; MIT; a terminal-control layer rather than a widget toolkit, making it a poor fit for this interface. | [PyPI release](https://pypi.org/project/blessed/1.53.0/), [documentation](https://blessed.readthedocs.io/en/latest/) |

Accessibility documentation for urwid and prompt_toolkit was not verified. Secondary search results suggesting TUIs hamper screen readers are only a lead, not evidence of a specific framework's accessibility.

## Decision

Choose Textual as an optional `shit[tui]` extra. Trade: its widget and headless testing facilities add a dependency tree of nine packages and about 18.7 MiB installed (see Measurement).

Keep the plain CLI as the accessible primary path with full parity for every TUI action. Trade: maintaining and testing two interfaces takes work, but preserves a path that does not require the TUI.

Name prompt_toolkit as the fallback if the pinned Textual tree proves too heavy or screens stay simple. Trade: its smaller direct dependency footprint may require more interface construction.

Reject urwid: partial Windows support, no documented headless test API found, and its advisory history weigh against it. Trade: this gives up a mature toolkit with one direct dependency.

Reject curses: Unix-only documentation and no described headless mode do not meet the portability and testability goals without further work. Trade: this gives up a standard-library option.

Reject blessed as the primary framework: it is a terminal-control layer, not a widget toolkit. Trade: a lower-level layer would give more control but require building the widgets.

## Consequences and risks

The extra and interface are design targets, not shipped features. A normal CLI installation must not import or require Textual. TUI actions must use the same underlying behavior as the CLI and retain parity as features change. Windows remains best effort, and the existing installation guide's Windows and WSL2 limitations still apply.

Textual's dark-only lock is inferred, not proven; a theme API alone does not establish that users cannot switch to a light theme. Headless testing must be demonstrated in this project. Accessibility across real environments remains unknown. The tree and size are measured (see Measurement); the fallback to prompt_toolkit stays open if that weight proves too heavy. No documented screen-reader support is not proof that all screen readers fail, and CLI parity alone does not establish accessibility for every user.

## Measurement

Measurement read on 2026-12-11 (issue #215). Method: a fresh virtual environment (Python 3.13.5, pip 25.1.1) installed the `tui` extra of this project; `pip check` reported no broken requirements. Size is the sum of the bytes of every file in each distribution's RECORD (including compiled `.pyc` files). Upload dates are from the PyPI JSON API for that exact release. Each pin is the newest release at least 7 days old on the read date: platformdirs 4.14.10 was uploaded 2026-12-09 and is held back, so `platformdirs==4.14.9` is pinned.

Tree: `textual` requires `markdown-it-py[linkify]` (which brings `linkify-it-py`), `mdit-py-plugins`, `platformdirs`, `pygments`, `rich` and `typing-extensions`; `rich` requires `markdown-it-py` and `pygments`; `markdown-it-py` requires `mdurl`; `mdit-py-plugins` requires `markdown-it-py`. Nine packages in all (the Requires column and the closure test cover any package added later). `linkify-it-py` 2.2.0 declares no runtime dependency (its METADATA lists only test, dev, benchmark and doc extras), so no `uc-micro-py` is installed; a `pip freeze` of the clean venv equals the nine pins (checked again 2026-12-11). The Requires column is read from each installed package's METADATA.

| Package | Version | Uploaded | Installed bytes | Requires |
| --- | --- | --- | --- | --- |
| textual | 8.2.8 | 2026-06-30 | 6130415 | markdown-it-py, linkify-it-py, mdit-py-plugins, platformdirs, pygments, rich, typing-extensions |
| rich | 15.0.0 | 2026-04-12 | 2592771 | markdown-it-py, pygments |
| Pygments | 2.21.0 | 2026-08-17 | 8553648 | none |
| markdown-it-py | 4.3.0 | 2026-11-10 | 530603 | mdurl |
| mdit-py-plugins | 0.7.0 | 2026-11-10 | 376636 | markdown-it-py |
| mdurl | 0.1.2 | 2022-08-14 | 40755 | none |
| linkify-it-py | 2.2.0 | 2026-08-29 | 115922 | none |
| platformdirs | 4.14.9 | 2026-11-27 | 901459 | none |
| typing-extensions | 4.16.0 | 2026-07-02 | 348681 | none |

Installed size of the extra: 18.7 MiB (19590890 bytes), on top of an install that has no dependencies. The core install stays dependency-free (`dependencies = []`).

Enforcement: `tests/test_tui_extra.py` fails if any `tui` entry is not an exact `name==version` pin, if this table and the pins differ, or if a pin was less than 7 days old on the read date; `.github/dependabot.yml` carries a 7 day cooldown for the pip ecosystem. Unverified: that Dependabot's pip updater rewrites pins inside `optional-dependencies` (the cooldown is configured; the first update PR will show it). Re-measure and update the table with every bump.

CIA of the pinned extra. Confidentiality: nine third-party packages run in the user's terminal with the user's file access, so each is pinned, held 7 days and installed only on request; the core install stays dependency-free. Integrity: exact pins plus a test that fails on an unpinned or unrecorded package stop a silent upgrade. Availability: the plain CLI never imports these packages, so a bad release or a failed install cannot block it. Hardening level: moderate (exact pins, 7 day hold, closure test); hash-locked installs were not added because the extra is optional, traded against the upkeep of regenerating hashes on every bump.

## Dark-only lock and the action registry

Spike from issue #217; code in `shit/tui/`, tests in `tests/test_tui_dark_lock.py` and `tests/test_tui_registry.py`.

Dark-only lock (proven, Textual 8.2.8). `ShitApp` skips every built-in theme whose `dark` flag is false while Textual registers them, then sets `textual-dark`. After construction `register_theme` raises `ValueError` for a light theme, so `app.theme = "textual-light"` raises Textual's `InvalidThemeError` (the theme is not registered) and the theme stays dark. `ENABLE_COMMAND_PALETTE` is false (no palette, so no theme entry), and `action_change_theme` and `search_themes` are inert. Not covered: an ANSI-colored terminal paints its own background, and a user who sets `TEXTUAL_THEME` or a terminal light palette is outside this lock.

Headless test. `run_test()` with Pilot needs no terminal and runs under the repo's unittest command (`unittest.IsolatedAsyncioTestCase`). It needs the `tui` extra: without it the app tests skip. The CI adapter still to add: `python -m pip install '.[tui]'` in the python job's install command (today it installs nothing), otherwise these tests never run in CI.

Core stays dependency-free. `shit.tui` and `shit.tui.registry` import no Textual; `shit.tui.app` is imported only by `shit.tui.launch()`, which prints a fixed message and returns exit code 2 when the extra is absent. Tests run the CLI in a subprocess with `textual` blocked.

Action registry (the single source that #216 enumerates). `shit/tui/registry.py` holds `ACTIONS`, a tuple of frozen `Action(id, label, key, argv)`: `id` is unique and stable, `key` is the unique key binding, and `argv` is the CLI arguments after `shit`, with `argv[0]` a command in `shit.cli.ROUTES`. The app builds its bindings and screen text from `ACTIONS`, and an action runs through `registry.run(action)`, which calls `shit.cli.main(list(action.argv))`: the TUI action and the CLI command are the same code path. `registry.get(id)` looks one up. The parity test (#216) iterates `ACTIONS` and checks each `argv[0]` against `ROUTES`; adding an action means editing only this tuple. Registered so far: `doctor`.

## Follow-ups to file

1. Spike a dark-only lock and a headless Pilot test without a terminal. Done in #217 (see Dark-only lock and the action registry).
2. Measure installed size and the complete transitive dependency tree; pin every dependency and enforce the seven-day hold on new releases. Done in #215 (see Measurement).
3. Add a CLI-parity test for every TUI action.
