# Design: TUI framework decision

Issue: ChiefGyk3D/Strategic-Herding-of-IT-Tasks#139  
Epic: #138  
Status: decided; implementation and validation pending.

## Context and constraints

SHIT needs an optional terminal interface. macOS and Linux are primary targets; Windows support is best effort. The interface is dark theme only. Python 3.11 or later is required. The existing CLI must work without the TUI or its dependencies, and every TUI action must have full CLI parity. The plain CLI is the accessible primary path; this is a requirement of the TUI epic, not a claim that every terminal or assistive technology combination has been verified.

The interface must be testable without a real terminal. All dependencies must be pinned, and new releases must be held at least seven days before merging. Installed size and the complete transitive dependency tree remain unverified.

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

Choose Textual as an optional `shit[tui]` extra. Trade: its widget and headless testing facilities add a dependency tree whose installed size has not yet been measured.

Keep the plain CLI as the accessible primary path with full parity for every TUI action. Trade: maintaining and testing two interfaces takes work, but preserves a path that does not require the TUI.

Name prompt_toolkit as the fallback if the pinned Textual tree proves too heavy or screens stay simple. Trade: its smaller direct dependency footprint may require more interface construction.

Reject urwid: partial Windows support, no documented headless test API found, and its advisory history weigh against it. Trade: this gives up a mature toolkit with one direct dependency.

Reject curses: Unix-only documentation and no described headless mode do not meet the portability and testability goals without further work. Trade: this gives up a standard-library option.

Reject blessed as the primary framework: it is a terminal-control layer, not a widget toolkit. Trade: a lower-level layer would give more control but require building the widgets.

## Consequences and risks

The extra and interface are design targets, not shipped features. A normal CLI installation must not import or require Textual. TUI actions must use the same underlying behavior as the CLI and retain parity as features change. Windows remains best effort, and the existing installation guide's Windows and WSL2 limitations still apply.

Textual's dark-only lock is inferred, not proven; a theme API alone does not establish that users cannot switch to a light theme. Headless testing must be demonstrated in this project. The transitive tree, installed size and accessibility across real environments remain unknown; a fallback decision depends on measurement. No documented screen-reader support is not proof that all screen readers fail, and CLI parity alone does not establish accessibility for every user.

## Follow-ups to file

1. Spike a dark-only lock and a headless Pilot test without a terminal.
2. Measure installed size and the complete transitive dependency tree; pin every dependency and enforce the seven-day hold on new releases.
3. Add a CLI-parity test for every TUI action.
