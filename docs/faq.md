# FAQ

## Do I need an AI assistant to use the `shit` command?

No. The command records tasks, evidence, reports, reviews and decisions in a local store and enforces the task lifecycle. A person, a script or an assistant can be the `--actor`. The roles and packs are separate files you copy into your assistant's folder with [`shit assets`](assets.md).

## Which assistants does it work with?

The role and pack files come in sets for Claude, Codex and Copilot, plus plain prompts for a local model. The `shit` command itself does not call any model. See [getting-started.md](getting-started.md).

## Where is my data kept?

In `.shit/` inside your project: a SQLite database (`store.sqlite3`), a lock file and the record files. Nothing is sent anywhere. Add `.shit/` to `.gitignore` unless you want it in your history. See [store.md](store.md).

## `shit init` says "precondition missing" (exit 9).

You are not inside a Git repository. Run `git init` first, or change into the project. See [init.md](init.md).

## Why can't I move a task to `approved` as the wrapper or the model?

Only a human may approve, and only the wrapper enters `running`. The rules are in [lifecycle.md](lifecycle.md). A transition the table does not permit exits 4 and changes nothing.

## `shit close` fails with exit 9, 3 or 10.

Exit 9 means a required record is missing: a successful report, or a latest review that is a `pass` recorded by a human. Exit 3 means an evidence file changed after it was recorded. Exit 10 means the latest effective [decision](records.md) is not an `accepted` one recorded by a human. Details are in [close.md](close.md).

## Can I reopen a closed task?

No. `closed` is terminal. Create a new task and link it in the summary or a [decision](records.md).

## Does `shit privacy-scan` print the secret it found?

No. It prints the file path and line number only, and for a deny-list hit the entry number. See [privacy-scan.md](privacy-scan.md).

## How do I keep private terms out of the repository?

Put them in a deny list outside the repository (mode 0600) and point `--deny-file` or `SHIT_DENY_FILE` at it. Do not commit the list.

## What do the exit codes mean?

[exit-codes.md](exit-codes.md) has the full table. Errors are fixed short messages; they never repeat what you typed.

## Which Python do I need?

Python 3.11 or later. There are no other dependencies.

## Do the old `python3 -m shit.<module>` commands still work?

Yes, but `shit COMMAND` is the documented form. `shit --help` lists every command, and [commands.md](commands.md) explains each.

## Why can't I edit the wiki pages?

The wiki is generated from the files in `docs/`. Edit the file in the repository and the next run replaces the page.

## Can I change the role and pack files after exporting them?

The packaged files are generated from a pinned source and refreshed with `make refresh`. Copies you export into your own project are yours to adapt; `shit assets export` never overwrites them.
