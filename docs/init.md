# shit init

```text
shit init [--backend BACKEND] [--attach new|existing:TASK_ID]
```

Creates the `.shit` store in the current project. Run it once, from inside the project's Git repository (the command finds the repository root from your working directory). The store is a SQLite database; the only accepted `--backend` value is `sqlite`, which is also the default. The old `files` value is refused.

On a terminal, choose `n` for new work or select a numbered existing task, or `q` to cancel. The list shows up to 20 newest tasks by ID and title. With no initialized store, only new work is available. EOF, interruption, or three invalid answers cancel without initializing. Input is limited to 64 characters per line.

For unattended use, pass `--attach new` or `--attach existing:TASK_ID`. Without a terminal or this flag, init refuses with exit 8. An existing task must already be in this project's initialized store. Attaching writes an idempotent record under `.shit/attachments/` with the task ID and UTC time; the chosen value is printed in the result.

Real output in a new repository:

```text
$ shit init --attach new
{
  "initialized": true,
  "attach": "new"
}
[exit 0]
```

`.shit/` then holds `store.sqlite3`, a `lock` file and a `tasks` directory. Running `shit init --attach new` again on an existing store also exits 0.

Outside a Git repository it stops:

```text
$ shit init
shit: precondition missing
[exit 9]
```

Add `.shit/` to your `.gitignore` if you do not want the store in your history; it is local state. Exit codes are in [exit-codes.md](exit-codes.md); the store itself is described in [store.md](store.md).
