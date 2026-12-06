# shit init

```text
shit init [--backend BACKEND]
```

Creates the `.shit` store in the current project. Run it once, from inside the project's Git repository (the command finds the repository root from your working directory). The store is a SQLite database; the only accepted `--backend` value is `sqlite`, which is also the default. The old `files` value is refused.

Real output in a new repository:

```text
$ shit init
{
  "initialized": true
}
[exit 0]
```

`.shit/` then holds `store.sqlite3`, a `lock` file and a `tasks` directory. Running `shit init` again on an existing store also exits 0.

Outside a Git repository it stops:

```text
$ shit init
shit: precondition missing
[exit 9]
```

Add `.shit/` to your `.gitignore` if you do not want the store in your history; it is local state. Exit codes are in [exit-codes.md](exit-codes.md); the store itself is described in [store.md](store.md).
