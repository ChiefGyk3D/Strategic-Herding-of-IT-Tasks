# Worker worktrees

`shit-worktree add AGENT BRANCH` creates a linked Git worktree on a new branch from the main checkout's `HEAD`. Uncommitted changes stay in the original checkout. Workers running as the same user still have access to each other's files.

## Create a checkout

Start in the main checkout with [`shit init`](init.md) complete. The helper stays disabled until you set `root` under [`[worktree]`](config.md#worktree) in the project's `config.toml`. Choose an absolute path you own outside the repository. It cannot be a parent of the repository either.

```toml
[worktree]
root = "/srv/agent-trees"
mode = "0700"
```

Use the standalone command or its Python module equivalent. Run only one for a given destination.

```sh
shit-worktree add worker-1 feature/example
```

From a source checkout, the equivalent is `python3 -m shit_worktree add worker-1 feature/example`. With the example settings, success prints `/srv/agent-trees/worker-1` and exits 0. The agent name selects the directory. The branch can contain slashes.

Use one component for the agent and up to 255 characters for the whole branch name. Each component starts with an ASCII letter or digit and can contain letters, digits, dots, underscores and hyphens, up to 128 characters. Avoid `..` anywhere, a trailing dot or `.lock`, and the branch name `HEAD`.

## Permissions

The default `"0700"` gives only the owner access. Choose `"0750"` only if the owning group may read the checkout. The mode applies to the new checkout directory. Missing parent directories are created with `0700`, so group access also requires traversable parents. Existing parent permissions stay unchanged.

### When a 0775 ancestor passes

On Linux, a `0775` ancestor you own can pass if SHIT verifies a local user private group (UPG). This exception leaves the checkout mode at `"0700"` or `"0750"`.

- The directory group must be your primary group and have your username. No other account may have that primary group or appear on its member list.
- The Name Service Switch (NSS) entries in `/etc/nsswitch.conf` for `passwd` and `group` must each specify `files` or `files systemd`. The same restriction applies to `initgroups` if present. Duplicate entries for those databases fail the check.
- The group name, ID and membership must match a single local `/etc/group` record. The full NSS account list must match the names, user IDs and primary group IDs in `/etc/passwd`.

If membership cannot be verified, choose a directory without group or other write permissions. A shared group does not qualify even if its name matches yours.

## If creation fails

The helper exits 2 with `shit-worktree: invalid settings, unsafe path or Git failure` for a failed checkout. Check the following before retrying.

1. Confirm the main checkout has a real `.git` directory, a committed `HEAD` and a readable project configuration.
2. Check ownership, permissions and symlinks along the destination path. The helper refuses an existing destination, even an empty directory.
3. Check the [local Git settings the helper refuses](config.md#worktree). It disables hooks and ignores caller Git environment overrides.
4. Inspect the branch list and worktrees for a partial checkout. The helper tries to remove an empty reservation after a Git failure. It leaves nonempty directories intact and a new branch may remain.
