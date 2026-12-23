# Podman worktree mount boundary

From a trusted repository root, use a trusted system Python interpreter by absolute path in isolated mode (do not resolve `python3` through `PATH`).

```sh
/usr/bin/python3 -I scripts/podman_run.py --check
```

Use an absolute system path and `-I` for every invocation, including worker runs. It makes Python ignore
`PYTHON*` environment variables and the user site directory before loading the
launcher, and avoids resolving `python3` from an untrusted `PATH`. Without it, startup hooks or a shadowed interpreter can run before the launcher refuses the
command. The executable script uses `#!/usr/bin/python3 -I` for direct execution.
Podman receives a fixed `PATH` of `/usr/local/bin:/usr/bin:/bin` for helper lookup.

Use a private, disposable checkout for each [rootless worker](podman-isolation.md).
Keep other processes running under the same account from changing the checkout
or its parent directories during validation and launch.

The launcher records the device and inode of the open worktree directory.
It scans the tree at configuration time and again when building the command.
Each scan counts up to 100,000 entries across all directories, including
symlinks. It allows only single-link regular files, directories, and symlinks
(opening child directories relative to their parents with `O_NOFOLLOW` and
skipping symlink targets). An incomplete scan, an entry over the limit, a
regular file with multiple hardlinks, or any special entry (such as a FIFO,
Unix socket, or device node) stops the run. This also excludes hardlinks
entirely within the checkout because the link count does not identify where
the other names are.

Immediately before starting `podman run`, the launcher reopens the path
component by component and compares the directory descriptor's device and
inode with the original pair. A replacement directory fails this check even
if its owner and permissions match.

Podman receives a bind source pathname. The kernel resolves that path later
at mount time. The descriptor check cannot prevent a rename after the check
or a change to files after the scan. For example, another process with write
access could add a hardlink and expose an outside file to reads and writes
through the writable mount.
