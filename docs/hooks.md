# Repository privacy hook

Run `shit init --hooks` from a repository to install a pre-commit hook. It runs `shit privacy-scan` on the whole working tree, since that scanner does not accept staged paths. Findings block the commit and report counts and locations, not matched text. The scanner may also report a failure rather than a clean result.

The installed hook is readable and executable only by its owner. Running the installer again replaces a managed hook whose permissions have changed. New hook directories and files are created with owner-only permissions; installation refuses if the umask removes an owner permission needed to run the hook.

If the scanner is unavailable or fails for a reason other than findings, the hook warns and permits the commit. Set `SHIT_HOOK_STRICT=1` to block on those failures. The executable must be on `PATH` when Git runs the hook.

The installer reads only the repository's `.git/config`. A relative `core.hooksPath` inside the repository is supported; absolute and outside paths, symlinks, configuration includes and worktree `.git` files are refused. A fresh installation uses a no-clobber link, so a hook appearing during installation is preserved. An older managed hook is checked through a no-follow file descriptor and compared with the path before replacement. A same-user process can still swap the path in the small interval between that comparison and replacement; such a process can already edit hooks directly. To chain the scanner manually, add `shit privacy-scan --hook` to the existing hook and handle its exit status.

Run `shit init --hooks --uninstall` to remove a managed hook. `git commit --no-verify` skips the hook. This is a convenience guard, not a security boundary; CI must scan too.
