# Repository privacy hook

Run `shit init --hooks` from a repository to install a pre-commit hook. It runs `shit privacy-scan` on the whole working tree, since that scanner does not accept staged paths. Findings block the commit and report counts and locations, not matched text. The scanner may also report a failure rather than a clean result.

The installed hook is readable and executable only by its owner. Running the installer again replaces a managed hook whose permissions have changed. New hook directories and files are created with owner-only permissions; installation refuses if the umask removes an owner permission needed to run the hook.

If the scanner is unavailable or fails for a reason other than findings, the hook warns and permits the commit. Set `SHIT_HOOK_STRICT=1` to block on those failures. The executable must be on `PATH` when Git runs the hook.

The installer reads only the repository's `.git/config`. A relative `core.hooksPath` inside the repository is supported; absolute and outside paths, symlinks, configuration includes, quoted or escaped values, comments in values, and worktree `.git` files are refused. A fresh installation uses a no-clobber link. For removal or replacement, the installer moves the hook aside and verifies its identity before removing it. The `pre-commit` name is briefly absent during this operation. If a foreign hook is moved by a race, it is restored without overwriting a new hook; if restoration fails, its temporary path is reported relative to the repository, with unsafe characters escaped. To chain the scanner manually, add `shit privacy-scan --hook` to the existing hook and handle its exit status.

Run `shit init --hooks --uninstall` to remove a managed hook. `git commit --no-verify` skips the hook.

## Known limits

A global `core.hooksPath` makes the repository-local hook ineffective. After installation, run:

```sh
git config --show-origin --get core.hooksPath
```

No output means Git uses the repository hooks directory. Any output means Git uses another directory and this hook will not run until that setting is changed or the hook is installed there. This hook is a convenience guard, not a security boundary; CI must scan too.
