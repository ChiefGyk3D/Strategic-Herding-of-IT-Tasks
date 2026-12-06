# Repository privacy hook

Run `shit init --hooks` from a repository to install a pre-commit hook. It runs `shit privacy-scan` on the whole working tree, since that scanner does not accept staged paths. Findings block the commit and report counts and locations, not matched text. The scanner may also report a failure rather than a clean result.

If the scanner is unavailable or fails for a reason other than findings, the hook warns and permits the commit. Set `SHIT_HOOK_STRICT=1` to block on those failures. The executable must be on `PATH` when Git runs the hook.

The installer reads only the repository's `.git/config`. A relative `core.hooksPath` inside the repository is supported; absolute and outside paths, symlinks, configuration includes and worktree `.git` files are refused. Existing foreign hooks are never replaced. To chain the scanner manually, add `shit privacy-scan --hook` to the existing hook and handle its exit status.

Run `shit init --hooks --uninstall` to remove a managed hook. `git commit --no-verify` skips the hook. This is a convenience guard, not a security boundary; CI must scan too.
