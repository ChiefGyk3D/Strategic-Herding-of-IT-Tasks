"""Create a private agent worktree on a new branch from the main checkout's HEAD."""

import argparse
import os
import signal
import stat
import subprocess
import sys
from contextlib import ExitStack, closing
from pathlib import Path

from shit import config, worktree
from shit.errors import ShitError
from shit.project import Project, discover_root_identity


def _git(repo: Path, root_fd: int, git_fd: int, mode: int, *args: str) -> int:
    # Never inherit callers' Git overrides, credentials, hooks, or shell settings.
    env = {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "",
    }
    cwd, metadata = repo, repo / ".git"
    if sys.platform == "linux":
        cwd = Path(f"/proc/self/fd/{root_fd}")
        metadata = Path(f"/proc/self/fd/{git_fd}")
    command = ["git", f"--git-dir={metadata}"]
    if args[0] != "config":
        command.extend(["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"])
    with subprocess.Popen(
        [*command, *args],
        cwd=cwd,
        pass_fds=(root_fd, git_fd),
        env=env,
        umask=0o077 if mode == stat.S_IRWXU else 0o027,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as child:
        try:
            return child.wait(timeout=60)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise


def add(agent: str, branch: str) -> Path:
    repo, identity = discover_root_identity(".")
    with closing(Project.open(repo, identity)) as project, ExitStack() as stack:
        root_fd = project.dup_root()
        stack.callback(os.close, root_fd)
        git_fd = os.open(".git", worktree.DIR_FLAGS, dir_fd=root_fd)
        stack.callback(os.close, git_fd)
        worktree.check_source(repo, root_fd, git_fd)
        settings = (config.read_in(project) or {}).get("worktree", {})
        target = worktree.destination(repo, settings, agent, branch)
        mode = worktree.checkout_mode(settings)
        # No command-line overrides during inspection. Only exit 1 means no match.
        status = _git(
            repo,
            root_fd,
            git_fd,
            mode,
            "config",
            "--includes",
            "--get-regexp",
            r"^(filter\.|include(if)?\.|credential\.helper$|"
            r"core\.(sharedrepository|worktree|fsmonitor|hookspath|sshcommand)$)",
        )
        if status != 1:
            raise ValueError("unsafe git configuration")
        worktree.check_source(repo, root_fd, git_fd)
        target_fd = worktree.create_destination(target, mode)
        stack.callback(os.close, target_fd)
        try:
            worktree.check_identity(target, target_fd)
            worktree.check_source(repo, root_fd, git_fd)
            if _git(
                repo,
                root_fd,
                git_fd,
                mode,
                "worktree",
                "add",
                "-b",
                branch,
                "--",
                str(target),
                "HEAD",
            ):
                raise ValueError("git worktree add failed")
            worktree.check_source(repo, root_fd, git_fd)
            worktree.check_identity(target, target_fd)
            if stat.S_IMODE(os.fstat(target_fd).st_mode) != mode:
                raise ValueError("unsafe checkout permissions")
            discover_root_identity(target, ceiling=target)
            return target
        except BaseException:
            # Only remove the empty reservation. Never recursively delete a checkout.
            try:
                worktree.check_identity(target, target_fd)
                target.rmdir()
            except (OSError, ValueError):
                pass
            raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shit-worktree", description=__doc__)
    parser.add_argument("action", choices=["add"])
    parser.add_argument("agent")
    parser.add_argument("branch")
    args = parser.parse_args(argv)
    try:
        print(add(args.agent, args.branch))
    except (ShitError, ValueError, OSError, subprocess.SubprocessError):
        print(
            "shit-worktree: invalid settings, unsafe path or Git failure",
            file=sys.stderr,
        )
        return 2
    return 0
