#!/usr/bin/env python3
"""Askpass prompt helper for the key PIN and a handle-file passphrase.

OpenSSH runs the program named by SSH_ASKPASS with the prompt as its one argument and reads the
answer from standard output; a non-zero exit means the prompt was cancelled. This helper shows a
hidden-input dialog and fails closed: a cancel, a timeout, a blank or multi-line answer, an
oversize answer and every error end with exit 1 and nothing on standard output.

It runs on the user's own terminal or desktop session, as a child of the signing command, and
depends on nothing from any AI assistant. The package under shit/ never launches a process; this
tool, which does, lives under tools/.

Behavior read against the installed manual on 2026-12-14 (OpenSSH_10.6p2): SSH_ASKPASS_REQUIRE
accepts never, prefer and force; force uses the askpass program for all passphrase input whether
or not DISPLAY is set. The OpenSSH 8.4 release notes (openssh.org/txt/release-8.4, read 2026-12-14)
introduce the variable for ssh(1) and ssh-agent(1), so 8.4 is the minimum for the force and prefer
behavior. That ssh-keygen follows the same variable is INFERRED from its shared prompt code and
not read from its manual; check it with the hands-on script before relying on it.
"""

import contextlib
import ntpath
import os
import re
import select
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    import termios
except ImportError:  # pragma: no cover - platforms without termios have no tty reader
    termios = None

DEFAULT_TIMEOUT = 60
MIN_TIMEOUT, MAX_TIMEOUT = 5, 300
MAX_ANSWER = 1024
MAX_CHILD_OUTPUT = 4096
FAILED = "shit-askpass: no answer; refusing\n"
_POSIX_BIN = ("/usr/bin", "/bin", "/usr/local/bin")
_DIALOG_ENV = (
    "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION", "HOME", "LANG", "LC_ALL",
    "SystemRoot", "SYSTEMROOT", "windir", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
)
_SSH_ENV = _DIALOG_ENV + ("PATH", "USER", "LOGNAME", "TERM")

_APPLE = (
    "on run argv\ndisplay dialog (item 2 of argv) with title (item 1 of argv) "
    'default answer "" with hidden answer\nreturn text returned of result\nend run'
)
# Windows console secure input is best effort: availability depends on the host.
_WINDOWS = (
    "$s = Read-Host -Prompt $env:SHIT_DIALOG_TEXT -AsSecureString; "
    "$p = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); "
    "try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($p) } "
    "finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p) }"
)


# --- dialog text --------------------------------------------------------------------------------


def clean(value, limit):
    """Bounded single-line printable text: control, format and non-ASCII space characters become spaces."""
    if type(value) is not str:
        return ""
    text = "".join(c if c.isprintable() else " " for c in value[: limit * 4])
    return " ".join(text.split())[:limit]


def prompt_text(raw, context):
    """The dialog text. It always starts with a fixed word, so it can never read as an option."""
    return f"Asked: {clean(raw, 200)} | Approving: {clean(context, 300)}"


def kind(raw):
    """PIN, passphrase or approval. Only a prefix classifies, so later text cannot override it."""
    if type(raw) is not str:
        return "approval"
    prompt = raw[:200].casefold()
    if prompt.startswith(("enter pin for", "enter pin:")):
        return "PIN"
    if prompt.startswith("enter passphrase"):
        return "passphrase"
    return "approval"


def _escape_markup(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def timeout_seconds(environ):
    """SHIT_ASKPASS_TIMEOUT in whole seconds from 5 to 300; anything else is the default."""
    value = environ.get("SHIT_ASKPASS_TIMEOUT", "")
    if type(value) is str and re.fullmatch(r"[0-9]{1,3}", value, re.ASCII) and MIN_TIMEOUT <= int(value) <= MAX_TIMEOUT:
        return int(value)
    return DEFAULT_TIMEOUT


# --- backends -----------------------------------------------------------------------------------


def choose_backend(platform, which, has_tty, has_display=True):
    """Prefer a native helper on the platform, then the terminal. Platforms never borrow each other's."""
    if platform.startswith("linux"):
        if has_display:
            for name in ("zenity", "kdialog"):
                if which(name):
                    return name
    elif platform == "darwin":
        if which("osascript"):
            return "osascript"
    elif platform in ("win32", "cygwin"):
        return "powershell" if which("powershell") else "none"
    return "tty" if has_tty else "none"


def dialog_command(backend, program, title, text):
    """Argument list and extra environment for one dialog; never a shell string."""
    if backend == "zenity":
        return [program, "--entry", "--hide-text", f"--title={title}", f"--text={_escape_markup(text)}"], {}
    if backend == "kdialog":
        return [program, "--title", title, "--password", _escape_markup(text)], {}
    if backend == "osascript":
        return [program, "-e", _APPLE, title, text], {}
    if backend == "powershell":
        return [program, "-NoProfile", "-NonInteractive", "-Command", _WINDOWS], {"SHIT_DIALOG_TEXT": f"{title}: {text}"}
    raise ValueError("unknown backend")


def _child_env(environ, names):
    env = {n: environ[n] for n in names if type(environ.get(n)) is str and chr(0) not in environ[n]}
    if os.name == "posix":
        env["PATH"] = ":".join(_POSIX_BIN[:2])
    return env


def run_process(args, env, timeout):
    """Run one dialog child in its own process group; return (exit code, text) or None.

    Standard output is read in small pieces by a helper thread. The whole group is killed as soon
    as the output passes the cap, on a timeout and on an interrupt; the environment is exactly
    `env` and standard input is closed. Output over the cap is refused, not truncated.
    """
    posix = os.name == "posix"
    try:
        proc = subprocess.Popen(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=env, shell=False, start_new_session=posix,
        )
    except (OSError, ValueError):
        return None
    collected = bytearray()
    finished = threading.Event()
    too_long = threading.Event()

    def pump():
        try:
            while True:
                piece = proc.stdout.read1(1024)
                if not piece:
                    return
                collected.extend(piece)
                if len(collected) > MAX_CHILD_OUTPUT:
                    too_long.set()
                    return
        except (OSError, ValueError):
            too_long.set()  # an unreadable pipe is a refusal
        finally:
            finished.set()

    def kill():
        with contextlib.suppress(OSError):
            if posix:
                os.killpg(proc.pid, 9)
            else:
                proc.kill()

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    ok = False
    try:
        deadline = time.monotonic() + timeout
        if finished.wait(timeout) and not too_long.is_set():
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            ok = True
    except subprocess.TimeoutExpired:
        pass
    finally:
        if not ok:
            kill()
        proc.wait()
        reader.join(2)
        if not reader.is_alive():  # a pipe held open by an escaped grandchild is left to the daemon thread
            proc.stdout.close()
    if not ok:
        return None
    try:
        return proc.returncode, bytes(collected).decode("utf-8")
    except UnicodeDecodeError:
        return None


def read_tty(prompt, timeout, path="/dev/tty", limit=MAX_ANSWER):
    """Read one hidden line from the controlling terminal; None on timeout, cancel or any problem."""
    if termios is None:
        return None
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        try:
            saved = termios.tcgetattr(fd)
        except termios.error:
            return None
        hidden = list(saved)
        hidden[3] &= ~termios.ECHO
        try:
            termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
        except termios.error:
            return None
        try:
            os.write(fd, (clean(prompt, 400) + " ").encode("utf-8", "replace"))
            if not select.select([fd], [], [], timeout)[0]:
                return None
            data = os.read(fd, limit + 2)
            if not data.endswith(b"\n") or len(data) - 1 > limit:
                return None
            return data[:-1].decode("utf-8")
        except (OSError, UnicodeDecodeError, ValueError):
            return None
        finally:
            try:
                os.write(fd, b"\n")
                termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
            except (OSError, termios.error):
                pass
    finally:
        os.close(fd)


def _ask(backend, program, raw, context, environ, runner, tty_reader, timeout):
    text = prompt_text(raw, context)
    if backend == "tty":
        return tty_reader(text, timeout)
    if backend == "none":
        return None
    title = f"SHIT {kind(raw)}"
    args, extra = dialog_command(backend, program, title, text)
    env = _child_env(environ, _DIALOG_ENV)
    env.update(extra)
    result = runner(args, env, timeout)
    if result is None or type(result) is not tuple or result[0] != 0 or type(result[1]) is not str:
        return None
    return result[1].removesuffix("\n").removesuffix("\r")


def main(argv, environ, platform, which, runner, tty_reader, has_tty, stdout, stderr):
    """Implement the OpenSSH askpass output contract; every doubt is a refusal."""
    answer = _answer(argv, environ, platform, which, runner, tty_reader, has_tty)
    if (
        type(answer) is str
        and answer.strip()
        and len(answer) <= MAX_ANSWER
        and "\n" not in answer
        and "\r" not in answer
    ):
        stdout.write(answer + "\n")
        return 0
    stderr.write(FAILED)
    return 1


def _answer(argv, environ, platform, which, runner, tty_reader, has_tty):
    """The raw answer, or None on any error (nothing may leak or fail open)."""
    try:
        raw = argv[1]
        if type(raw) is not str:
            return None
        has_display = bool(environ.get("DISPLAY") or environ.get("WAYLAND_DISPLAY"))
        backend = choose_backend(platform, which, has_tty, has_display)
        program = which(backend) if backend not in ("tty", "none") else None
        return _ask(
            backend, program, raw, environ.get("SHIT_ASKPASS_CONTEXT", ""), environ, runner, tty_reader,
            timeout_seconds(environ),
        )
    except (Exception, KeyboardInterrupt):  # noqa: BLE001 - every failure is a refusal
        return None


# --- the signing side ---------------------------------------------------------------------------


def trusted_helper(path):
    """The helper path if it is a regular, owned, non-writable executable in a safe directory; else None."""
    try:
        path = Path(path).absolute()
        uid = os.getuid()
        info = os.lstat(path)
        parent = os.lstat(path.parent)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in (0, uid)
            or info.st_mode & 0o022
            or not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid not in (0, uid)
            or parent.st_mode & 0o022
            or not os.access(path, os.X_OK)
        ):
            return None
    except (OSError, AttributeError, ValueError, TypeError):
        return None
    return str(path)


def askpass_env(environ, helper, context, require="prefer"):
    """Environment for the signing command: the helper, the dialog context and an allowlist only.

    The context says what is being approved. It is not a secret; the PIN and passphrase are typed
    into the dialog and returned on standard output, never placed in an argument or variable.
    """
    if require not in ("prefer", "force"):
        raise ValueError("require must be prefer or force")
    if type(helper) is not str or not os.path.isabs(helper) or any(c in helper for c in (chr(0), "\n")):
        raise ValueError("invalid helper path")
    helper = trusted_helper(helper)
    if helper is None:
        raise ValueError("the helper is not a trusted executable")
    env = {n: environ[n] for n in _SSH_ENV if type(environ.get(n)) is str and chr(0) not in environ[n]}
    env["SSH_ASKPASS"] = helper
    env["SSH_ASKPASS_REQUIRE"] = require
    env["SHIT_ASKPASS_CONTEXT"] = clean(context, 300)
    return env


_PROGRAMS = ("zenity", "kdialog", "osascript", "powershell")


def system_directories():
    """The only directories dialog programs are taken from on Linux and macOS."""
    return _POSIX_BIN


def _trusted_dir(path, uids):
    info = os.stat(path)
    return stat.S_ISDIR(info.st_mode) and info.st_uid in uids and not info.st_mode & 0o022


def _windows_system_directory():
    """The Windows directory from the system API (GetSystemWindowsDirectoryW), not from the environment.

    ctypes is imported only here, only on Windows, and only in this tool; the shit/ package does not use it.
    """
    import ctypes

    buffer = ctypes.create_unicode_buffer(260)
    length = ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buffer, 260)
    return buffer.value if 0 < length < 260 else None


def resolve_program(name, platform, environ, *, dirs=None, uids=(0,), exists=os.path.isfile, system_directory=None):
    """Absolute path of a dialog program from a fixed location, or None. PATH and the cwd are never used.

    Linux and macOS: the first of the system directories (a directory and a program must be owned
    by one of `uids`, root by default, and not group or other writable; the program must be a
    regular executable file, not a link). Windows: the fixed PowerShell location under the system
    directory the Windows API reports; SystemRoot, windir and every other variable in `environ` are
    ignored, since the caller controls them. The file must exist.
    """
    if name not in _PROGRAMS or type(platform) is not str:
        return None
    if platform in ("win32", "cygwin"):
        if name != "powershell":
            return None
        try:
            root = (system_directory or _windows_system_directory)()
        except Exception:  # noqa: BLE001 - no trustworthy answer means no program
            return None
        if type(root) is not str or chr(0) in root or not ntpath.isabs(root) or not ntpath.splitdrive(root)[0]:
            return None
        path = ntpath.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        return path if exists(path) else None
    if name == "powershell":
        return None
    for directory in system_directories() if dirs is None else dirs:
        path = os.path.join(directory, name)
        try:
            info = os.lstat(path)
            if (
                _trusted_dir(directory, uids)
                and stat.S_ISREG(info.st_mode)
                and info.st_uid in uids
                and not info.st_mode & 0o022
                and os.access(path, os.X_OK)
            ):
                return path
        except OSError:
            continue
    return None


def _has_tty():
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC))
    except OSError:
        return False
    return True


def run():
    """Connect the helper to the real process environment."""
    def which(name):
        return resolve_program(name, sys.platform, os.environ)

    return main(sys.argv, os.environ, sys.platform, which, run_process, read_tty, _has_tty(), sys.stdout, sys.stderr)


if __name__ == "__main__":
    sys.exit(run())
