"""Optional text guard: a long issue or pull request body needs local-model evidence (issue #295).

A tool-call hook for the Bash tool of an AI coding tool. It reads one JSON event from stdin and, when a command
runs `gh issue|pr create|comment|edit` (or a `gh api` write) with a body over `max_chars`, asks for one of:

1. a direct Bash invocation of a configured local-model command (`local_commands`) with a matching successful
   tool result earlier in the same turn of the transcript, or
2. a `local-llm: n/a - REASON` line in the body whose reason starts with one of `allowed_reasons`.

The turn runs back to the most recent human message, delegated prompt, system prompt or session start.
Task notices, peer messages and ordinary meta events do not end the turn. Explicit session starts
and delegated prompts always end the previous turn, even when flagged as meta or synthetic.
A body built by the shell at run time, read from stdin, or too large to measure accepts a run earlier in
the turn but never a marker, because the text that would carry the marker cannot be read.

Bodies are measured from the real text: `--body` values, files named by `--body-file`/`-F`, and a here-document the
same command writes into that file. The command string is never used as the length. Read-only gh words (`gh pr view`)
and data-only git commands (`git commit -m "... gh pr create ..."`) are not measured as prose. A block names the flag
or file it measured, the length and why a body could not be measured.

Limits: this reads shell text statically. It catches accidents and shortcuts, not a model that edits the transcript or
hides a command from a static reader. It does not read scripts a command runs. Only the `gh` command is recognized.
Invalid configuration denies Bash events mentioning gh. The decision log keeps counts and labels, never text.
Mode `warn` (the default) reports and allows. Mode `block` denies with a PreToolUse reason when evidence
cannot be verified.
"""

import json
import os
import re
import stat
import sys
import time
from datetime import UTC, datetime

from . import config, project
from .gate_enforce import GateError, parse_json_strict

MAX_INPUT = 256 * 1024
READ_BOUND = (
    MAX_INPUT * 64
)  # 16 MB: an event can be far over the 256 KB command cap and still be read whole
MAX_BODY_FILE = 256 * 1024
MAX_COMMANDS = 256
SCAN_DEADLINE = 2.0
SCAN_BUDGET = 64 * 1024 * 1024
BLOCK = 1 << 20
MAX_CARRY = 8 * 1024 * 1024

GH_VERBS = {
    ("issue", "create"),
    ("issue", "comment"),
    ("issue", "edit"),
    ("pr", "create"),
    ("pr", "comment"),
    ("pr", "edit"),
    ("pr", "review"),
    ("release", "create"),
    ("gist", "create"),
}
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
ENV_ASSIGN = re.compile(r"^[A-Za-z_]\w*=")
SHELLS = {"bash", "sh", "ash", "dash", "zsh", "ksh"}
# These programs consume or inspect arguments rather than execute a later gh word.
DATA_PROGRAMS = {
    "echo",
    "printf",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "ack",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "man",
    "which",
    "type",
    "whereis",
    "ls",
    "diff",
    "cmp",
    "wc",
    "sort",
    "uniq",
    "tr",
    "cut",
    "test",
    "[",
}
GH_SUBCOMMANDS = {
    "issue",
    "pr",
    "api",
    "release",
    "repo",
    "gist",
    "workflow",
    "run",
    "label",
    "project",
    "comment",
    "auth",
    "search",
    "secret",
    "variable",
    "ruleset",
    "cache",
    "codespace",
    "ssh-key",
    "gpg-key",
    "org",
    "status",
    "browse",
    "alias",
    "extension",
    "config",
    "completion",
    "attestation",
    "agent-task",
    "copilot",
}
# gh verbs that only read; a gh command made only of these is never measured as prose
READ_ONLY_VERBS = {
    "list",
    "view",
    "status",
    "diff",
    "checks",
    "ls",
    "search",
    "download",
    "watch",
    "get",
}
# git subcommands that cannot run a later gh word unless an alias, pager or exec option is given
GIT_TEXT_ONLY = {
    "commit",
    "log",
    "show",
    "diff",
    "status",
    "add",
    "tag",
    "notes",
    "grep",
    "blame",
    "shortlog",
    "branch",
    "stash",
    "rev-parse",
    "describe",
    "push",
    "fetch",
    "pull",
    "checkout",
    "switch",
}
LAUNCHERS = {
    "find",
    "awk",
    "gawk",
    "sed",
    "git",
    "xargs",
    "parallel",
    "watch",
    "env",
    "bash",
    "sh",
    "perl",
    "ruby",
    "node",
    "python",
    "python3",
}
# wrapper -> (options that take a separate argument, positional arguments before the command)
WRAPPERS = {
    "env": (
        {"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-a", "--argv0"},
        0,
    ),
    "timeout": ({"-s", "--signal", "-k", "--kill-after"}, 1),
    "nice": ({"-n", "--adjustment"}, 0),
    "sudo": (
        {
            "-u",
            "--user",
            "-g",
            "--group",
            "-h",
            "--host",
            "-p",
            "--prompt",
            "-C",
            "-D",
            "--chdir",
        },
        0,
    ),
    "stdbuf": ({"-i", "-o", "-e"}, 0),
    "time": ({"-f", "--format"}, 0),
    "nohup": (set(), 0),
    "exec": ({"-a"}, 0),
    "command": (set(), 0),
    "ionice": ({"-c", "-n", "--class", "--classdata"}, 0),
    "xargs": ({"-I", "-n", "-P", "-d", "-a", "-L", "-s", "-E"}, 0),
    "builtin": (set(), 0),
    "!": (set(), 0),
}
WRAPPER_FLAGS = {
    "env": {"-i", "--ignore-environment", "-0", "--null"},
    "command": {"-p", "-v", "-V"},
    "exec": {"-c", "-l"},
    "sudo": {
        "-E",
        "-H",
        "-n",
        "-S",
        "-A",
        "--preserve-env",
        "--set-home",
        "--non-interactive",
        "--stdin",
    },
    "time": {"-p", "--portability"},
    "timeout": {"--foreground", "--preserve-status", "-v", "--verbose"},
    "xargs": {"-0", "-r", "-t", "-p"},
}
KEYWORDS = {
    "{",
    "}",
    "(",
    ")",
    "!",
    "then",
    "do",
    "else",
    "elif",
    "while",
    "until",
    "if",
    "fi",
    "done",
    "esac",
}
OVERSIZE = object()


def defaults():
    return json.loads(json.dumps(config.DEFAULTS["text_guard"]))


# ---- safe file access -------------------------------------------------------


def read_bounded(path, limit):
    """Up to `limit` bytes of a regular file that is not a symlink; OSError otherwise."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        chunks, got = [], 0
        while got < limit:
            data = os.read(fd, limit - got)
            if not data:
                break
            chunks.append(data)
            got += len(data)
        return b"".join(chunks), os.fstat(fd)
    finally:
        os.close(fd)


def read_file(name, cwd):
    """Text of a body file, OVERSIZE when over the cap, None when it cannot be read."""
    try:
        path = name if os.path.isabs(name) else os.path.join(cwd, name)
        data, _ = read_bounded(path, MAX_BODY_FILE + 1)
        return (
            OVERSIZE if len(data) > MAX_BODY_FILE else data.decode("utf-8", "replace")
        )
    except (OSError, ValueError):
        return None


# ---- shell scanning ---------------------------------------------------------


class _Redirect(str):
    """A shell operator, distinguishable from a quoted argument with the same text."""

    body = None
    standalone = False


class _Command(list):
    """Scanned command words plus the shell control operator that terminated it."""

    separator = ""


def _heredoc_skip(t, i, delim, dash, operator, quoted):
    start = i
    n = len(t)
    while i < n:
        j = t.find("\n", i)
        j = n if j < 0 else j
        line = t[i:j]
        if (line.lstrip("\t") if dash else line) == delim:
            body = t[start:i]
            if quoted or not re.search(r"[$`\\]", body):
                operator.body = re.sub(r"(?m)^\t+", "", body) if dash else body
            return min(j + 1, n)
        i = j + 1
    return n


def _scan(t, i, sub, out, depth=0):
    """Split shell text into commands (lists of words, quotes removed). Executed substitutions are scanned
    recursively and their commands appended to `out`. Returns the index after the text."""
    n = len(t)
    words, cur, pend = [], [], []
    has = False

    def endword():
        nonlocal has
        if has:
            words.append("".join(cur))
        cur.clear()
        has = False

    # Preserve control flow before strip_prefix removes shell keywords.
    blocks = []
    conditional = False
    terminators = {
        "if": "fi",
        "case": "esac",
        "{": "}",
        "for": "done",
        "while": "done",
        "until": "done",
        "select": "done",
    }

    def endcmd(separator=""):
        nonlocal conditional
        endword()
        if not words:
            if separator in ("|", "||", "|&", "&&"):
                conditional = True
                if out:
                    out[-1].separator = separator
            elif separator in (";", "&") and not conditional:
                if out:
                    out[-1].separator = separator
            return  # A newline after && or || continues the same list.
        head = words[0]
        if blocks and head == blocks[-1]:
            blocks.pop()
        for token in words:
            if token in terminators:
                blocks.append(terminators[token])
            if token not in ("then", "else", "do", "!", "if", "elif", "{"):
                break
        if (
            not depth
            and not blocks
            and not conditional
            and os.path.basename(head) == "cat"
            and separator in ("", "\n", ";", "&&")
        ):
            for word in words:
                if isinstance(word, _Redirect) and word.endswith("<<"):
                    word.standalone = True
        # Only known successful commands guarantee the RHS of && runs.
        conditional = separator in ("|", "||", "|&") or (
            separator == "&&" and (conditional or words not in (["true"], [":"]))
        )
        cmd = _Command(words)
        cmd.separator = separator
        out.append(cmd)
        words.clear()

    while i < n:
        c = t[i]
        if c in " \t\r":
            endword()
            i += 1
        elif c == "\n":
            endcmd(c)
            i += 1
            for spec in pend:
                i = _heredoc_skip(t, i, *spec)
            pend.clear()
        elif c in ";&|()":
            separator = t[i : i + 2]
            if separator not in ("&&", "||", "|&"):
                separator = c
            endcmd(separator)
            i += len(separator)
            if c == "(":
                blocks.append(")")
            elif c == ")":
                if blocks and blocks[-1] == ")":
                    blocks.pop()
                elif sub and not blocks:
                    return i
        elif c == "\\":
            if i + 1 < n and t[i + 1] != "\n":
                cur.append(t[i + 1])
                has = True
            i += 2
        elif c == "'":
            j = t.find("'", i + 1)
            j = n if j < 0 else j
            cur.append(t[i + 1 : j])
            has = True
            i = j + 1
        elif c == '"':
            i = _dq(t, i + 1, cur, out, depth)
            has = True
        elif c == "`" or (c == "$" and t.startswith("$(", i)):
            i = _subst(t, i, cur, out, depth)
            has = True
        elif c == "#" and not has:
            j = t.find("\n", i)
            i = n if j < 0 else j
        elif c == "<" and t.startswith("<<", i) and not t.startswith("<<<", i):
            i += 2
            dash = i < n and t[i] == "-"
            i += 1 if dash else 0
            while i < n and t[i] in " \t":
                i += 1
            delimiter_start = i
            delim = []
            while i < n and t[i] not in " \t\r\n;&|()<>":
                if t[i] in "'\"":
                    j = t.find(t[i], i + 1)
                    j = n if j < 0 else j
                    delim.append(t[i + 1 : j])
                    i = j + 1
                else:
                    delim.append(t[i])
                    i += 1
            fd = ""
            if has and "".join(cur).isdigit():
                fd = "".join(cur)
                cur.clear()
                has = False
            endword()
            operator = _Redirect(fd + "<<")
            words.append(operator)
            quoted = t[delimiter_start:i].startswith(("'", '"'))
            pend.append(("".join(delim), dash, operator, quoted))
        elif c == ">" or t.startswith("<>", i):
            endword()
            op = t[i : i + 2]
            if op not in (">>", ">|", "<>", ">&"):
                op = ">"
            words.append(_Redirect(op))
            i += len(op)
        else:
            cur.append(c)
            has = True
            i += 1
    endcmd()
    return n


def _subst(t, i, cur, out, depth):
    start = i
    if depth > 6:
        cur.append(t[i])
        return i + 1
    if t[i] == "`":
        j = i + 1
        while j < len(t) and t[j] != "`":
            j += 2 if t[j] == "\\" else 1
        _scan(t[i + 1 : j], 0, False, out, depth + 1)
        end = min(j + 1, len(t))
    else:
        end = _scan(t, i + 2, True, out, depth + 1)
    cur.append(t[start:end])
    return end


def _dq(t, i, cur, out, depth):
    n = len(t)
    while i < n:
        c = t[i]
        if c == '"':
            return i + 1
        if c == "\\" and i + 1 < n:
            nxt = t[i + 1]
            if nxt in '$`"\\':
                cur.append(nxt)
            elif nxt != "\n":
                cur.append("\\" + nxt)
            i += 2
        elif c == "`" or (c == "$" and t.startswith("$(", i)):
            i = _subst(t, i, cur, out, depth)
        else:
            cur.append(c)
            i += 1
    return n


def strip_prefix(words):
    """Drop shell prefixes and known wrappers; a wrapper that cannot be parsed is marked unresolved."""
    w = list(words)
    while w:
        if w[0] in KEYWORDS or ENV_ASSIGN.match(w[0]):
            w.pop(0)
            continue
        name = os.path.basename(w[0])
        if name == "command" and len(w) > 1 and w[1] in ("-v", "-V"):
            break
        spec = WRAPPERS.get(name)
        if spec is None:
            break
        opts, positional = spec
        w.pop(0)
        while w and w[0].startswith("-") and w[0] != "-":
            o = w.pop(0)
            if o == "--":
                break
            option, equal, _value = o.partition("=")
            if option in opts:
                if not equal:
                    if not w:
                        return ["__unresolved_wrapper__"]
                    w.pop(0)
            elif len(o) > 2 and o[:2] in opts and not o.startswith("--"):
                pass
            elif o not in WRAPPER_FLAGS.get(name, set()):
                return ["__unresolved_wrapper__"] + w
        for _ in range(positional):
            if not w:
                return ["__unresolved_wrapper__"]
            w.pop(0)
    return w


def parse_only(w):
    """True for `sh -n ...`: the shell only checks syntax."""
    for a in w[1:]:
        if not a.startswith("-") or a == "-":
            return False
        if not a.startswith("--") and "n" in a:
            return True
    return False


def iter_commands(command, depth=0):
    """Executed commands (prefix-stripped), including substitutions and `bash -c` scripts."""
    out = []
    _scan(command, 0, False, out, depth)
    for words in out:
        sep = getattr(words, "separator", "")
        w = strip_prefix(words)
        if not w:
            continue
        name = os.path.basename(w[0])
        if name not in DATA_PROGRAMS | SHELLS | {
            "python3",
            "python",
            "node",
            "perl",
            "ruby",
            "source",
            ".",
            "command",
            "__unresolved_wrapper__",
            "gh",
        }:
            for i in range(1, len(w) - 1):
                if os.path.basename(w[i]) == "gh" and not w[i + 1].startswith("-"):
                    w = w[i:]
                    break
        cmd = _Command(w)
        cmd.separator = sep
        yield cmd
        if os.path.basename(w[0]) in SHELLS and depth < 4 and not parse_only(w):
            for k, a in enumerate(w[1:], 1):
                if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) and k + 1 < len(w):
                    yield from iter_commands(w[k + 1], depth + 1)
                    break


def invokes_local(command, names):
    """A successful shell result only establishes execution for a direct invocation."""
    if isinstance(command, str):
        commands = []
        _scan(command, 0, False, commands)
        if len(commands) != 1 or getattr(commands[0], "separator", "") == "&":
            return False
        command = commands[0]
    elif not isinstance(command, (list, tuple)) or any(
        not isinstance(word, str) or word in (";", "&&", "||", "|", "&")
        for word in command
    ):
        return False
    words = iter(command)
    program = next((word for word in words if not ENV_ASSIGN.match(word)), "")
    return os.path.basename(program) in names


# ---- transcript -------------------------------------------------------------


def is_human_turn_start(ev):
    """A user event is a turn start only when a person spoke: notices, peer messages and meta events are not."""
    if ev.get("type") != "user":
        return False
    origin = ev.get("origin")
    if ev.get("isMeta") or (
        isinstance(origin, dict) and origin.get("kind") not in (None, "human")
    ):
        return False
    content = (ev.get("message") or {}).get("content")
    if isinstance(content, str):
        return True
    if isinstance(content, list):
        return any(
            isinstance(b, dict) and b.get("type") in ("text", "image") for b in content
        )
    return False


def _has_prompt(content):
    if isinstance(content, str):
        return bool(content.strip())
    return isinstance(content, list) and any(
        isinstance(block, dict)
        and (
            (block.get("type") == "image" and block.get("source"))
            or (
                block.get("type") == "text"
                and isinstance(block.get("text"), str)
                and block["text"].strip()
            )
        )
        for block in content
    )


def _is_session_start(ev):
    return ev["type"] == "session_start" or (
        ev["type"] == "system" and ev.get("subtype") in ("init", "session_start")
    )


def _is_subagent_prompt(ev):
    """Recognize a subagent prompt anywhere in the transcript."""
    kind = ev["type"]
    if kind == "system":
        if ev.get("isMeta") or ev.get("isSynthetic"):
            return False
        message = ev.get("message", {})
        if isinstance(message, dict):
            if message.get("role", "system") != "system":
                return False
            message = message.get("content")
        content = ev.get("content", message)
    elif kind == "user" and ev.get("origin", {}).get("kind") in ("parent", "delegated"):
        content = ev["message"]["content"]
    else:
        return False
    return _has_prompt(content)


def result_failed(block):
    if block.get("is_error", False) is not False:
        return True
    for source in (block, block.get("metadata")):
        if isinstance(source, dict):
            for key in (
                "exit_code",
                "exitCode",
                "exit_status",
                "returncode",
                "return_code",
            ):
                if key in source and str(source[key]) != "0":
                    return True
    return False


def local_run_this_turn(path, current, names):
    """True/False, or None when the transcript cannot be read or scanned within the bounds."""
    # The pending command has no execution result and cannot supply evidence.
    if (
        not path
        or "\0" in path
        or not os.path.isabs(path)
        or ".." in path.split(os.sep)
    ):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    failed = set()  # tool_use ids whose result was an error; the scan runs newest first, so results come first
    answered = set()
    matched = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return None
        deadline = time.monotonic() + SCAN_DEADLINE
        pos, carry, consumed = st.st_size, b"", 0
        while pos > 0:
            if time.monotonic() > deadline or consumed >= SCAN_BUDGET:
                return None
            start = max(0, pos - min(BLOCK, SCAN_BUDGET - consumed))
            want = pos - start
            chunk = b""
            while len(chunk) < want:
                data = os.pread(fd, want - len(chunk), start + len(chunk))
                if not data:
                    return None
                chunk += data
            consumed += want
            pos = start
            parts = (chunk + carry).split(b"\n")
            if start > 0:
                carry, parts = parts[0], parts[1:]
                if len(carry) > MAX_CARRY:
                    return None
            else:
                carry = b""
            for k, raw in enumerate(reversed(parts)):
                if k % 256 == 0 and time.monotonic() > deadline:
                    return None
                if not raw.strip():
                    continue
                ev = parse_json_strict(raw.decode())
                if (
                    not isinstance(ev, dict)
                    or not isinstance(ev.get("type"), str)
                    or not ev["type"].strip()
                ):
                    return None
                # Newest first, so the first boundary closes the current turn.
                if ev["type"] not in ("assistant", "user"):
                    if _is_session_start(ev):
                        # A flagged start resets credit but cannot prove a new turn.
                        return (
                            matched
                            and not ev.get("isMeta")
                            and not ev.get("isSynthetic")
                        )
                    if _is_subagent_prompt(ev):
                        return matched
                    continue
                message = ev.get("message", {})
                if (
                    not isinstance(message, dict)
                    or message.get("role", ev["type"]) != ev["type"]
                ):
                    return None
                content = message.get("content")
                if not isinstance(content, (str, list)):
                    return None
                if ev["type"] == "user" and (
                    not isinstance(ev.get("origin", {}), dict)
                    or not isinstance(ev.get("origin", {}).get("kind", "human"), str)
                    or not isinstance(ev.get("isMeta", False), bool)
                ):
                    return None
                if is_human_turn_start(ev):
                    return (
                        matched and not ev.get("isSynthetic") and _has_prompt(content)
                    )
                if ev["type"] == "user" and _is_subagent_prompt(ev):
                    return (
                        matched and not ev.get("isMeta") and not ev.get("isSynthetic")
                    )
                if matched or ev.get("isSynthetic") or ev.get("isMeta"):
                    continue
                if ev.get("type") == "user" and isinstance(content, list):
                    for b in content:
                        if isinstance(b, dict) and b.get("type") == "tool_result":
                            ident = b.get("tool_use_id")
                            if not isinstance(ident, str) or not ident:
                                continue
                            answered.add(ident)
                            if result_failed(b):
                                failed.add(ident)
                if ev.get("type") == "assistant" and isinstance(content, list):
                    for b in content:
                        if (
                            isinstance(b, dict)
                            and b.get("type") == "tool_use"
                            and b.get("name") == "Bash"
                            and isinstance(b.get("id"), str)
                            and b["id"] in answered
                            and b["id"] not in failed
                            and isinstance(b.get("input"), dict)
                            and invokes_local(b["input"].get("command") or "", names)
                        ):
                            # Keep scanning until the boundary is proven.
                            matched = True
                            break
        return False  # No turn boundary was found.
    except (OSError, ValueError, RecursionError, GateError):
        return None
    finally:
        os.close(fd)


def verbatim_verified(text, path):
    """Accept a claimed quotation only when a human message contains it."""
    if not path or not os.path.isabs(path) or ".." in path.split(os.sep):
        return False
    try:
        data, _ = read_bounded(path, SCAN_BUDGET + 1)
        if len(data) > SCAN_BUDGET:
            return False
        claimed = " ".join(text.split())
        for raw in data.splitlines():
            try:
                ev = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(ev, dict) or not is_human_turn_start(ev):
                continue
            content = (ev.get("message") or {}).get("content")
            if isinstance(content, list):
                content = " ".join(
                    str(b.get("text", ""))
                    for b in content
                    if isinstance(b, dict) and b.get("type") == "text"
                )
            if len(claimed) >= 40 and claimed in " ".join(str(content or "").split()):
                return True
        return False
    except (OSError, ValueError):
        return False


# ---- gh invocations ---------------------------------------------------------


def gh_options(tokens):
    """Yield normalized option/value pairs and positional words."""
    valued = {
        "--body",
        "--body-file",
        "--field",
        "--raw-field",
        "--input",
        "--method",
        "-b",
        "-F",
        "-f",
        "-t",
        "--title",
        "-X",
    }
    i = 0
    while i < len(tokens):
        word = tokens[i]
        if word.startswith("--") and "=" in word:
            option, value = word.split("=", 1)
            yield option, value
        elif len(word) > 2 and word[:2] in valued and not word.startswith("--"):
            yield word[:2], word[2:]
        elif word in valued:
            i += 1
            yield word, tokens[i] if i < len(tokens) else ""
        else:
            yield word, None
        i += 1


_READ_ONLY_COMMANDS = frozenset(
    {
        "cat",
        "head",
        "tail",
        "wc",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "ls",
        "stat",
        "test",
        "[",
        "[[",
        "echo",
        "printf",
        "true",
        ":",
        "false",
        "diff",
        "cmp",
        "sha256sum",
        "sha512sum",
        "md5sum",
        "cksum",
        "file",
        "readlink",
        "realpath",
        "basename",
        "dirname",
        "pwd",
        "env",
        "id",
        "whoami",
        "date",
        "uname",
        "set",
        "export",
        "unset",
        "local",
        "declare",
        "readonly",
        "cd",
        "pushd",
        "popd",
    }
)


_GH_SAFE_READ_ONLY = frozenset(
    {
        ("issue", "list"),
        ("issue", "view"),
        ("issue", "status"),
        ("pr", "list"),
        ("pr", "view"),
        ("pr", "status"),
        ("pr", "diff"),
        ("pr", "checks"),
        ("repo", "list"),
        ("repo", "view"),
        ("release", "list"),
        ("release", "view"),
        ("run", "list"),
        ("run", "view"),
        ("run", "watch"),
        ("workflow", "list"),
        ("workflow", "view"),
        ("label", "list"),
        ("auth", "status"),
    }
)


def _gh_is_known_read_only(words):
    """True only for explicitly non-file-writing gh query subcommands."""
    i = 1
    while i < len(words) and words[i].startswith("-"):
        if words[i] in ("-R", "--repo", "--hostname"):
            i += 2
        else:
            return False
    if i + 1 >= len(words):
        return False
    if (words[i], words[i + 1]) not in _GH_SAFE_READ_ONLY:
        return False
    for arg in words[i + 2 :]:
        if arg in ("-o", "--output", "-D", "--dir", "--clobber") or arg.startswith(
            ("--output=", "--dir=", "-o", "-D")
        ):
            return False
    return True


def pending_file_writes(name, cwd, prior):
    """Yield a literal body for each plain cat overwrite, None for other possible writes."""
    target = os.path.realpath(os.path.join(cwd, name))

    changes_directory = any(
        os.path.basename(w[0]) in ("cd", "pushd", "popd") for w in prior
    )

    def dynamic(path):
        return (
            not path
            or re.search(r"[$`*?{\[]", path)
            or path.startswith("~")
            or (changes_directory and not os.path.isabs(path))
        )

    def matches(path):
        if dynamic(path):
            return True
        candidate = os.path.join(cwd, path)
        if os.path.realpath(candidate) == target:
            return True
        try:
            current = os.stat(candidate)
            original = os.stat(target)
            return (current.st_dev, current.st_ino) == (
                original.st_dev,
                original.st_ino,
            )
        except OSError:
            return False

    for cmd_idx, words in enumerate(prior):
        program = os.path.basename(words[0])
        for index, word in enumerate(words):
            if not isinstance(word, _Redirect) or word.endswith("<<"):
                continue
            if index + 1 >= len(words) or not matches(words[index + 1]):
                continue
            # Only a direct cat with exactly one stdin document and one stdout
            # overwrite copies the document unchanged, and command flow must
            # guarantee gh runs only if the write succeeds.
            if (
                program == "cat"
                and len(words) == 4
                and word in (">", ">|")
                and not dynamic(words[index + 1])
            ):
                doc = words[3] if index == 1 else words[1]
                if isinstance(doc, _Redirect) and doc in ("<<", "0<<"):
                    flow_guaranteed = all(
                        getattr(cmd, "separator", "") == "&&" for cmd in prior[cmd_idx:]
                    )
                    yield doc.body if (doc.standalone and flow_guaranteed) else None
                    continue
            yield None

        # Redirections following a utility are not its destination arguments.
        args = []
        tokens = iter(words[1:])
        for token in tokens:
            if isinstance(token, _Redirect):
                if not token.endswith("<<"):
                    next(tokens, None)
            else:
                args.append(token)
        if program in ("tee", "sponge"):
            if any(matches(arg) for arg in args if not arg.startswith("-")):
                yield None
        elif program in ("cp", "mv", "install", "ln") and args:
            if (
                any(arg.startswith(("-t", "--target-directory")) for arg in args)
                or matches(args[-1])
                or any(
                    matches(os.path.join(args[-1], os.path.basename(arg)))
                    for arg in args[:-1]
                    if not arg.startswith("-")
                )
            ):
                yield None
        elif program == "dd":
            if any(arg.startswith("of=") and matches(arg[3:]) for arg in args):
                yield None
        elif program in ("sed", "truncate", "rm", "touch"):
            if any(matches(arg) for arg in args if not arg.startswith("-")):
                yield None
        elif program == "gh":
            if not _gh_is_known_read_only(words):
                yield None
        elif program not in _READ_ONLY_COMMANDS:
            # Any unrecognized or multi-file command (interpreters, archive extractors,
            # patchers, external scripts) may overwrite the target without naming it.
            yield None


def shell_dependent_path(name, prior):
    """True when the shell can turn `name` into another path before the command runs (expansion, or a cd)."""
    if name.startswith("~") or re.search(r"[*?\[{]", name):
        return True
    if os.path.isabs(name):
        return False
    return any(os.path.basename(w[0]) in ("cd", "pushd", "popd") for w in prior)


def analyse_invocation(tokens, cwd, prior, limit, measured):
    """tokens start at `gh`. Returns (kind, entries, oversize, unresolved_body) or None.

    `entries` is a list of (length, text) pairs whose marker scope matches their exact body text.
    `measured` collects (length, source) pairs for the block message.
    """
    i = 1
    while i < len(tokens) and tokens[i].startswith("-"):
        i += 2 if tokens[i] in ("-R", "--repo", "--hostname") else 1
    if i >= len(tokens):
        return None
    rest = tokens[i:]
    entries, kind = [], None
    state = {"oversize": False}
    unwritten = []
    body_sources = 0

    def add_file(name, flag):
        txt = None
        source = f"{flag} {name}"
        if name != "-" and not shell_dependent_path(name, prior):
            try:
                writes = list(pending_file_writes(name, cwd, prior))
            except (OSError, ValueError, RecursionError):
                writes = [None]
            if not writes:
                txt = read_file(name, cwd)
            elif len(writes) == 1:
                txt = writes[0]
                source += " (a here-document in this command writes it)"
        if txt is OVERSIZE:
            state["oversize"] = True
            measured.append(
                (
                    max(limit + 1, MAX_BODY_FILE + 1),
                    f"{flag} {name} (file over {MAX_BODY_FILE} bytes)",
                )
            )
        elif txt is None:
            unwritten.append(f"{flag} {name}")
        else:
            entries.append((len(txt), txt))
            measured.append((len(txt), source))

    if len(rest) >= 2 and (rest[0], rest[1]) in GH_VERBS:
        kind = f"gh {rest[0]} {rest[1]}"
        for option, value in gh_options(rest[2:]):
            if option in ("--body", "-b"):
                body_sources += 1
                entries.append((len(value), value))
                measured.append((len(value), f"{option} (inline)"))
            elif option in ("--body-file", "-F"):
                body_sources += 1
                add_file(value, option)
        if body_sources > 1:
            unwritten.append("duplicate body options")
    elif rest[0] == "api" and len(rest) >= 2:
        method, path, has_body = "", None, False
        api_body_sources = 0
        for option, value in gh_options(rest[1:]):
            if option in ("-X", "--method"):
                method = value.upper()
            elif option in ("-f", "-F", "--field", "--raw-field"):
                has_body = True
                m = re.match(r"body=(.*)\Z", value, re.DOTALL)
                if (
                    not m
                    and value.startswith("query=")
                    and re.search(r"\bmutation\b", value)
                ):
                    entries.append((len(value[6:]), value[6:]))
                    measured.append((len(value[6:]), f"{option} query (inline)"))
                if m:
                    api_body_sources += 1
                    if m.group(1).startswith("@") and option in ("-F", "--field"):
                        add_file(m.group(1)[1:], f"{option} body=@")
                    else:
                        entries.append((len(m.group(1)), m.group(1)))
                        measured.append((len(m.group(1)), f"{option} body (inline)"))
            elif option == "--input":
                has_body = True
                api_body_sources += 1
                add_file(value, "--input")
            elif not option.startswith("-") and path is None:
                path = option
        if path is None or not (
            has_body or method in ("POST", "PATCH", "PUT", "DELETE")
        ):
            return None
        kind = "gh api"
        if api_body_sources > 1:
            unwritten.append("duplicate body options")
    else:
        return None
    if state["oversize"]:
        return kind, [], True, False
    if unwritten:
        measured.append(
            (
                None,
                "; ".join(unwritten) + " (not readable or not resolvable at hook time)",
            )
        )
        return kind, [], False, True
    if entries:
        return kind, entries, False, False
    return None


def mentions_gh(command):
    return bool(
        re.search(r"\bgh[ \t\n]", command)
        or any(
            os.path.basename(word) == "gh"
            for words in iter_commands(command)
            for word in words
        )
        or re.search(r"\bgh\b", re.sub(r"[\\'\"]", "", command))
    )


def only_read_only_gh(text):
    """True when every literal `gh <group> <verb>` in `text` is a read-only verb (and at least one exists)."""
    found = re.findall(
        r"\bgh\s+(?:" + "|".join(sorted(GH_SUBCOMMANDS)) + r")\s+([A-Za-z-]+)", text
    )
    return (
        bool(found)
        and all(verb in READ_ONLY_VERBS for verb in found)
        and not re.search(r"\bgh\s+api\b", text)
    )


def git_text_only(raw):
    """A git command whose words are data only: no alias, pager, exec or `!` shell escapes."""
    args = raw[1:]
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub not in GIT_TEXT_ONLY:
        return False
    risky = (
        "-c",
        "--exec",
        "-x",
        "-O",
        "--open",
        "--pager",
        "!",
        "--upload-pack",
        "--receive-pack",
        "--ssh-command",
        "--config",
    )
    return not any(
        a.startswith(risky) or "alias." in a or a.startswith("core.") for a in args
    )


def unresolved_reason(command, limit):
    """Name of the dynamic shell construct whose executed gh text cannot be resolved, or ""."""
    dynamic = re.compile(r"\$(?:[A-Za-z_]|\{|\()|`|[<>]\(")
    if re.search(r"\beval\b", command):
        return "eval in the command"
    raw_commands = []
    _scan(command, 0, False, raw_commands)
    xargs_commands = [
        strip_prefix(w)
        for w in raw_commands
        if "xargs" in w
        and w.index("xargs")
        < next((i for i, word in enumerate(w) if os.path.basename(word) == "gh"), 0)
    ]
    for raw in raw_commands:
        if not raw or os.path.basename(raw[0]) not in LAUNCHERS:
            continue
        text = " ".join(raw)
        if not re.search(
            r"\bgh\s+(?:" + "|".join(sorted(GH_SUBCOMMANDS)) + r")\b", text
        ):
            continue
        is_git = os.path.basename(raw[0]) == "git"
        if is_git and git_text_only(raw):
            continue  # text a git command cannot execute
        if only_read_only_gh(text) and not is_git:
            continue  # gh words that only read
        short = re.search(r"(?:--body(?:=|\s+)|-b\s+)([^\s'\"]+)", text)
        if not short or len(short.group(1)) > limit or dynamic.search(short.group(1)):
            return f"`{os.path.basename(raw[0])}` command with gh text that may run a body-bearing gh command"
    for count, words in enumerate(iter_commands(command), 1):
        if count > MAX_COMMANDS:
            return f"command has more than {MAX_COMMANDS} subcommands"
        if words[0] == "__unresolved_wrapper__":
            if any(os.path.basename(word) == "gh" for word in words[1:]):
                return "gh behind a wrapper or launcher that cannot be parsed"
            continue
        if dynamic.search(words[0]):
            return "command name built from a variable or substitution"
        if os.path.basename(words[0]) == "gh":
            if len(words) > 1 and dynamic.search(words[1]):
                return "gh subcommand built from a variable or substitution"
            stdin_path = r"(?:-|/dev/stdin|/dev/fd/0|/proc/(?:self|[0-9]+|\$\$)/fd/0)"
            here = any(re.match(r"^(?:0)?<<< ?|^(?:0)?<<$", w) for w in words)
            piped = words in xargs_commands or bool(
                re.search(r"\|\s*(?:[^;\n|]*\s)?(?:\S*/)?gh\b", command)
            )
            for option, value in gh_options(words[1:]):
                if value is None:
                    if option.startswith(("--body", "--field", "--input")):
                        return f"{option} given without a readable value"
                    continue
                body_options = (
                    "--body-file",
                    "--input",
                    "-F",
                    "-f",
                    "--field",
                    "--raw-field",
                )
                if (
                    option in body_options
                    and re.fullmatch(r"(?:body=@)?" + stdin_path, value)
                    and (not here or piped)
                ):
                    return f"{option} reads the body from stdin"
                if option in ("--body", "-b") + body_options and dynamic.search(value):
                    return f"{option} value `{value[:60]}` is built by the shell at run time (variable or substitution)"
    if re.search(r"(?:--body(?:-file)?|-b)\s+[<>]\(", command):
        return "body given as a process substitution"
    return ""


def find_body(command, cwd, cfg, transcript):
    """Return the first over-limit/oversize body without valid evidence, else the longest."""
    limit = cfg["max_chars"]
    best = None, None, [], False
    commands = []
    for words in iter_commands(command):
        commands.append(words)
        if len(commands) > MAX_COMMANDS:
            return None, None, [], False
    for gh_idx, w in enumerate(commands):
        if os.path.basename(w[0]) != "gh":
            continue
        measured = []
        analysed = analyse_invocation(w, cwd, commands[:gh_idx], limit, measured)
        if not analysed:
            continue
        kind, entries, oversize, unresolved_body = analysed
        if oversize:
            return (
                (kind, max(limit + 1, MAX_BODY_FILE + 1), ""),
                None,
                measured,
                True,
            )
        if unresolved_body:
            return (kind, limit + 1, ""), None, measured, False
        for length, text in entries:
            marker = None
            if length > limit:
                marker = marker_state(text, cfg["marker"], cfg["allowed_reasons"])
                if (
                    marker == "ok"
                    and re.search(r"(?i)\bverbatim\b", text)
                    and not verbatim_verified(text, transcript)
                ):
                    marker = "bad-reason"
                if marker != "ok":
                    return (kind, length, text), marker, measured, False
            if best[0] is None or length > (best[0][1] or 0):
                best = (kind, length, text), marker, measured, False
    return best


# ---- marker -----------------------------------------------------------------


def marker_state(text, marker, reasons):
    """'ok', 'bad-reason', or None. A marker is a line of its own (after list markers or `#`), outside fenced
    code; blockquotes, prose and inline code never match."""
    line_re = re.compile(
        r"(?i)^[ \t]*(?:(?:[-*+]|\d+[.)])[ \t]+)*(?:#[ \t]*)?"
        + re.escape(marker)
        + r":[ \t]*n/a(?P<rest>.*)$"
    )
    allowed = None
    if reasons:
        categories = "|".join(re.escape(r).replace(r"\-", "[- ]") for r in reasons)
        allowed = re.compile(
            rf"(?:{categories})(?=$|[ \t\r:;,.()\[\]{{}}-])", re.ASCII | re.IGNORECASE
        )
    found, fence = None, None
    for line in text.split("\n"):
        f = FENCE.match(line)
        if fence:
            if (
                f
                and f.group(1)[0] == fence[0]
                and len(f.group(1)) >= fence[1]
                and not f.group(2).strip()
            ):
                fence = None
            continue
        if f:
            fence = (f.group(1)[0], len(f.group(1)))
            continue
        m = line_re.match(line)
        if not m:
            continue
        if allowed is None:
            return "bad-reason"
        rest = m.group("rest").lstrip(" \t\r-:")
        if allowed.match(rest):
            return "ok"
        found = "bad-reason"
    return found


# ---- decision ---------------------------------------------------------------


def evaluate(event, cfg):
    """Judge one hook event. Returns {decision: allow|warn|deny, reason, kind, body_len, evidence}."""
    limit = cfg["max_chars"]
    verdict = {
        "decision": "allow",
        "reason": "",
        "kind": "n/a",
        "body_len": None,
        "evidence": "n/a",
    }
    if not isinstance(event, dict) or event.get("tool_name") != "Bash":
        return verdict
    command = str((event.get("tool_input") or {}).get("command") or "")
    cwd = str(event.get("cwd") or os.getcwd())
    too_large = len(command) > MAX_INPUT
    if too_large:
        # The gh write may sit in the omitted middle: test the whole text before cutting it down.
        if not mentions_gh(command):
            return verdict
        command = command[:65536] + "\n" + command[-65536:]
    elif not mentions_gh(command):
        return verdict
    transcript = str(event.get("transcript_path") or "")
    found, marker, measured, body_oversize = (
        (None, None, [], False)
        if too_large
        else find_body(command, cwd, cfg, transcript)
    )
    reason = unresolved_reason(command, limit)
    unresolved = too_large or body_oversize or bool(reason)
    why = (
        "command over 256 KB"
        if too_large
        else "body file over 256 KB"
        if body_oversize
        else reason
    )
    if unresolved and not body_oversize:
        found = (found[0] if found else "gh unknown", limit + 1, "")
    elif body_oversize:
        found = (
            found[0] if found else "gh unknown",
            max(limit + 1, MAX_BODY_FILE + 1),
            "",
        )
    if not found or found[1] is None:
        return verdict
    kind, body_len, _ = found
    verdict.update(kind=kind, body_len=body_len, evidence="short")
    if body_len <= limit:
        return verdict
    if unresolved:
        marker = None
    allowlist = ", ".join(r.replace("-", " ") for r in cfg["allowed_reasons"])
    if marker == "ok":
        verdict["evidence"] = "marker"
        return verdict
    used = local_run_this_turn(transcript, command, set(cfg["local_commands"]))
    if used:
        verdict["evidence"] = "local-run"
        return verdict
    verdict["decision"] = "deny" if cfg["mode"] == "block" else "warn"
    if used is None:
        verdict["evidence"] = "transcript-unreadable"
        verdict["reason"] = (
            f"text guard: could not verify transcript evidence in {cfg['mode']} mode"
        )
        return verdict
    verdict["evidence"] = "none"
    if marker == "bad-reason":
        problem = (
            f"the `{cfg['marker']}: n/a` reason is not on the allowlist ({allowlist})"
        )
    else:
        if unresolved:
            what = f"{kind} body could not be measured ({why}; {limit + 1} is a placeholder, not a length)"
        else:
            best = max(measured, key=lambda m: (m[0] is None, m[0]), default=None)
            what = f"{kind} body is {body_len} characters (over {limit}; measured from {best[1] if best else 'the gh arguments'})"
            if best and best[0] is None:
                what = f"{kind} body could not be measured (from {best[1]})"
        problem = (
            f"{what} with no run of a local model command ({', '.join(cfg['local_commands'])}) earlier this turn "
            "(since the latest human message, delegated prompt, system prompt or session start) and no "
            f"`{cfg['marker']}: n/a - <reason>` line (allowlist: {allowlist})"
        )
    verdict["reason"] = "text guard: " + problem
    return verdict


def log_decision(proj, path, verdict, mode, max_bytes):
    row = {
        "timestamp": datetime.now(UTC).isoformat(),
        "decision": verdict["decision"],
        "mode": mode,
        "kind": verdict["kind"],
        "body_len": verdict["body_len"],
        "evidence": verdict["evidence"],
    }
    proj.append(
        path[len(".shit/") :],
        (json.dumps(row, ensure_ascii=True) + "\n").encode(),
        limit=max_bytes,
        owner_only=True,
    )


def emit(verdict):
    if verdict["decision"] == "deny":
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": verdict["reason"],
            }
        }
    else:
        out = {"systemMessage": verdict["reason"] + " (warn mode: allowed)"}
    sys.stdout.write(json.dumps(out) + "\n")


def main(argv=None):
    mode = None
    event = None
    try:
        if argv:
            return 0
        data = sys.stdin.buffer.read(READ_BOUND + 1)
        try:
            event = json.loads(data)
        except ValueError:
            if len(data) <= READ_BOUND or b'"Bash"' not in data:
                return 0
            # A valid event cut short by the read bound: judge the text as an oversized command.
            text = data.decode("utf-8", "replace")
            event = {
                "tool_name": "Bash",
                "tool_input": {"command": text + " " * (MAX_INPUT + 1)},
            }
            m = re.search(r'"transcript_path"\s*:\s*"([^"\\]*)"', text)
            if m:
                event["transcript_path"] = m.group(1)
        if not isinstance(event, dict) or event.get("tool_name") != "Bash":
            return 0
        root, identity = project.discover_root_identity(".")
        proj = project.Project.open(root, identity)
        try:
            settings = config.read_in(proj)
            cfg = settings["text_guard"] if settings is not None else defaults()
            if not cfg["enabled"]:
                return 0
            mode = cfg["mode"]
            verdict = evaluate(event, cfg)
            if (
                verdict["body_len"] is not None
                and verdict["body_len"] > cfg["max_chars"]
            ):
                try:
                    log_decision(
                        proj,
                        cfg["log_path"],
                        verdict,
                        cfg["mode"],
                        cfg["log_max_bytes"],
                    )
                except Exception:  # noqa: BLE001, S110 - logging cannot change the decision
                    pass
        finally:
            proj.close()
    except Exception:  # noqa: BLE001 - keep hook errors private and enforce the configured mode
        if mode is None:
            if not isinstance(event, dict) or event.get("tool_name") != "Bash":
                return 0
            inputs = event.get("tool_input")
            if not isinstance(inputs, dict) or not mentions_gh(
                str(inputs.get("command", ""))
            ):
                return 0
            reason = "text guard: could not load or validate project configuration"
        else:
            reason = f"text guard: could not evaluate the command in {mode} mode"
        verdict = {"decision": "warn" if mode == "warn" else "deny", "reason": reason}
    if verdict["decision"] != "allow":
        emit(verdict)
    return 0
