"""Optional text guard: a long issue or pull request body needs local-model evidence (issue #295).

A tool-call hook for the Bash tool of an AI coding tool. It reads one JSON event from stdin and, when a command
runs `gh issue|pr create|comment|edit` (or a `gh api` write) with a body over `max_chars`, asks for one of:

1. a run of a configured local-model command (`local_commands`) earlier in the same turn of the transcript, or
2. a `local-llm: n/a - REASON` line (the word is `marker`) whose reason names one of `allowed_reasons`.

The turn runs back to the last human message. Task notices, peer messages and meta events are also user events in
the transcript but are not a person speaking, so they do not end the turn. A body that cannot be measured (it is
built by the shell at run time, read from stdin, or too large) accepts a run earlier in the turn but never a marker,
because the text that would carry the marker cannot be read.

Bodies are measured from the real text: `--body` values, files named by `--body-file`/`-F`, and a here-document the
same command writes into that file. The command string is never used as the length. Read-only gh words (`gh pr view`)
and data-only git commands (`git commit -m "... gh pr create ..."`) are not measured as prose. A block names the flag
or file it measured, the length and why a body could not be measured.

Limits: this reads shell text statically. It catches accidents and shortcuts, not a model that edits the transcript or
hides a command from a static reader. It does not read scripts a command runs. Only the `gh` command is recognized.
Any internal error allows the call and exits 0. The decision log keeps counts and labels, never text. Mode `warn`
(the default) reports and allows; `block` denies with the reason, in the PreToolUse output format of Claude Code.
"""

import json
import os
import re
import stat
import sys
import time
from datetime import UTC, datetime

from . import config, project

MAX_INPUT = 256 * 1024
READ_BOUND = (
    MAX_INPUT * 64
)  # 16 MB: an event can be far over the 256 KB command cap and still be read whole
MAX_BODY_FILE = 256 * 1024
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


def _heredoc_skip(t, i, delim, dash):
    n = len(t)
    while i < n:
        j = t.find("\n", i)
        j = n if j < 0 else j
        line = t[i:j]
        if (line.lstrip("\t") if dash else line) == delim:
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

    def endcmd():
        endword()
        if words:
            out.append(list(words))
            words.clear()

    while i < n:
        c = t[i]
        if c in " \t\r":
            endword()
            i += 1
        elif c == "\n":
            endcmd()
            i += 1
            for delim, dash in pend:
                i = _heredoc_skip(t, i, delim, dash)
            pend.clear()
        elif c in ";&|(":
            endcmd()
            i += 1
        elif c == ")":
            endcmd()
            i += 1
            if sub:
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
            words.append(fd + "<<")
            pend.append(("".join(delim), dash))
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
    _scan(command, 0, False, out)
    for words in out:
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
        yield w
        if os.path.basename(w[0]) in SHELLS and depth < 4 and not parse_only(w):
            for k, a in enumerate(w[1:], 1):
                if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) and k + 1 < len(w):
                    yield from iter_commands(w[k + 1], depth + 1)
                    break


def invokes_local(command, names):
    """True when a configured local-model command is really executed (not merely mentioned in a string)."""
    if not any(name in command for name in names):
        return False
    for w in iter_commands(command):
        if os.path.basename(w[0]) in names:
            return True
        if os.path.basename(w[0]) in SHELLS and not parse_only(w):
            rest = [a for a in w[1:] if not a.startswith("-")]
            if rest and os.path.basename(rest[0]) in names:
                return True
    return False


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


def local_run_this_turn(path, current, names):
    """True/False, or None when the transcript cannot be read or scanned within the bounds."""
    if invokes_local(current, names):
        return True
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
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return None
        deadline = time.monotonic() + SCAN_DEADLINE
        pos, carry, consumed = st.st_size, b"", 0
        while pos > 0:
            if time.monotonic() > deadline or consumed >= SCAN_BUDGET:
                return None
            start = max(0, pos - BLOCK)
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
                if b'"user"' not in raw and b"tool_use" not in raw:
                    continue
                try:
                    ev = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(ev, dict):
                    continue
                if is_human_turn_start(ev):
                    return False
                content = (ev.get("message") or {}).get("content")
                if ev.get("type") == "user" and isinstance(content, list):
                    for b in content:
                        if isinstance(b, dict) and b.get("type") == "tool_result":
                            answered.add(str(b.get("tool_use_id")))
                            if b.get("is_error"):
                                failed.add(str(b.get("tool_use_id")))
                if ev.get("type") == "assistant" and isinstance(content, list):
                    for b in content:
                        if (
                            isinstance(b, dict)
                            and b.get("type") == "tool_use"
                            and b.get("name") == "Bash"
                            and str(b.get("id")) in answered
                            and str(b.get("id")) not in failed
                            and invokes_local(
                                str((b.get("input") or {}).get("command") or ""), names
                            )
                        ):
                            return True
        return False
    except OSError:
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


def heredoc_body_for(name, command):
    """Text of a here-document this command redirects into `name`, or None."""
    quoted = r"['\"]?" + re.escape(name) + r"['\"]?"
    delim = r"<<-?\s*(['\"]?)(\w+)['\"]?"
    found = {}
    for pattern in (
        r"(?m)^[^\n]*>>?\s*" + quoted + r"[^\n<]*" + delim + r"[^\n]*\n",
        r"(?m)^[^\n]*" + delim + r"[^\n]*?>>?\s*" + quoted + r"(?=\s|$)[^\n]*\n",
    ):
        for m in re.finditer(pattern, command):
            end = re.search(
                r"(?m)^[ \t]*" + re.escape(m.group(2)) + r"[ \t]*$", command[m.end() :]
            )
            if end:
                found.setdefault(
                    m.start(), (m.group(1), command[m.end() : m.end() + end.start()])
                )
    # Several writes to one file: the final contents depend on shell order, so they are unresolved.
    if len(found) != 1:
        return None
    quote, body = next(iter(found.values()))
    # An unquoted delimiter lets the shell expand the body before the command reads it.
    if not quote and re.search(r"[$`\\]", body):
        return None
    return body  # keeps the newline before the delimiter: the shell writes it


def shell_dependent_path(name, command):
    """True when the shell can turn `name` into another path before the command runs (expansion, or a cd)."""
    if name.startswith("~") or re.search(r"[*?\[{]", name):
        return True
    if os.path.isabs(name):
        return False
    return any(
        os.path.basename(w[0]) in ("cd", "pushd") for w in iter_commands(command) if w
    )


def analyse_invocation(tokens, cwd, command, limit, measured):
    """tokens start at `gh`. Returns (kind, body_len or None, extra_text) or None. `measured` collects
    (length, source) pairs for the block message."""
    i = 1
    while i < len(tokens) and tokens[i].startswith("-"):
        i += 2 if tokens[i] in ("-R", "--repo", "--hostname") else 1
    if i >= len(tokens):
        return None
    rest = tokens[i:]
    lens, extra, kind = [], [], None
    state = {"unreadable": False, "oversize": False}
    unwritten = []

    def add_file(name, flag):
        txt = None
        if name != "-" and not shell_dependent_path(name, command):
            txt = read_file(name, cwd)
        if txt is OVERSIZE:
            state["oversize"] = True
            measured.append(
                (MAX_BODY_FILE + 1, f"{flag} {name} (file over {MAX_BODY_FILE} bytes)")
            )
        elif txt is None:
            hd = heredoc_body_for(name, command)
            if hd is not None:
                lens.append(len(hd))
                extra.append(hd)
                measured.append(
                    (
                        len(hd),
                        f"{flag} {name} (a here-document in this command writes it)",
                    )
                )
            else:
                state["unreadable"] = True
                unwritten.append(f"{flag} {name}")
        else:
            lens.append(len(txt))
            extra.append(txt)
            measured.append((len(txt), f"{flag} {name}"))

    if len(rest) >= 2 and (rest[0], rest[1]) in GH_VERBS:
        kind = f"gh {rest[0]} {rest[1]}"
        for option, value in gh_options(rest[2:]):
            if option in ("--body", "-b"):
                lens.append(len(value))
                extra.append(value)
                measured.append((len(value), f"{option} (inline)"))
            elif option in ("--body-file", "-F"):
                add_file(value, option)
    elif rest[0] == "api" and len(rest) >= 2:
        method, path, has_body = "", None, False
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
                    lens.append(len(value[6:]))
                    extra.append(value[6:])
                    measured.append((len(value[6:]), f"{option} query (inline)"))
                if m:
                    if m.group(1).startswith("@") and option in ("-F", "--field"):
                        add_file(m.group(1)[1:], f"{option} body=@")
                    else:
                        lens.append(len(m.group(1)))
                        extra.append(m.group(1))
                        measured.append((len(m.group(1)), f"{option} body (inline)"))
            elif option == "--input":
                has_body = True
                add_file(value, "--input")
            elif not option.startswith("-") and path is None:
                path = option
        if path is None or not (
            has_body or method in ("POST", "PATCH", "PUT", "DELETE")
        ):
            return None
        kind = "gh api"
    else:
        return None
    if state["oversize"]:
        return kind, MAX_BODY_FILE + 1, ""
    if lens:
        return kind, max(lens), "\n".join(extra)
    if unwritten:
        measured.append(
            (
                None,
                "; ".join(unwritten) + " (not readable or not resolvable at hook time)",
            )
        )
        return kind, limit + 1, ""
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
    for words in iter_commands(command):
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


def find_body(command, cwd, limit, measured):
    """Longest body across the gh invocations in a command: (kind, len, extra) or None."""
    best = None
    for w in iter_commands(command):
        if os.path.basename(w[0]) != "gh":
            continue
        r = analyse_invocation(w, cwd, command, limit, measured)
        if r and (
            best is None or r[1] is None or (best[1] is not None and r[1] > best[1])
        ):
            best = r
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
    allowed = re.compile(
        r"(?i)\b(?:"
        + "|".join(re.escape(r).replace(r"\-", "[- ]") for r in reasons)
        + r")\w*\b"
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
        rest = re.sub(r"^\s*[-–—:]*\s*", "", m.group("rest"))
        rest = re.split(r"[\"'`]", rest)[0]
        if allowed.search(rest):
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
    measured = []
    found = None if too_large else find_body(command, cwd, limit, measured)
    reason = unresolved_reason(command, limit)
    body_oversize = bool(found and found[1] == MAX_BODY_FILE + 1)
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
    if not found or found[1] is None:
        return verdict
    kind, body_len, extra = found
    verdict.update(kind=kind, body_len=body_len, evidence="short")
    if body_len <= limit:
        return verdict
    marker = (
        None
        if unresolved
        else marker_state(command + "\n" + extra, cfg["marker"], cfg["allowed_reasons"])
    )
    transcript = str(event.get("transcript_path") or "")
    verbatim = marker == "ok" and bool(
        re.search(r"(?i)\bverbatim\b", command + "\n" + extra)
    )
    if verbatim and not verbatim_verified(extra, transcript):
        marker = "bad-reason"
    allowlist = ", ".join(r.replace("-", " ") for r in cfg["allowed_reasons"])
    if marker == "ok":
        verdict["evidence"] = "marker"
        return verdict
    used = local_run_this_turn(transcript, command, set(cfg["local_commands"]))
    if used:
        verdict["evidence"] = "local-run"
        return verdict
    if used is None:
        verdict["evidence"] = "transcript-unreadable"  # cannot prove either way: allow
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
            best = max(measured, key=lambda m: m[0] or 0, default=None)
            what = f"{kind} body is {body_len} characters (over {limit}; measured from {best[1] if best else 'the gh arguments'})"
            if best and best[0] is None:
                what = f"{kind} body could not be measured (from {best[1]})"
        problem = (
            f"{what} with no run of a local model command ({', '.join(cfg['local_commands'])}) earlier this turn "
            "(the turn runs back to the last human message; task notices and meta messages do not end it) and no "
            f"`{cfg['marker']}: n/a - <reason>` line (allowlist: {allowlist})"
        )
    verdict["decision"] = "deny" if cfg["mode"] == "block" else "warn"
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
    # The hook must allow on malformed input, missing state and every operational failure.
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
            cfg = settings["text_guard"] if settings else defaults()
            if not cfg["enabled"]:
                return 0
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
        if verdict["decision"] != "allow":
            emit(verdict)
    except Exception:  # noqa: BLE001 - a hook must never deny on an unexpected error
        return 0
    return 0
