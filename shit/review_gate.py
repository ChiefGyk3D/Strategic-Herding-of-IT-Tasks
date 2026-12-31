# SPDX-License-Identifier: Apache-2.0
"""Pre-PR policy and local review evidence. No process or client I/O.

Threat-model boundary:
This PreToolUse gate inspects literal shell commands for direct PR/MR CLI and HTTP/GraphQL
creation without executing untrusted input. Preventing arbitrary runtime code inside a general
interpreter (e.g. dynamically assembled strings in python3) from calling remote APIs requires
network/credential isolation and server-side repository/branch protection controls rather than
blocking all interpreter invocations (which would break normal developer tooling availability).
"""

import hashlib
import html
import ipaddress
import itertools
import json
import math
import os
import re
import shlex
import stat
import time
import unicodedata
from collections.abc import Collection, Mapping, Sequence
from fnmatch import fnmatchcase
from pathlib import Path
from typing import NamedTuple

from . import frameworks

DOCS = ("README.md", "CHANGELOG.md", "docs/*.md")
MIB = 1024 * 1024
AMBIENT_TARGET_ENV = frozenset(
    {
        "GH_REPO",
        "GH_HOST",
        "CDPATH",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_NAMESPACE",
        "GIT_SUPER_PREFIX",
    }
)
_PR_CLI_RE = re.compile(r"(?:^|[\s;|&('\"])(?:[\w./-]*/)?(?:gh|glab|hub|tea|bb)\b")
_API_PR_RE = re.compile(
    r"\bapi\b.*(?:-X\s*POST|-XPOST|--method[=\s]+POST|--input\b|"
    r"-[fF]\s*\S*=@|--(?:raw-)?field[=\s]+\S*=@|"
    r"\bgraphql\b.*(?:-f\b|-F\b|--field\b|--raw-field\b|--input\b)|"
    r"createPullRequest|createMergeRequest|\bpulls\b|\bmerge_requests\b)",
    re.IGNORECASE,
)
_WRAPPERS = frozenset(
    {
        "env",
        "command",
        "timeout",
        "nice",
        "exec",
        "nohup",
        "stdbuf",
        "setsid",
        "xargs",
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "python",
        "python3",
        "ruby",
        "node",
        "perl",
        "eval",
    }
)
_DIRECT_PR_BINS = frozenset({"gh", "glab", "hub", "tea"})
_PR_BINS = _DIRECT_PR_BINS | {"bb"}
_GRAPHQL_MUTATION_RE = re.compile(
    r"\b(?:createPullRequest|createMergeRequest)\b", re.IGNORECASE
)
_HTTP_PR_RE = re.compile(
    r"createPullRequest|createMergeRequest|pulls|merge_requests|graphql|"
    r"pullrequests|pull-requests|repositories|bitbucket",
    re.IGNORECASE,
)
_HTTP_MUTATING_RE = re.compile(
    r"(?:-X\s*POST|-XPOST|--request[=\s]+POST|-d\b|--data|--json|-F\b|--form|--input\b)",
    re.IGNORECASE,
)


_URL_SUBSTR_RE = re.compile(r"https?://[^\s'\"<>;|&()]+", re.IGNORECASE)


class _URLParts(NamedTuple):
    scheme: str
    netloc: str
    path: str


def _split_url(value: str) -> _URLParts:
    """Extract the fields used by the gate, rejecting ambiguous authorities."""
    value = re.sub(r"^[\x00-\x20]+", "", value)
    value = value.translate({9: None, 10: None, 13: None})
    path = value.partition("#")[0].partition("?")[0]
    scheme = netloc = ""
    if match := re.match(r"([A-Za-z][A-Za-z0-9+.\-]*):", path):
        scheme = match[1].lower()
        path = path[match.end() :]
    if path.startswith("//"):
        netloc, slash, tail = path[2:].partition("/")
        path = slash + tail
        if "[" in netloc or "]" in netloc:
            host = netloc.rpartition("@")[2]
            literal = re.fullmatch(r"\[([^]]+)\](?::.*)?", host)
            if not literal:
                raise ValueError("invalid bracketed host")
            if not re.fullmatch(r"v[0-9a-fA-F]+\..+", literal[1]):
                ipaddress.IPv6Address(literal[1])
        if not netloc.isascii():
            stripped = netloc.replace("@", "").replace(":", "")
            if re.search(r"[/?:#@]", unicodedata.normalize("NFKC", stripped)):
                raise ValueError("ambiguous URL authority")
    return _URLParts(scheme, netloc, path)


def _unquote(value: str) -> str:
    """Decode one layer of escaped UTF-8 bytes, leaving malformed escapes literal."""
    return re.sub(
        r"(?:%[0-9a-fA-F]{2})+",
        lambda m: bytes.fromhex(m[0].replace("%", "")).decode("utf-8", "replace"),
        value,
    )


def _normpath(path: str) -> str:
    """Resolve POSIX dot segments without consulting the filesystem."""
    prefix = (
        "//"
        if path.startswith("//") and not path.startswith("///")
        else "/"
        if path.startswith("/")
        else ""
    )
    parts: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts and parts[-1] != "..":
                parts.pop()
                continue
            if prefix:
                continue
        parts.append(part)
    return prefix + "/".join(parts) or "."


def _match_pr_http_path(raw_path: str) -> bool:
    try:
        parsed_path = _split_url(raw_path or "").path
    except ValueError:
        return True
    decoded = _unquote(parsed_path)
    collapsed = re.sub(r"/+", "/", decoded).lower()
    path = _normpath(collapsed).rstrip("/") if collapsed else ""
    return bool(
        re.search(
            r"(?:/repos/[^/]+/[^/]+/pulls"
            r"|/projects/.+/merge_requests"
            r"|/repositories/[^/]+/[^/]+/pullrequests"
            r"|/projects/[^/]+/repos/[^/]+/pull-requests"
            r"|/_apis/git/repositories/[^/]+/pullrequests"
            r"|/graphql)$",
            path,
        )
    )


_HTTP_CLIENTS = frozenset(
    {"curl", "wget", "http", "https", "xh", "fetch", "lwp-request"}
)


_ENDPOINT_META = re.compile(r"[{}*?\[$`]")
_ENDPOINT_CUE = re.compile(
    r"pull|merge|graphql|repos|projects|api|github|gitlab|bitbucket", re.IGNORECASE
)


def _has_http_pr_url(tokens: Sequence[str], raw: str) -> bool:
    """True when any URL token, request-target, or flag-embedded URL targets PR/MR/GraphQL creation."""
    is_http_client = any(Path(t).name in _HTTP_CLIENTS for t in tokens)
    # After the option terminator, flag-shaped search strings are literal operands.
    options = tokens[: tokens.index("--")] if "--" in tokens else tokens
    http_options = any(
        t.partition("=")[0] in {"--proto-default", "--request-target"} for t in options
    )
    mutating = bool(_HTTP_MUTATING_RE.search(raw))
    looks_http = (
        is_http_client or mutating or http_options or any(ch in raw for ch in "{}[*?")
    )
    saw_http = False
    for idx, tok in enumerate(tokens):
        if looks_http:
            target = None
            if tok == "--request-target" and idx + 1 < len(tokens):
                target = tokens[idx + 1]
            elif tok.startswith("--request-target="):
                target = tok.split("=", 1)[1]
            if target and (
                _ENDPOINT_META.search(target) or _match_pr_http_path(target)
            ):
                return True
        url_val = tok.split("=", 1)[1] if tok.startswith("--url=") else tok
        if "://" not in url_val:
            if not looks_http or "/" not in url_val or url_val.startswith("-"):
                continue
            if _match_pr_http_path("/" + url_val.split("/", 1)[1]):
                return True
            if _ENDPOINT_META.search(url_val):
                decoded = _unquote(url_val)
                if (
                    mutating
                    or http_options
                    or _ENDPOINT_CUE.search(decoded)
                    or _HTTP_PR_RE.search(decoded)
                ):
                    return True
            continue
        candidates = list(dict.fromkeys([url_val, *_URL_SUBSTR_RE.findall(url_val)]))
        for candidate in candidates:
            try:
                sp = _split_url(candidate)
            except ValueError:
                return True
            if sp.scheme not in ("http", "https"):
                continue
            saw_http = True
            if _match_pr_http_path(sp.path or ""):
                return True
            decoded = _unquote(sp.path or "")
            path = re.sub(r"/+", "/", decoded).lower()
            host_and_path = f"{sp.netloc}{sp.path}"
            if _ENDPOINT_META.search(host_and_path) and (
                mutating
                or _HTTP_PR_RE.search(path)
                or "bitbucket" in sp.netloc.lower()
                or "repos" in path
                or "projects" in path
            ):
                return True
    if saw_http or looks_http:
        for tok in tokens:
            if tok.startswith("/") and _match_pr_http_path(tok):
                return True
    return bool(_GRAPHQL_MUTATION_RE.search(raw))


_DISALLOWED_PR_FLAGS = frozenset(
    {"--repo", "-R", "--head", "-H", "--source-branch", "-s"}
)


def _strip_shell_comments(text: str) -> str:
    """Remove unquoted POSIX shell comments (# to end of line) without evaluating escapes."""
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if escaped:
            out.append(ch)
            escaped = False
            i += 1
            continue
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                out.append(ch)
                escaped = True
            else:
                out.append(ch)
                if ch == '"':
                    in_double = False
            i += 1
            continue
        if ch == "\\":
            out.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t\n;|&("):
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    if in_single or in_double or escaped:
        raise ValueError("unterminated quote or escape")
    return "".join(out)


def _has_unquoted_expansion(text: str) -> bool:
    """True when shell variable, command, or ANSI-C expansion appears outside single quotes."""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch in ("$", "`"):
            return True
        if not in_double and ch in ("<", ">") and i + 1 < n and text[i + 1] == "(":
            return True
        i += 1
    return False


class DiffEntry(NamedTuple):
    mode: str
    status: str
    path: str


class ReceiptVerdict(NamedTuple):
    ok: bool
    reason: str


def checked_base(base: str) -> str:
    if (
        not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./-]*", base)
        or any(part in base for part in ("..", "//", "/.", ".lock/"))
        or base.endswith(("/", ".", ".lock"))
    ):
        raise ValueError("use one literal base branch")
    return base


def _has_unquoted_glob(text: str) -> bool:
    """True when shell pathname glob or brace expansion characters (*, ?, [, {, }) appear outside quotes."""
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = True
            continue
        if ch == '"':
            in_double = not in_double
            continue
        if not in_double and ch in ("*", "?", "[", "{", "}"):
            return True
    return False


def _has_unquoted_operator(text: str) -> bool:
    """True when shell chain, pipe, subshell, background, or newline operators appear outside quotes."""
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = True
            continue
        if ch == '"':
            in_double = not in_double
            continue
        if not in_double and ch in (";", "&", "|", "(", ")", "\n"):
            return True
    return False


# Keep quotes and escapes intact until the glob check. Plain shlex.split loses
# the distinction between a literal bracket and an active shell pattern.
_SHELL_WORD = re.compile(
    r"""(?:[^\s;|&()'"\\]|'[^']*'|"(?:[^"\\]|\\.)*"|\\.)+|[;|&()\n]"""
)


def _ambiguous_pr_subcommand(raw: str) -> bool:
    at_command = True
    dynamic_command = client = after_noun = False
    for match in _SHELL_WORD.finditer(raw):
        word = match.group()
        if word in (";", "|", "&", "(", ")", "\n"):
            at_command = True
            dynamic_command = client = after_noun = False
            continue
        if at_command and re.match(r"\w+=", word):
            continue
        literal = shlex.split(word)[0]
        dynamic = _has_unquoted_glob(word) or _has_unquoted_expansion(word)
        if at_command:
            dynamic_command = dynamic
            at_command = False
        if dynamic_command and re.search(r"\b(?:pr|mr)\b", literal):
            return True
        if Path(literal).name in _PR_BINS:
            client = True
        elif client and not literal.startswith("-"):
            if dynamic:
                return True
            # Once a literal verb is known, search patterns are arguments.
            if after_noun and literal in {"list", "view", "create"}:
                client = False
        after_noun = client and literal in {"pr", "mr", "issue", "pull", "pulls"}
    return False


def _wrapped_http_pr(text: str) -> bool:
    if "--request-target" in text.lower():
        return True
    if _HTTP_PR_RE.search(text) and (
        "://" in text
        or any(re.search(rf"\b{re.escape(client)}\b", text) for client in _HTTP_CLIENTS)
    ):
        return True
    # Expansion alone is common in searches. Require an endpoint or HTTP option.
    return bool(
        re.search(
            r"/pulls\b|/merge_requests\b|/graphql\b|/pullrequests\b|/pull-requests\b"
            r"|/repositories\b|bitbucket\b|--proto-default\b",
            text,
            re.IGNORECASE,
        )
        and (_HTTP_MUTATING_RE.search(text) or any(ch in text for ch in "{}[*?$`"))
    )


def _ambiguous_wrapped_command(text: str) -> bool:
    try:
        inner = shlex.split(text)
    except ValueError:
        return False
    return _has_http_pr_url(inner, text) or _ambiguous_pr_subcommand(text)


_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$"
)
_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _checked_repo_segment(value: str, label: str) -> str:
    if (
        not value
        or value in (".", "..")
        or value.startswith("-")
        or not _REPO_SEGMENT_RE.fullmatch(value)
    ):
        raise ValueError(f"invalid {label}")
    return value


def _parse_repo_spec(spec: str) -> tuple[str | None, str, str]:
    """Parse a literal [HOST/]OWNER/REPO specification."""
    if (
        not isinstance(spec, str)
        or not spec
        or any(ch in spec for ch in " \t\r\n\0?#@\\")
        or "://" in spec
        or ".." in spec
    ):
        raise ValueError("invalid repository specification")
    parts = spec.split("/")
    if len(parts) == 2:
        host = None
        owner, repo = parts
    elif len(parts) == 3:
        raw_host, owner, repo = parts
        if not _HOST_RE.fullmatch(raw_host):
            raise ValueError("invalid repository host")
        host = raw_host.lower()
    else:
        raise ValueError("invalid repository specification")
    owner = _checked_repo_segment(owner, "repository owner")
    repo = _checked_repo_segment(repo, "repository name")
    if repo.endswith(".git"):
        raise ValueError("repository specification must not end with .git")
    return host, owner, repo


def parse_remote_repo(url: str) -> str:
    """Normalize a Git HTTPS, ssh://, or SCP-style SSH remote URL to host/owner/repo."""
    if (
        not isinstance(url, str)
        or not url
        or any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in url)
        or any(ch in url for ch in "?#\\")
        or ".." in url
    ):
        raise ValueError("invalid remote URL")
    if "://" in url:
        sp = _split_url(url)
        if sp.scheme not in ("https", "ssh") or not sp.netloc or not sp.path:
            raise ValueError("unsupported remote URL scheme")
        hostport = sp.netloc.rpartition("@")[2]
        if not hostport or "@" in hostport or "[" in hostport or "]" in hostport:
            raise ValueError("invalid remote authority")
        if ":" in hostport:
            host, port = hostport.rsplit(":", 1)
            if (sp.scheme == "https" and port != "443") or (
                sp.scheme == "ssh" and port != "22"
            ):
                raise ValueError("non-standard remote port")
        else:
            host = hostport
        if not sp.path.startswith("/") or sp.path.startswith("//"):
            raise ValueError("invalid remote path")
        rel_path = sp.path[1:]
    else:
        match = re.fullmatch(r"(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9.-]+):([^/].*)", url)
        if not match:
            raise ValueError("unsupported remote URL format")
        host, rel_path = match.groups()
        if rel_path.startswith("~"):
            raise ValueError("unsupported remote path")
    if not _HOST_RE.fullmatch(host):
        raise ValueError("invalid remote host")
    segments = rel_path.split("/")
    if len(segments) != 2:
        raise ValueError("remote URL must point to owner/repo")
    owner = _checked_repo_segment(segments[0], "repository owner")
    raw_repo = segments[1].removesuffix(".git")
    repo = _checked_repo_segment(raw_repo, "repository name")
    if repo.endswith(".git"):
        raise ValueError("invalid repository name")
    return f"{host.lower()}/{owner}/{repo}"


def _checked_head_branch(branch: str) -> str:
    if (
        not re.fullmatch(r"[\w][\w./-]*", branch)
        or any(part in branch for part in ("..", "//", "/.", ".lock/"))
        or branch.endswith(("/", ".", ".lock"))
        or branch == "HEAD"
        or branch.startswith("refs/")
    ):
        raise ValueError("use one literal head branch")
    return branch


def _matches_expected_repo(repo_arg: str, expected_repo: str | None) -> bool:
    if expected_repo is None:
        return False
    try:
        exp_host, exp_owner, exp_repo = _parse_repo_spec(expected_repo)
        arg_host, arg_owner, arg_repo = _parse_repo_spec(repo_arg)
    except ValueError:
        return False
    if (arg_owner, arg_repo) != (exp_owner, exp_repo):
        return False
    if exp_host is None:
        return arg_host is None
    if arg_host is not None:
        return arg_host == exp_host
    return exp_host == "github.com"


def classify_pr_command(
    command: str,
    patterns: Sequence[str] = (),
    *,
    expected_head: str | None = None,
    expected_repo: str | None = None,
) -> tuple[bool, str | None]:
    """Allow only a single direct literal PR/MR create command; fail closed on wrappers, nested shells, or spoofed flags."""
    if not command.strip() or "\0" in command:
        raise ValueError("invalid command")
    for pattern in patterns:
        if not pattern.strip():
            raise ValueError("empty PR pattern")
    raw = _strip_shell_comments(command.replace("\\\n", ""))
    if not raw.strip():
        return False, None
    tokens = shlex.split(raw, comments=False, posix=True)
    if not tokens:
        return False, None
    flattened = re.sub(r"""['"\\]""", "", raw)
    words = re.sub(r"[,;|&()\[\]]", " ", flattened).split()
    prog = Path(tokens[0]).name
    has_cli = (
        prog in _PR_BINS
        or bool(_PR_CLI_RE.search(raw))
        or bool(_PR_CLI_RE.search(flattened))
    )
    has_pr_noun = any(w in ("pr", "mr") for w in words) or bool(
        re.search(r"\b(?:pr|mr)\b", flattened)
    )
    custom_hit = any(p in raw or p in " ".join(words) for p in patterns)
    # Fail closed on nested shells/interpreters/wrappers mentioning PR CLIs, HTTP PR endpoints, or create commands.
    has_wrapped_http_pr = any(_wrapped_http_pr(text) for text in (raw, flattened))
    if (prog in _WRAPPERS or prog.startswith("python3.")) and (
        has_cli
        or custom_hit
        or has_wrapped_http_pr
        or any(
            _ambiguous_wrapped_command(token)
            for token in tokens[1:]
            if _ENDPOINT_META.search(token)
        )
        or bool(re.search(r"\b(?:pr|mr)\b.*\bcre", raw, re.IGNORECASE))
    ):
        raise ValueError(
            "use a direct literal PR command without wrappers or nested shells"
        )
    if _ambiguous_pr_subcommand(raw):
        raise ValueError("ambiguous PR command")
    if _has_unquoted_expansion(raw) and (has_cli or has_pr_noun or custom_hit):
        raise ValueError("ambiguous shell expansion in PR command")
    joined_tokens = " ".join(tokens)
    if has_cli and (_API_PR_RE.search(raw) or _API_PR_RE.search(joined_tokens)):
        raise ValueError("ambiguous API PR creation")
    if (
        prog in _PR_BINS
        and len(tokens) >= 2
        and tokens[1] == "api"
        and (
            any(
                tok == "graphql"
                or tok.startswith(("-f", "-F", "--field", "--raw-field", "--input"))
                or "=@" in tok
                for tok in tokens[2:]
            )
        )
    ):
        raise ValueError("ambiguous API PR creation")
    if _has_http_pr_url(tokens, raw):
        raise ValueError("direct HTTP or GraphQL PR creation is not allowed")
    # If the command is not a direct PR CLI invocation and does not match custom patterns, check for hidden creation.
    mentions = sum(
        a in ("pr", "mr") and b == "create" for a, b in itertools.pairwise(words)
    )
    if not mentions and re.search(r"\b(?:pr|mr)\s+create\b", flattened):
        mentions = 1
    hub_create = prog == "hub" and tokens[1:2] == ["pull-request"]
    tea_create = prog == "tea" and tokens[1:3] in (
        ["pull", "create"],
        ["pulls", "create"],
    )
    # Count indirect invocations too, so a compound command cannot skip review.
    if hub_create or (re.search(r"\bhub\b", flattened) and "pull-request" in words):
        mentions += 1
    if tea_create or (
        re.search(r"\btea\b", flattened)
        and re.search(r"\bpulls?\s+create\b", flattened)
    ):
        mentions += 1
    if custom_hit:
        mentions = max(mentions, 1)
    if not mentions:
        return False, None
    if _has_unquoted_operator(raw):
        raise ValueError("compound or piped PR command is not allowed")
    if _has_unquoted_glob(raw):
        raise ValueError("unquoted shell glob in PR command is not allowed")
    if (
        re.search(r"\b(?:GH_REPO|GH_HOST|GIT_\w+|CDPATH)=", raw)
        or any(os.environ.get(name) for name in AMBIENT_TARGET_ENV)
        or any(k.startswith("GIT_CONFIG") and v for k, v in os.environ.items())
    ):
        raise ValueError("target-redirecting environment override")
    if mentions > 1:
        raise ValueError("check one PR at a time")
    if custom_hit and prog not in _PR_BINS:
        return True, None
    if not (hub_create or tea_create) and (
        prog not in _DIRECT_PR_BINS
        or len(tokens) < 3
        or tokens[1] not in ("pr", "mr")
        or tokens[2] != "create"
    ):
        raise ValueError("use a direct literal PR creation command")
    merge_request = tokens[1] == "mr"
    flags = ("--base", "-B")
    if merge_request:
        flags += ("--target-branch",)
    if merge_request or hub_create or tea_create:
        flags += ("-b",)
    bases: list[str] = []
    heads: list[str] = []
    repos: list[str] = []
    gh_create = prog == "gh" and tokens[1:3] == ["pr", "create"]
    args = tokens[2:] if hub_create else tokens[3:]
    i = 0
    while i < len(args):
        token = args[i]
        if token == "--":
            raise ValueError("ambiguous PR option terminator")
        if token == "-C" or token.startswith("-C"):
            raise ValueError("repository or head override flags are not allowed")
        if gh_create and (
            token in ("--head", "-H")
            or token.startswith("--head=")
            or (token.startswith("-H") and len(token) > 2)
        ):
            if token in ("--head", "-H"):
                if i + 1 >= len(args):
                    raise ValueError("missing head option value")
                head_val = args[i + 1]
                i += 2
            elif token.startswith("--head="):
                head_val = token.split("=", 1)[1]
                i += 1
            else:
                head_val = token[2:]
                i += 1
            if expected_head is None or _checked_head_branch(
                head_val
            ) != _checked_head_branch(expected_head):
                raise ValueError("repository or head override flags are not allowed")
            heads.append(head_val)
            continue
        if gh_create and (
            token in ("--repo", "-R")
            or token.startswith("--repo=")
            or (token.startswith("-R") and len(token) > 2)
        ):
            if token in ("--repo", "-R"):
                if i + 1 >= len(args):
                    raise ValueError("missing repository option value")
                repo_val = args[i + 1]
                i += 2
            elif token.startswith("--repo="):
                repo_val = token.split("=", 1)[1]
                i += 1
            else:
                repo_val = token[2:]
                i += 1
            if not _matches_expected_repo(repo_val, expected_repo):
                raise ValueError("repository or head override flags are not allowed")
            repos.append(repo_val)
            continue
        if (
            token in _DISALLOWED_PR_FLAGS
            or token.startswith(("--repo", "--head", "--source-branch=", "-R", "-H"))
            or (
                (hub_create or tea_create)
                and re.match(r"^-[a-zA-Z]*h", token)
                and not token.startswith(("-b", "-B"))
            )
            or (merge_request and token.startswith("-s") and len(token) > 2)
            or re.match(r"^-[a-zA-Z]*[RH]", token)
        ):
            raise ValueError("repository or head override flags are not allowed")
        if token in flags:
            if i + 1 >= len(args):
                raise ValueError("missing base option value")
            bases.append(checked_base(args[i + 1]))
            i += 2
            continue
        if token.startswith("--base=") or (
            merge_request and token.startswith("--target-branch=")
        ):
            bases.append(checked_base(token.split("=", 1)[1]))
        elif token.startswith("-B") or ("-b" in flags and token.startswith("-b")):
            bases.append(checked_base(token[2:].removeprefix("=")))
        elif token.startswith(("--base", "--target-branch")) or re.match(
            r"^-[a-zA-Z]+B", token
        ):
            raise ValueError("ambiguous base option")
        i += 1
    if len(bases) > 1:
        raise ValueError("ambiguous base option")
    if len(heads) > 1:
        raise ValueError("ambiguous head option")
    if len(repos) > 1:
        raise ValueError("ambiguous repository option")
    return True, bases[0] if bases else None


def requires_review(
    diff_entries: Sequence[DiffEntry], docs_allowlist: Sequence[str] = DOCS
) -> bool:
    if not diff_entries:
        return True
    for entry in diff_entries:
        if not isinstance(entry, tuple) or len(entry) != 3:
            return True
        mode, status, path = entry
        if (
            mode != "100644"
            or status not in ("A", "M", "D")
            or not isinstance(path, str)
        ):
            return True
        if path not in DOCS[:2] and not re.fullmatch(
            r"docs/(?:[\w-][\w.-]*/)*[\w-][\w.-]*\.md", path
        ):
            return True
        if not any(fnmatchcase(path, pattern) for pattern in docs_allowlist):
            return True
    return False


def required_frameworks_for_diff(
    diff_entries: Sequence[DiffEntry],
    *,
    enabled: Sequence[str] | None = None,
    extra_rules: Mapping[str, Sequence[str]] | None = None,
) -> tuple[str, ...]:
    """Deterministically map changed diff entries to required security frameworks."""
    paths = list(dict.fromkeys(entry.path for entry in diff_entries if entry.path))
    if not paths:
        return ("CIA",)
    try:
        return frameworks.required_frameworks(
            paths, enabled=enabled, extra_rules=extra_rules
        )
    except frameworks.FrameworkError as exc:
        raise ValueError(str(exc)) from None


def parse_extra_framework_rules(
    raw_rules: Sequence[str],
) -> dict[str, list[str]]:
    """Parse repeatable `FRAMEWORK=substring` CLI options into an extra_rules mapping."""
    rules: dict[str, list[str]] = {}
    for item in raw_rules:
        if not isinstance(item, str) or "=" not in item:
            raise ValueError("extra framework rule must use FRAMEWORK=substring")
        fw, pattern = item.split("=", 1)
        fw = fw.strip()
        pattern = pattern.strip()
        if fw not in frameworks.FRAMEWORKS or not pattern:
            raise ValueError("invalid extra framework rule")
        rules.setdefault(fw, []).append(pattern)
    return rules


def parse_diff(raw: bytes) -> list[DiffEntry]:
    """Parse --raw --no-renames -z, retaining both sides of mode changes."""
    if not raw.endswith(b"\0"):
        raise ValueError("missing or truncated diff")
    fields = raw[:-1].split(b"\0")
    if len(fields) % 2:
        raise ValueError("incomplete diff")
    result = []
    for header, name in zip(fields[::2], fields[1::2]):
        match = re.fullmatch(
            rb":([0-7]{6}) ([0-7]{6}) [0-9a-f]+ [0-9a-f]+ ([AMD])", header
        )
        if not match or not name:
            raise ValueError("invalid diff")
        old, new, status = (s.decode() for s in match.groups())
        if (old == "000000") != (status == "A") or (new == "000000") != (status == "D"):
            raise ValueError("invalid diff modes")
        for mode in {old, new} - {"000000"}:
            result.append(
                DiffEntry(mode, status, name.decode("utf-8", "surrogateescape"))
            )
    return result


def broker_mode() -> bool:
    """True when read-only broker verification (root-owned evidence) is enforced."""
    return os.environ.get("SHIT_REVIEW_GATE_BROKER", "").strip() == "1"


def read_safe(path: Path, limit: int, *, broker: bool | None = None) -> bytes:
    use_broker = broker_mode() if broker is None else broker
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    parent = os.open(path.anchor or ".", flags | os.O_DIRECTORY)
    try:
        for part in path.parts[bool(path.anchor) : -1]:
            if part == "..":
                raise ValueError("unsafe evidence path")
            pinfo = os.fstat(parent)
            if use_broker and (pinfo.st_uid != 0 or pinfo.st_mode & 0o022):
                raise ValueError(
                    "broker mode requires root-owned protected directories"
                )
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        pinfo = os.fstat(parent)
        if use_broker and (pinfo.st_uid != 0 or pinfo.st_mode & 0o022):
            raise ValueError("broker mode requires root-owned protected directories")
        fd = os.open(path.name, flags, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        allowed_owners = (0,) if use_broker else (0, os.geteuid())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in allowed_owners
            or info.st_nlink != 1
            or info.st_mode & 0o022
            or not 0 < info.st_size <= limit
        ):
            raise ValueError("unsafe or empty evidence file")
        data = os.read(fd, limit + 1)
        if len(data) != info.st_size:
            raise ValueError("evidence size changed")
        return data
    finally:
        os.close(fd)


_SHA_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_STOP_RE = re.compile(r"^(?:Stop\s+rule)\s*:\s*(S[12])\.?$", re.IGNORECASE)
_COVERED_RE = re.compile(r"^COVERED\s*:\s*(.+)$", re.IGNORECASE)
_NOT_COVERED_RE = re.compile(r"^NOT\s+COVERED\s*:\s*(.*)$", re.IGNORECASE)
_BIND_RE = re.compile(
    r"^(?:Reviewed-)?(Commit|Tree)\s*:\s*([0-9a-f]{40}|[0-9a-f]{64})$"
)
_TABLE_SEP_RE = re.compile(r"^\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)*\|?$")
_EMPTY_TABLE_SENTINEL_RE = re.compile(
    r"^(?:None|No\s+(?:open\s+)?findings)\.?$",
    re.IGNORECASE,
)
_STANDALONE_NO_FINDINGS_RE = re.compile(
    r"^No\s+(?:open\s+)?findings\.?$",
    re.IGNORECASE,
)
_EMPTY_ROW_SENTINEL_CELLS = frozenset(
    {
        "none",
        "none.",
        "no findings",
        "no findings.",
        "no open findings",
        "no open findings.",
    }
)
_EMPTY_ROW_ALLOWED_CELLS = _EMPTY_ROW_SENTINEL_CELLS | frozenset(
    {"", "-", "--", "---", "\u2014", "n/a"}
)


def _is_empty_placeholder_row(cells: Sequence[str]) -> bool:
    return (
        bool(cells)
        and all(cell in _EMPTY_ROW_ALLOWED_CELLS for cell in cells)
        and any(cell in _EMPTY_ROW_SENTINEL_CELLS for cell in cells)
    )


def _normalize_md_line(raw: str) -> str:
    line = unicodedata.normalize("NFKC", raw).strip()
    for _ in range(4):
        updated = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", line)
        updated = re.sub(r"!?\[([^\]]*)\]\[[^\]]*\]", r"\1", updated)
        if updated == line:
            break
        line = updated
    return (
        re.sub(r"<[^>]*>", "", line)
        .replace("*", "")
        .replace("_", "")
        .replace("~", "")
        .replace("`", "")
    )


def validate_review_artifact(
    data: bytes,
    *,
    expected_commit: str,
    expected_tree: str,
    expected_stop_rule: str,
    required_classes: Sequence[str],
    required_frameworks: Sequence[str] | None = None,
    approved_waivers: Collection[str] | None = None,
) -> None:
    """Validate structured reviewer report contents against commit/tree binding, stop rule, and Stage-2 frameworks."""
    text = html.unescape(data.decode("utf-8"))
    if any(
        unicodedata.category(ch) in ("Cf", "Cc", "Cs", "Mn", "Mc", "Me", "Co", "Cn")
        and ch not in ("\n", "\r", "\t")
        for ch in text
    ):
        raise ValueError(
            "artifact contains invisible, combining, or control characters"
        )
    bound_commit: str | None = None
    bound_tree: str | None = None
    stop_rule: str | None = None
    covered_text: str | None = None
    not_covered_seen = False
    has_frameworks = False
    metadata_footer_seen = False
    table_header_cols: int | None = None
    table_separated = False
    table_closed = False
    table_rows = 0
    empty_sentinel_seen = False
    clean_summary_seen = False
    raw_lines = [
        unicodedata.normalize("NFKC", raw).strip() for raw in text.splitlines()
    ]
    norm_lines = [_normalize_md_line(raw) for raw in raw_lines]
    sev_pat = (
        r"\b(?:critical|high|medium|low|info|informational)\b"
        if expected_stop_rule == "S1"
        else r"\b(?:critical|high)\b"
    )
    for idx, line in enumerate(norm_lines):
        raw_line = raw_lines[idx]
        if (
            "](" in raw_line
            or "][" in raw_line
            or re.search(r"<[A-Za-z/!][^>]*>", raw_line)
        ):
            raise ValueError(
                "markdown links and inline HTML are not allowed in review artifacts"
            )
        if not line:
            if table_separated:
                table_closed = True
            continue
        if raw_line.startswith("FRAMEWORKS_COVERED:"):
            if has_frameworks or (
                table_header_cols is not None and not table_separated
            ):
                raise ValueError("malformed or duplicate FRAMEWORKS_COVERED line")
            has_frameworks = True
            if table_separated:
                table_closed = True
            continue
        if re.match(r"^[A-Z_]+[ \t:]+N/A\b", raw_line):
            if table_header_cols is not None and not table_separated:
                raise ValueError("unexpected framework waiver inside table header")
            if table_separated:
                table_closed = True
            continue
        if re.match(r"(?i)^(?:Reviewed-)?(?:Commit|Tree)\s*:", line):
            bm = _BIND_RE.fullmatch(line)
            if not bm:
                raise ValueError("malformed review binding in artifact")
            kind, sha = bm.groups()
            if kind == "Commit":
                if bound_commit is not None or sha != expected_commit:
                    raise ValueError("artifact commit binding mismatch")
                bound_commit = sha
            else:
                if bound_tree is not None or sha != expected_tree:
                    raise ValueError("artifact tree binding mismatch")
                bound_tree = sha
            continue
        sm = _STOP_RE.fullmatch(line)
        if sm:
            if stop_rule is not None:
                raise ValueError("duplicate stop rule in artifact")
            stop_rule = sm.group(1).upper()
            metadata_footer_seen = True
            if table_separated:
                table_closed = True
            continue
        cm = _COVERED_RE.match(line)
        if cm:
            if covered_text is not None:
                raise ValueError("duplicate COVERED line in artifact")
            val = cm.group(1).strip()
            if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:\s*,\s*[A-Za-z0-9_.-]+)*\.?", val):
                raise ValueError("malformed COVERED line in artifact")
            if re.search(sev_pat, val, re.IGNORECASE):
                raise ValueError("artifact metadata line contains forbidden severity")
            covered_text = val
            metadata_footer_seen = True
            if table_separated:
                table_closed = True
            continue
        ncm = _NOT_COVERED_RE.match(line)
        if ncm:
            if not_covered_seen:
                raise ValueError("duplicate NOT COVERED line in artifact")
            if re.search(sev_pat, line, re.IGNORECASE):
                raise ValueError("artifact metadata line contains forbidden severity")
            not_covered_seen = True
            metadata_footer_seen = True
            if table_separated:
                table_closed = True
            val = ncm.group(1).strip().rstrip(".").lower()
            if val and val not in ("none", "n/a", "empty", "[]"):
                raise ValueError("incomplete coverage in artifact")
            continue
        if "|" in line:
            if metadata_footer_seen or clean_summary_seen:
                raise ValueError(
                    "unexpected table after summary, coverage, or stop rule"
                )
            if _TABLE_SEP_RE.fullmatch(line):
                sep_cells = [c.strip() for c in line.strip("|").split("|")]
                if (
                    table_header_cols is None
                    or table_separated
                    or len(sep_cells) != table_header_cols
                ):
                    raise ValueError("malformed findings table separator")
                table_separated = True
                continue
            cells = [c.strip().lower() for c in line.strip("|").split("|")]
            next_line = norm_lines[idx + 1] if idx + 1 < len(norm_lines) else ""
            if (
                table_header_cols is None
                and _TABLE_SEP_RE.fullmatch(next_line)
                and sum(c in ("severity", "sev") for c in cells) == 1
                and all(cells)
                and len(set(cells)) == len(cells)
                and not any(
                    re.search(
                        r"\b(?:critical|high|medium|low|info|informational|open|unresolved)\b",
                        c,
                    )
                    for c in cells
                )
            ):
                table_header_cols = len(cells)
                continue
            if (
                not table_separated
                or table_closed
                or empty_sentinel_seen
                or len(cells) != table_header_cols
            ):
                raise ValueError("unexpected or malformed findings table row")
            if _is_empty_placeholder_row(cells):
                if table_rows > 0:
                    raise ValueError("empty-table placeholder row after finding row")
                empty_sentinel_seen = True
                table_closed = True
                continue
            if expected_stop_rule == "S1":
                raise ValueError("S1 artifact cannot contain findings table rows")
            if any(re.search(sev_pat, c) for c in cells):
                raise ValueError("artifact contains finding row violating stop rule")
            table_rows += 1
            continue
        if (
            table_separated
            and table_rows == 0
            and not empty_sentinel_seen
            and not metadata_footer_seen
            and _EMPTY_TABLE_SENTINEL_RE.fullmatch(line)
        ):
            empty_sentinel_seen = True
            table_closed = True
            continue
        if (
            expected_stop_rule == "S1"
            and not table_separated
            and table_header_cols is None
            and not clean_summary_seen
            and not metadata_footer_seen
            and _STANDALONE_NO_FINDINGS_RE.fullmatch(line)
        ):
            clean_summary_seen = True
            continue
        raise ValueError(
            "artifact permits only structural metadata, findings table, and exact empty-table sentinel"
        )
    if not table_separated and not clean_summary_seen:
        raise ValueError("artifact missing findings table or zero-finding summary")
    if bound_commit is None or bound_tree is None:
        raise ValueError("missing commit or tree binding in artifact")
    if stop_rule is None or stop_rule != expected_stop_rule:
        raise ValueError("artifact stop rule missing or mismatched")
    if not covered_text:
        raise ValueError("missing COVERED line in artifact")
    if not not_covered_seen:
        raise ValueError("missing NOT COVERED line in artifact")
    tokens = {t.strip().rstrip(".") for t in covered_text.split(",") if t.strip()}
    for req in required_classes:
        if req not in tokens:
            raise ValueError("artifact missing required coverage class")
    if required_frameworks is not None:
        verdict = frameworks.validate_framework_coverage(
            data.decode("utf-8"),
            required_frameworks,
            approved_waivers=approved_waivers,
        )
        if not verdict.ok:
            raise ValueError(f"framework coverage failed: {verdict.errors[0]}")
    elif has_frameworks:
        verdict = frameworks.validate_framework_coverage(
            data.decode("utf-8"),
            ("CIA",),
            approved_waivers=approved_waivers,
        )
        if not verdict.ok:
            raise ValueError(f"framework coverage failed: {verdict.errors[0]}")


def strict_object(data: bytes) -> dict:
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate field")
        return obj

    def finite(token):
        value = float(token)
        if not math.isfinite(value):
            raise ValueError("invalid number")
        return value

    value = json.loads(
        data.decode("utf8"),
        object_pairs_hook=unique,
        parse_constant=finite,
        parse_float=finite,
    )
    if not isinstance(value, dict):
        raise TypeError("expected a JSON object")
    return value


_FIELDS = {
    "commit_sha",
    "tree_sha",
    "base_ref",
    "base_sha",
    "run_id",
    "review_class",
    "stop_rule",
    "open_critical",
    "open_high",
    "covered_classes",
    "artifact_sha256",
    "artifact_path",
    "timestamp",
}


def _check(row, commit, tree, base, base_sha, required, age, review_class):
    if (
        not _SHA_RE.fullmatch(commit)
        or not _SHA_RE.fullmatch(tree)
        or not _SHA_RE.fullmatch(base_sha)
        or row["commit_sha"] != commit
        or row["tree_sha"] != tree
        or row["base_ref"] != checked_base(base)
        or row["base_sha"] != base_sha
    ):
        raise ValueError("review commit, tree, base or base_sha mismatch")
    if (
        not isinstance(row["run_id"], str)
        or not row["run_id"].strip()
        or not review_class.strip()
        or row["review_class"] != review_class
        or row["stop_rule"] not in ("S1", "S2")
    ):
        raise ValueError("invalid review run or stop rule")
    for key in ("open_critical", "open_high"):
        if type(row[key]) is not int or row[key] != 0:
            raise ValueError("unresolved findings")
    if row["stop_rule"] == "S1":
        for key in ("open_medium", "open_low", "open_info", "open_informational"):
            if key in row and (type(row[key]) is not int or row[key] != 0):
                raise ValueError("S1 requires zero open findings of any severity")
    covered = row["covered_classes"]
    if (
        not isinstance(covered, list)
        or not covered
        or not all(isinstance(c, str) and c.strip() for c in covered)
        or isinstance(required, str)
        or not set(required) <= set(covered)
    ):
        raise ValueError("missing review coverage")
    stamp = row["timestamp"]
    now = time.time()
    if (
        type(age) is not int
        or age <= 0
        or type(stamp) not in (int, float)
        or not now - age <= stamp <= now + 60
    ):
        raise ValueError("expired or invalid review time")
    if (
        not isinstance(row["artifact_path"], str)
        or not Path(row["artifact_path"]).is_absolute()
    ):
        raise ValueError("expected absolute output path")
    if not re.fullmatch("[0-9a-f]{64}", row["artifact_sha256"]):
        raise ValueError("invalid digest")


def receipt_for_run(
    ledger_path: Path,
    run_id: str,
    expected_commit: str,
    expected_tree: str,
    expected_base: str,
    expected_base_sha: str,
    *,
    required_classes: Sequence[str] = ("security",),
    max_age_s: int = 86400,
    review_class: str = "security",
    broker: bool | None = None,
    required_frameworks: Sequence[str] | None = None,
    approved_waivers: Collection[str] | None = None,
) -> dict:
    found = None
    for line in read_safe(ledger_path, 4 * MIB, broker=broker).splitlines():
        row = strict_object(line)
        if row.get("event") == "finished" and row.get("run_id") == run_id:
            if found is not None or type(row["exit"]) is not int or row["exit"] != 0:
                raise ValueError("failed or duplicate run")
            found = row
    if found is None:
        raise ValueError("no finished run")
    _check(
        found,
        expected_commit,
        expected_tree,
        expected_base,
        expected_base_sha,
        required_classes,
        max_age_s,
        review_class,
    )
    output = read_safe(Path(found["artifact_path"]), 4 * MIB, broker=broker)
    if hashlib.sha256(output).hexdigest() != found["artifact_sha256"]:
        raise ValueError("output changed")
    validate_review_artifact(
        output,
        expected_commit=expected_commit,
        expected_tree=expected_tree,
        expected_stop_rule=found["stop_rule"],
        required_classes=required_classes,
        required_frameworks=required_frameworks,
        approved_waivers=approved_waivers,
    )
    receipt = {"schema": 1, **{k: found[k] for k in _FIELDS}}
    if required_frameworks is not None:
        receipt["required_frameworks"] = list(required_frameworks)
    return receipt


def verify_review_receipt(
    receipt_path: Path,
    ledger_path: Path,
    expected_commit: str,
    expected_tree: str,
    expected_base: str,
    expected_base_sha: str,
    *,
    required_classes: Sequence[str] = ("security",),
    max_age_s: int = 86400,
    review_class: str = "security",
    broker: bool | None = None,
    required_frameworks: Sequence[str] | None = None,
    approved_waivers: Collection[str] | None = None,
) -> ReceiptVerdict:
    try:
        receipt = strict_object(read_safe(receipt_path, MIB // 4, broker=broker))
        effective_frameworks = required_frameworks
        if effective_frameworks is None and "required_frameworks" in receipt:
            raw_fw = receipt["required_frameworks"]
            if (
                not isinstance(raw_fw, list)
                or not raw_fw
                or any(not isinstance(item, str) for item in raw_fw)
            ):
                raise ValueError("invalid receipt required_frameworks")
            # Validate canonical framework list (including mandatory CIA) and bind Stage-2 check.
            frameworks._names(raw_fw)
            effective_frameworks = tuple(raw_fw)
        expected_keys = _FIELDS | {"schema"}
        if effective_frameworks is not None:
            expected_keys = expected_keys | {"required_frameworks"}
        if (
            type(receipt["schema"]) is not int
            or receipt["schema"] != 1
            or set(receipt) != expected_keys
        ):
            raise ValueError("invalid receipt schema")
        if effective_frameworks is not None and receipt["required_frameworks"] != list(
            effective_frameworks
        ):
            raise ValueError("receipt required_frameworks mismatch")
        _check(
            receipt,
            expected_commit,
            expected_tree,
            expected_base,
            expected_base_sha,
            required_classes,
            max_age_s,
            review_class,
        )
        expected = receipt_for_run(
            ledger_path,
            receipt["run_id"],
            expected_commit,
            expected_tree,
            expected_base,
            expected_base_sha,
            required_classes=required_classes,
            max_age_s=max_age_s,
            review_class=review_class,
            broker=broker,
            required_frameworks=effective_frameworks,
            approved_waivers=approved_waivers,
        )
        if receipt != expected:
            raise ValueError("receipt differs from ledger")
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        return ReceiptVerdict(
            False,
            "Check evidence permissions and record a passing review for this commit, tree and base.",
        )
    return ReceiptVerdict(True, "Review verified.")


def render_hook_config(
    client: str,
    *,
    scripts_dir: Path,
    ledger: Path,
    receipts_dir: Path,
    base: str = "main",
    wrapper_config: Path | None = None,
    session_start: Sequence[Sequence[str]] = (),
    stop: Sequence[Sequence[str]] = (),
    extra_args: Sequence[str] = (),
    broker: bool = True,
    denial_breaker_dir: Path | None = None,
    denial_breaker_mode: str | None = None,
    approval_broker_socket: Path | None = None,
    approval_broker_policy: Path | None = None,
) -> dict:
    """Render a read-only broker hook by default. Use broker=False for local recording."""
    if client not in ("claude", "antigravity", "codex") or (
        client == "claude" and not wrapper_config
    ):
        raise ValueError(
            "choose a supported client and supply a Claude profile for Claude"
        )
    if denial_breaker_mode is not None and denial_breaker_mode not in (
        "report",
        "enforce",
    ):
        raise ValueError("denial_breaker_mode must be 'report' or 'enforce'")
    if approval_broker_socket is not None and approval_broker_policy is not None:
        raise ValueError(
            "specify either approval_broker_socket or approval_broker_policy, not both"
        )
    optional_paths = [
        p
        for p in (
            wrapper_config,
            denial_breaker_dir,
            approval_broker_socket,
            approval_broker_policy,
        )
        if p is not None
    ]
    if not all(
        Path(p).is_absolute()
        for p in (scripts_dir, ledger, receipts_dir, *optional_paths)
    ):
        raise ValueError("use absolute hook paths")
    python = ["/usr/bin/python3", "-I"]
    prefix = [
        *python,
        str(scripts_dir / "failclosed_run.py"),
        "--client",
        client,
        "--deny-protocol",
        "stderr" if client == "codex" else client + "_json",
    ]
    if wrapper_config:
        prefix.extend(["--config", str(wrapper_config)])
    runner = [
        *python,
        str(scripts_dir / "review_gate_run.py"),
        "--hook",
        "--client",
        client,
        "--ledger",
        str(ledger),
        "--receipts-dir",
        str(receipts_dir),
        "--base",
        checked_base(base),
        *(["--broker"] if broker else []),
        *(
            ["--denial-breaker-dir", str(denial_breaker_dir)]
            if denial_breaker_dir is not None
            else []
        ),
        *(
            ["--denial-breaker-mode", denial_breaker_mode]
            if denial_breaker_mode is not None
            else []
        ),
        *(
            ["--approval-broker-socket", str(approval_broker_socket)]
            if approval_broker_socket is not None
            else []
        ),
        *(
            ["--approval-broker-policy", str(approval_broker_policy)]
            if approval_broker_policy is not None
            else []
        ),
        *extra_args,
    ]
    hooks = {}
    for event, chain in (
        ("SessionStart", session_start),
        ("PreToolUse", [runner]),
        ("Stop", stop),
    ):
        group = {
            "hooks": [
                {
                    "type": "command",
                    "command": shlex.join([*prefix, "--timeout", "25", "--", *argv]),
                    "timeout": 35,
                }
                for argv in chain
            ]
        }
        if event == "PreToolUse":
            group["matcher"] = "run_command" if client == "antigravity" else "Bash"
        hooks[event] = [group] if chain else []
    return {"hooks": hooks}
