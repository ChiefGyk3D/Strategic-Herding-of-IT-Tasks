"""Review threads of a pull request: validate a dispositions file and print the exact `gh api` request plan.

    shit threads [--config PATH] [--policy PATH] list OWNER/NAME PR
    shit threads [--config PATH] [--policy PATH] status OWNER/NAME PR
    shit threads [--config PATH] [--policy PATH] apply OWNER/NAME PR DISPOSITIONS.json

This module never starts a process, opens a socket or reads the environment (docs/hostile-fixtures.md, H-29d).
It checks its inputs and prints one JSON document, the request plan, as data. Running the plan is the user's own
step, done by `scripts/threads_run.py`, which sits outside this package for that reason (docs/threads.md).

`list` prints the plan for reading the unresolved threads with full comment transcripts (never truncated to an
unread snippet) and a 12-hex SHA-256 `comment_digest` over each thread's ordered comments. `status` prints a
lightweight merge-gate status plan that queries only thread id, `isResolved`, and `isOutdated` without pulling
comment bodies. `apply` reads a strict JSON list of dispositions enforcing the read-first digest and configurable
severity triage policy (`critical`, `high`, `medium`, `low`), and prints the request plan to carry them out: the
thread read, an optional PR-commits read (when any disposition names `fix_commit`), every reply (one REST POST
each), then every resolve (one GraphQL `resolveReviewThread` mutation each), in the order of the file. `skip`
rows write nothing, are still verified against the live thread digest and severity floor by the launcher, and
produce no write request. The plan holds no token.

The helpers below (answer parsing, transcript digests, O(n) severity detection, policy validation, plan validation,
request arguments, list and status formatting) are what the launcher uses, so the checks live in one tested place.
Exit codes are the shared table in docs/exit-codes.md: 2 usage; 3 the dispositions file, the configuration, the
policy or a plan is rejected; 5 a path violates confinement; 7 input over a limit; 8 GitHub did not answer as
required; 9 a file, the configuration, the policy or a named thread was not found; 11 the launcher could not
start `gh`.
"""

import hashlib
import hmac
import json
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from . import _cli, config, records
from ._text import _BAD_CATEGORIES, check_text, read_bounded
from .errors import PRECONDITION, REJECTED, USAGE, ShitError

PAGE = 50
MAX_PAGES = 20  # 1000 threads; more is refused, not silently cut
COMMENTS_PAGE = 100
COMMITS_PAGE = 100
MAX_COMMIT_PAGES = 20  # 2000 commits; more is refused, not silently cut
MAX_BODY = 2000
MAX_RATIONALE = 1000
MAX_RATIONALE_CAP = 4000
MIN_RATIONALE = 12
MIN_RATIONALE_ALNUM = 6
MAX_ITEMS = 200
FILE_LIMIT = 262_144
FILE_DEPTH = 4
POLICY_LIMIT = 16_384
POLICY_DEPTH = 4
PLAN_LIMIT = 1_048_576
PLAN_DEPTH = 6
ANSWER_LIMIT = 4_194_304
ANSWER_DEPTH = 12
PLAN_SCHEMA_VERSION = 2
DIGEST_LEN = 12
ACTIONS = ("reply", "reply_resolve", "skip")
KINDS = ("list", "apply", "status")
SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
RESOLUTIONS = ("fix", "wontfix", "ignore", "defer", "escalate", "note")
ALLOWED_KEYS = frozenset(
    {
        "comment_id",
        "comment_digest",
        "severity",
        "action",
        "resolution",
        "body",
        "fix_commit",
        "rationale",
        "owner_approved",
    }
)
SKIP_FORBIDDEN_KEYS = frozenset(
    {"body", "resolution", "fix_commit", "rationale", "owner_approved"}
)
POLICY_KEYS = frozenset(
    {
        "min_rationale_chars",
        "min_rationale_alnum",
        "max_rationale_chars",
        "require_fix_commit_severities",
        "medium_non_fix_resolutions",
        "low_non_fix_resolutions",
        "owner_approval_resolve_severities",
        "record_note_severities",
    }
)
_MANDATORY_FIX_COMMIT_SEVS = frozenset({"critical", "high"})
_MEDIUM_ALLOWED_NON_FIX = frozenset({"escalate", "defer", "wontfix"})
_LOW_ALLOWED_NON_FIX = frozenset({"note", "wontfix", "defer", "escalate"})
_OWNER_APPROVAL_ALLOWED_SEVS = frozenset({"medium", "low"})
_RECORD_NOTE_ALLOWED_SEVS = frozenset({"low", "medium"})

_SLUG = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_THREAD_ID = re.compile(r"[A-Za-z0-9_=-]{1,200}")
_CURSOR = re.compile(r"[A-Za-z0-9_=+/-]{1,500}")
DIGEST_RE = re.compile(r"[0-9a-f]{12}")
COMMIT_SHA_RE = re.compile(r"[0-9a-f]{7,40}")
COMMIT_OID_RE = re.compile(r"[0-9a-f]{40}")

# Explicit structured severity markers in review comments; possessive quantifiers keep matching strictly O(n).
_SEV_LABEL_RE = re.compile(
    r"(?im)(?:^|[\s(\[*_])severity[*_`]*+[ \t]*+[:=][ \t*_`\[]*+(?P<sev>critical|high|medium|low)\b"
)
_SEV_BRACKET_RE = re.compile(
    r"(?i)\[[ \t]*+(?P<sev>critical|high|medium|low)(?:[ \t]*+(?:\||:|/|severity\b)[^\]\n]*+)?[ \t]*+\]"
)
_SEV_BRACKET_INNER_RE = re.compile(
    r"(?i)\[[ \t]*+(?P<sev>critical|high|medium|low)(?:[ \t]*+(?:\||:|/|severity\b)[^\[\]\n]*+)?[ \t]*+\]"
)
_SEV_BOLD_RE = re.compile(
    r"(?im)(?:^|[ \t(>])(\*\*|__|\*)(?P<sev>critical|high|medium|low)"
    r"(?:[ \t]++severity)?[ \t]*+[:\-]?\1(?:[ \t]*+[:\-]|$|[ \t\r\n])"
)

# Non-Cf invisible/filler/variation-selector codepoints that could pad rationale length without visible text.
_EXTRA_IGNORABLE = frozenset(
    {
        0x034F,  # COMBINING GRAPHEME JOINER
        0x115F,  # HANGUL CHOSEONG FILLER
        0x1160,  # HANGUL JUNGSEONG FILLER
        0x17B4,  # KHMER VOWEL INHERENT AQ
        0x17B5,  # KHMER VOWEL INHERENT AA
        0x180B,
        0x180C,
        0x180D,
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
        0x180F,
        0x2800,  # BRAILLE PATTERN BLANK
        0x3164,  # HANGUL FILLER
        0xFFA0,  # HALFWIDTH HANGUL FILLER
    }
)
_ASCII_CONTROL_DELETE = {
    code: None
    for code in range(128)
    if code not in (9, 10, 13) and (code < 32 or code == 127)
}

QUERY = (
    "query($owner:String!,$name:String!,$number:Int!,$cursor:String){repository(owner:$owner,name:$name)"
    "{pullRequest(number:$number){reviewThreads(first:50,after:$cursor){pageInfo{hasNextPage endCursor}"
    "nodes{id isResolved isOutdated path line comments(first:100){pageInfo{hasNextPage}"
    "nodes{databaseId author{login} body}}}}}}}"
)
STATUS_QUERY = (
    "query($owner:String!,$name:String!,$number:Int!,$cursor:String){repository(owner:$owner,name:$name)"
    "{pullRequest(number:$number){reviewThreads(first:50,after:$cursor){pageInfo{hasNextPage endCursor}"
    "nodes{id isResolved isOutdated}}}}}"
)
COMMITS_QUERY = (
    "query($owner:String!,$name:String!,$number:Int!,$cursor:String){repository(owner:$owner,name:$name)"
    "{pullRequest(number:$number){commits(first:100,after:$cursor){pageInfo{hasNextPage endCursor}"
    "nodes{commit{oid}}}}}}"
)
MUTATION = (
    "mutation($id:ID!){resolveReviewThread(input:{threadId:$id}){thread{isResolved}}}"
)


@dataclass(frozen=True)
class ThreadComment:
    comment_id: int
    author: str
    body: str


@dataclass(frozen=True)
class Disposition:
    comment_id: int
    comment_digest: str
    severity: str
    action: str
    resolution: str = ""
    body: str = ""
    fix_commit: str = ""
    rationale: str = ""
    owner_approved: bool = False


@dataclass(frozen=True)
class SeverityPolicy:
    """Configurable review-thread severity triage policy.

    Custom policies may tighten requirements (for example requiring `fix_commit` on medium fixes, narrowing
    non-fix resolutions, raising minimum rationale length, or requiring owner approval for low resolves),
    but can never weaken the core fail-closed floor: `critical` and `high` cannot be dismissed or resolved
    without `fix` + verified `fix_commit`, `ignore` is always refused, and `medium` non-fix resolves always
    require `owner_approved: true`.
    """

    min_rationale_chars: int = MIN_RATIONALE
    min_rationale_alnum: int = MIN_RATIONALE_ALNUM
    max_rationale_chars: int = MAX_RATIONALE
    require_fix_commit_severities: frozenset = _MANDATORY_FIX_COMMIT_SEVS
    medium_non_fix_resolutions: frozenset = _MEDIUM_ALLOWED_NON_FIX
    low_non_fix_resolutions: frozenset = _LOW_ALLOWED_NON_FIX
    owner_approval_resolve_severities: frozenset = frozenset({"medium"})
    record_note_severities: frozenset = frozenset({"low"})


DEFAULT_POLICY = SeverityPolicy()


def closed():
    """GitHub did not answer as required: the fixed `failed closed` code."""
    return _cli.CodedError(_cli.HOOK_FAILED_CLOSED)


def _rejected():
    return ShitError(REJECTED)


def valid_repo(repo):
    return bool(_SLUG.fullmatch(repo)) and ".." not in repo and not repo.startswith(".")


def flat(text, limit=None):
    """One line: every whitespace run is one space, optionally cut to `limit`, hostile chars written as escapes."""
    spaced = " ".join("".join(" " if c.isspace() else c for c in text).split())
    if limit is not None:
        spaced = spaced[:limit]
    out = []
    for ch in spaced:
        if unicodedata.category(ch) in _BAD_CATEGORIES:
            out.append(
                f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}"
            )
        else:
            out.append(ch)
    return "".join(out)


# -- thread transcript digests and O(n) severity floor detection ----------------------------------


def _as_comment(item):
    if isinstance(item, ThreadComment):
        return item
    if isinstance(item, dict):
        return ThreadComment(item["comment_id"], item.get("author", ""), item["body"])
    raise TypeError("comment")


def thread_digest(comments):
    """Short 12-hex SHA-256 digest over the ordered, length-prefixed transcript of every comment in a thread."""
    hasher = hashlib.sha256()
    for raw in comments:
        item = _as_comment(raw)
        body_bytes = item.body.encode("utf-8")
        hasher.update(f"{item.comment_id}:{len(body_bytes)}:".encode("ascii"))
        hasher.update(body_bytes)
        hasher.update(b"\n")
    return hasher.hexdigest()[:DIGEST_LEN]


def comment_digest(body, *, comment_id=1):
    """Convenience digest for a single-comment thread with `comment_id` and `body`."""
    return thread_digest((ThreadComment(comment_id, "", body),))


def _is_invisible_or_control(char):
    code = ord(char)
    if char in (" ", "\t", "\n", "\r"):
        return False
    cat = unicodedata.category(char)
    if cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
        return True
    return (
        code in _EXTRA_IGNORABLE
        or 0xFE00 <= code <= 0xFE0F
        or 0xE0100 <= code <= 0xE01EF
    )


def _strip_invisible_for_markers(text):
    if text.isascii():
        return text.translate(_ASCII_CONTROL_DELETE)
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in normalized if not _is_invisible_or_control(ch))


def _leading_line_severity(line):
    """Detect a line-leading severity prefix (`High: ...`, `- **Critical:** ...`, `### Medium - ...`) in O(n)."""
    s = line.lstrip(" \t")
    if not s:
        return None
    if s[0] in "-*+>" and len(s) > 1 and s[1] in " \t":
        s = s[1:].lstrip(" \t")
    elif s[0] == "#":
        hashes = len(s) - len(s.lstrip("#"))
        if 1 <= hashes <= 6 and len(s) > hashes and s[hashes] in " \t":
            s = s[hashes:].lstrip(" \t")
    else:
        digits = 0
        while digits < len(s) and s[digits].isdigit():
            digits += 1
        if (
            digits > 0
            and digits + 1 < len(s)
            and s[digits] in ".)"
            and s[digits + 1] in " \t"
        ):
            s = s[digits + 1 :].lstrip(" \t")
    lead_emph = 0
    while lead_emph < 2 and lead_emph < len(s) and s[lead_emph] in "*_":
        lead_emph += 1
    s = s[lead_emph:]
    low = s.lower()
    matched = ""
    for sev in ("critical", "high", "medium"):
        if low.startswith(sev):
            matched = sev
            break
    if not matched:
        return None
    rest = s[len(matched) :]
    if rest and (rest[0].isalnum() or rest[0] == "_"):
        return None
    rest_stripped = rest.lstrip(" \t")
    if len(rest_stripped) < len(rest) and rest_stripped.lower().startswith("severity"):
        after_word = rest_stripped[8:]
        if not after_word or not (after_word[0].isalnum() or after_word[0] == "_"):
            rest = after_word
    rest_no_ws = rest.lstrip(" \t")
    had_space_before = len(rest_no_ws) < len(rest)
    emph_after = 0
    while (
        emph_after < 2
        and emph_after < len(rest_no_ws)
        and rest_no_ws[emph_after] in "*_"
    ):
        emph_after += 1
    after_emph = rest_no_ws[emph_after:]
    after_emph_ws = after_emph.lstrip(" \t")
    had_space_before_delim = had_space_before or len(after_emph_ws) < len(after_emph)
    if after_emph_ws.startswith(":"):
        tail = after_emph_ws[1:].lstrip(" \t*_")
        return matched if tail else None
    if after_emph_ws.startswith("-") and had_space_before_delim:
        after_dash = after_emph_ws[1:]
        if after_dash and after_dash[0] in " \t" and after_dash.lstrip(" \t*_"):
            return matched
    return None


def detected_min_severity(comments):
    """Return the highest explicit severity label detected across all comments in a thread, or None."""
    best = None
    best_rank = -1
    for raw in comments:
        item = _as_comment(raw)
        clean = _strip_invisible_for_markers(item.body)
        for pattern in (_SEV_LABEL_RE, _SEV_BOLD_RE):
            for match in pattern.finditer(clean):
                sev = match.group("sev").lower()
                rank = SEVERITY_RANK[sev]
                if rank > best_rank:
                    best = sev
                    best_rank = rank
        for line in clean.splitlines():
            last_rb = line.rfind("]")
            if last_rb >= 0:
                clipped = line[: last_rb + 1]
                for pattern in (_SEV_BRACKET_RE, _SEV_BRACKET_INNER_RE):
                    for match in pattern.finditer(clipped):
                        sev = match.group("sev").lower()
                        rank = SEVERITY_RANK[sev]
                        if rank > best_rank:
                            best = sev
                            best_rank = rank
            sev = _leading_line_severity(line)
            if sev is not None and SEVERITY_RANK[sev] > best_rank:
                best = sev
                best_rank = SEVERITY_RANK[sev]
    return best


# -- configurable severity policy loading ---------------------------------------------------------


def _check_string_set(value, allowed, *, required=frozenset()):
    if not isinstance(value, list):
        raise _rejected()
    out = set()
    for item in value:
        if not isinstance(item, str) or item not in allowed or item in out:
            raise _rejected()
        out.add(item)
    if not required <= out:
        raise _rejected()
    return frozenset(out)


def parse_policy(data):
    """Validate strict JSON policy bytes into a SeverityPolicy. Refuses any attempt to weaken safety floors."""
    raw = records.parse_value(data, POLICY_LIMIT, POLICY_DEPTH)
    if not isinstance(raw, dict):
        raise _rejected()
    if not set(raw) <= POLICY_KEYS:
        raise _rejected()
    max_rat = raw.get("max_rationale_chars", DEFAULT_POLICY.max_rationale_chars)
    if (
        isinstance(max_rat, bool)
        or not isinstance(max_rat, int)
        or not MIN_RATIONALE <= max_rat <= MAX_RATIONALE_CAP
    ):
        raise _rejected()
    min_rat = raw.get("min_rationale_chars", DEFAULT_POLICY.min_rationale_chars)
    if (
        isinstance(min_rat, bool)
        or not isinstance(min_rat, int)
        or not MIN_RATIONALE <= min_rat <= max_rat
    ):
        raise _rejected()
    min_alnum = raw.get("min_rationale_alnum", DEFAULT_POLICY.min_rationale_alnum)
    if (
        isinstance(min_alnum, bool)
        or not isinstance(min_alnum, int)
        or not MIN_RATIONALE_ALNUM <= min_alnum <= min_rat
    ):
        raise _rejected()
    fix_sevs = (
        _check_string_set(
            raw["require_fix_commit_severities"],
            frozenset(SEVERITIES),
            required=_MANDATORY_FIX_COMMIT_SEVS,
        )
        if "require_fix_commit_severities" in raw
        else DEFAULT_POLICY.require_fix_commit_severities
    )
    med_res = (
        _check_string_set(raw["medium_non_fix_resolutions"], _MEDIUM_ALLOWED_NON_FIX)
        if "medium_non_fix_resolutions" in raw
        else DEFAULT_POLICY.medium_non_fix_resolutions
    )
    low_res = (
        _check_string_set(raw["low_non_fix_resolutions"], _LOW_ALLOWED_NON_FIX)
        if "low_non_fix_resolutions" in raw
        else DEFAULT_POLICY.low_non_fix_resolutions
    )
    owner_sevs = (
        _check_string_set(
            raw["owner_approval_resolve_severities"],
            _OWNER_APPROVAL_ALLOWED_SEVS,
            required=frozenset({"medium"}),
        )
        if "owner_approval_resolve_severities" in raw
        else DEFAULT_POLICY.owner_approval_resolve_severities
    )
    note_sevs = (
        _check_string_set(raw["record_note_severities"], _RECORD_NOTE_ALLOWED_SEVS)
        if "record_note_severities" in raw
        else DEFAULT_POLICY.record_note_severities
    )
    return SeverityPolicy(
        min_rationale_chars=min_rat,
        min_rationale_alnum=min_alnum,
        max_rationale_chars=max_rat,
        require_fix_commit_severities=fix_sevs,
        medium_non_fix_resolutions=med_res,
        low_non_fix_resolutions=low_res,
        owner_approval_resolve_severities=owner_sevs,
        record_note_severities=note_sevs,
    )


def load_policy(path, base):
    """Read and validate a JSON severity policy file below `base`."""
    data = read_bounded(path, POLICY_LIMIT, base)
    return parse_policy(data)


# -- reading GitHub GraphQL answers (data in, data out) -------------------------------------------


def read_answer(text):
    """Strict JSON of one `gh api` answer. Anything unreadable is the failed-closed code, a limit is 7."""
    try:
        return records.parse_value(
            text.encode("utf-8", "surrogatepass"), ANSWER_LIMIT, ANSWER_DEPTH
        )
    except ShitError as exc:
        if exc.code == REJECTED:
            raise closed() from None
        raise


def _extract_pr_block(data, field):
    """Validate GraphQL root/repository/pullRequest/`field` containers and pagination strictly fail-closed."""
    if not isinstance(data, dict):
        raise TypeError("root")
    if data.get("errors"):
        raise closed()
    root = data.get("data")
    if not isinstance(root, dict):
        raise TypeError("data")
    repo_obj = root.get("repository")
    if not isinstance(repo_obj, dict):
        raise TypeError("repository")
    pr_obj = repo_obj.get("pullRequest")
    if not isinstance(pr_obj, dict):
        raise TypeError("pullRequest")
    block = pr_obj.get(field)
    if not isinstance(block, dict):
        raise TypeError(field)
    nodes = block.get("nodes")
    if not isinstance(nodes, list):
        raise TypeError("nodes")
    page_info = block.get("pageInfo")
    if not isinstance(page_info, dict):
        raise TypeError("pageInfo")
    more = page_info.get("hasNextPage")
    if not isinstance(more, bool):
        raise TypeError("hasNextPage")
    end_cursor = page_info.get("endCursor")
    if end_cursor is not None and not isinstance(end_cursor, str):
        raise TypeError("endCursor")
    cursor = end_cursor or ""
    if more and not _CURSOR.fullmatch(cursor):
        raise ValueError("cursor")
    return nodes, more, cursor


def parse_page(data):
    """One page of the full thread query: (unresolved threads with full transcripts, has_next_page, end_cursor).

    Outdated unresolved threads are included (marked `outdated: True`, because merge gates count them). Every
    container and field is type-checked as declared and nothing is coerced; a page over PAGE threads or a
    thread with more than COMMENTS_PAGE comments fails closed instead of truncating.
    """
    found = []
    try:
        nodes, more, cursor = _extract_pr_block(data, "reviewThreads")
        if len(nodes) > PAGE:
            raise closed()
        for item in nodes:
            if not isinstance(item, dict):
                raise TypeError("thread node")
            resolved, outdated = item["isResolved"], item["isOutdated"]
            if not isinstance(resolved, bool) or not isinstance(outdated, bool):
                raise TypeError("isResolved or isOutdated")
            thread_id = item["id"]
            if not isinstance(thread_id, str) or not _THREAD_ID.fullmatch(thread_id):
                raise ValueError("thread id")
            raw_path = item["path"]
            if not isinstance(raw_path, str):
                raise TypeError("path")
            raw_line = item["line"]
            if raw_line is not None and (
                isinstance(raw_line, bool)
                or not isinstance(raw_line, int)
                or raw_line < 0
            ):
                raise ValueError("line")
            comments_block = item["comments"]
            if not isinstance(comments_block, dict):
                raise TypeError("comments")
            comments_pi = comments_block["pageInfo"]
            if not isinstance(comments_pi, dict):
                raise TypeError("comments pageInfo")
            comments_more = comments_pi["hasNextPage"]
            if not isinstance(comments_more, bool):
                raise TypeError("comments hasNextPage")
            comment_nodes = comments_block["nodes"]
            if not isinstance(comment_nodes, list):
                raise TypeError("comments nodes")
            if len(comment_nodes) > COMMENTS_PAGE:
                raise closed()
            if resolved:
                continue
            if comments_more:
                raise closed()
            if not comment_nodes:
                raise ValueError("comments nodes")
            parsed_comments = []
            seen_cids = set()
            for comment_node in comment_nodes:
                if not isinstance(comment_node, dict):
                    raise TypeError("comment node")
                comment_id = comment_node["databaseId"]
                if (
                    isinstance(comment_id, bool)
                    or not isinstance(comment_id, int)
                    or comment_id < 1
                ):
                    raise ValueError("comment id")
                if comment_id in seen_cids:
                    raise ValueError("duplicate comment id in thread")
                seen_cids.add(comment_id)
                author_obj = comment_node.get("author")
                if author_obj is not None and not isinstance(author_obj, dict):
                    raise TypeError("author")
                login = author_obj.get("login") if author_obj is not None else None
                if login is not None and not isinstance(login, str):
                    raise TypeError("author login")
                body = comment_node["body"]
                if not isinstance(body, str):
                    raise TypeError("comment body")
                body.encode("utf-8")
                parsed_comments.append(ThreadComment(comment_id, login or "?", body))
            first = parsed_comments[0]
            found.append(
                {
                    "thread_id": thread_id,
                    "comment_id": first.comment_id,
                    "path": raw_path or "?",
                    "line": str(raw_line) if raw_line is not None else "?",
                    "author": first.author,
                    "body": first.body,
                    "outdated": outdated,
                    "comments": [
                        {"comment_id": c.comment_id, "author": c.author, "body": c.body}
                        for c in parsed_comments
                    ],
                    "digest": thread_digest(parsed_comments),
                    "min_severity": detected_min_severity(parsed_comments),
                }
            )
    except _cli.CodedError:
        raise
    except (
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        ValueError,
        UnicodeEncodeError,
    ):
        raise closed() from None
    return found, more, cursor


def parse_status_page(data):
    """One page of the lightweight STATUS_QUERY: (unresolved thread IDs, has_next_page, end_cursor).

    Used by merge-gate callers without fetching comment bodies or failing on threads with >100 comments.
    """
    found = []
    try:
        nodes, more, cursor = _extract_pr_block(data, "reviewThreads")
        if len(nodes) > PAGE:
            raise closed()
        for item in nodes:
            if not isinstance(item, dict):
                raise TypeError("thread node")
            resolved, outdated = item["isResolved"], item["isOutdated"]
            if not isinstance(resolved, bool) or not isinstance(outdated, bool):
                raise TypeError("isResolved or isOutdated")
            thread_id = item["id"]
            if not isinstance(thread_id, str) or not _THREAD_ID.fullmatch(thread_id):
                raise ValueError("thread id")
            if resolved:
                continue
            found.append(thread_id)
    except _cli.CodedError:
        raise
    except (KeyError, TypeError, IndexError, AttributeError, ValueError):
        raise closed() from None
    return found, more, cursor


def parse_commits_page(data):
    """One page of COMMITS_QUERY: (lowercase 40-char commit OIDs, has_next_page, end_cursor)."""
    oids = []
    try:
        nodes, more, cursor = _extract_pr_block(data, "commits")
        if len(nodes) > COMMITS_PAGE:
            raise closed()
        for item in nodes:
            if not isinstance(item, dict):
                raise TypeError("commit node")
            commit_obj = item.get("commit")
            if not isinstance(commit_obj, dict):
                raise TypeError("commit")
            oid = commit_obj.get("oid")
            if not isinstance(oid, str) or not COMMIT_OID_RE.fullmatch(oid.lower()):
                raise ValueError("oid")
            oids.append(oid.lower())
    except _cli.CodedError:
        raise
    except (KeyError, TypeError, IndexError, AttributeError, ValueError):
        raise closed() from None
    return oids, more, cursor


def check_targets(threads, comment_ids):
    """Every comment id must be an unresolved thread of the pull request (exit 9 otherwise)."""
    known = {t["comment_id"] for t in threads}
    for cid in comment_ids:
        if cid not in known:
            raise ShitError(PRECONDITION)


def check_dispositions(threads, dispositions):
    """Verify live target existence (exit 9), full-transcript digest match (exit 3), and severity floor (exit 3)."""
    known = {t["comment_id"]: t for t in threads}
    check_targets(threads, [d["comment_id"] for d in dispositions])
    for item in dispositions:
        thread = known[item["comment_id"]]
        if not hmac.compare_digest(item["comment_digest"], thread["digest"]):
            raise _rejected()
        floor = thread.get("min_severity")
        if floor is not None and SEVERITY_RANK[item["severity"]] < SEVERITY_RANK[floor]:
            raise _rejected()


def check_fix_commits(dispositions, pr_commits):
    """Every non-empty `fix_commit` must uniquely match an actual commit OID on the pull request (exit 3)."""
    for item in dispositions:
        fix_commit = item.get("fix_commit", "")
        if not fix_commit:
            continue
        matches = {oid for oid in pr_commits if oid.startswith(fix_commit)}
        if len(matches) != 1:
            raise _rejected()


def check_unique(found):
    """A read that names one comment id or one thread id twice is ambiguous: refused before any write (exit 8)."""
    comments = [t["comment_id"] for t in found]
    ids = [t["thread_id"] for t in found]
    if len(set(comments)) != len(comments) or len(set(ids)) != len(ids):
        raise closed()


def check_unique_ids(thread_ids):
    """A status read that names one thread id twice is ambiguous: refused (exit 8)."""
    if len(set(thread_ids)) != len(thread_ids):
        raise closed()


def should_note(disposition, policy=None):
    """True when a completed disposition should emit a post-write `noted` audit line."""
    active = DEFAULT_POLICY if policy is None else policy
    return (
        disposition.get("action") != "skip"
        and disposition.get("resolution") != "fix"
        and disposition.get("severity") in active.record_note_severities
    )


def format_list(threads, repo, number):
    """Format unresolved threads with full comment transcripts (never truncated) and 12-hex digests."""
    if not threads:
        return [f"no unresolved threads on {repo}#{number}"]
    by_file = {}
    for t in threads:
        by_file.setdefault(t["path"], []).append(t)
    lines = []
    for path in sorted(by_file):
        lines.append(
            "file: " + flat(path, 300)
        )  # a fixed prefix: a path can never start a `::` workflow command
        for t in by_file[path]:
            mark = "[outdated] " if t.get("outdated") else ""
            where = f"{flat(t['path'], 100)}:{flat(t['line'], 10)}"
            comments = t.get("comments") or [
                {
                    "comment_id": t["comment_id"],
                    "author": t["author"],
                    "body": t["body"],
                }
            ]
            digest = t.get("digest") or thread_digest(comments)
            first = comments[0]
            lines.append(
                f"  {t['comment_id']} {where} {mark}[digest:{digest}] "
                f"{flat(first['author'], 60)}: {flat(first['body'])}"
            )
            for reply in comments[1:]:
                lines.append(
                    f"    reply {reply['comment_id']} {flat(reply['author'], 60)}: {flat(reply['body'])}"
                )
    lines.append(f"{len(threads)} unresolved thread(s) on {repo}#{number}")
    return lines


def format_status(thread_ids, repo, number):
    """Format lightweight unresolved thread status output for merge-gate callers."""
    if not thread_ids:
        return [f"no unresolved threads on {repo}#{number}"]
    lines = [f"  {tid}" for tid in thread_ids]
    lines.append(f"{len(thread_ids)} unresolved thread(s) on {repo}#{number}")
    return lines


# -- the dispositions file and severity triage policy ---------------------------------------------


def _check_body(value, max_len=MAX_BODY):
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise _rejected()
    try:
        check_text(
            value
        )  # NUL, other control, bidi and zero-width characters; \n is allowed
        value.encode("utf-8")
    except (ValueError, UnicodeEncodeError):
        raise _rejected() from None
    return value


def _check_rationale(value, policy):
    text = _check_body(value, max_len=policy.max_rationale_chars)
    if any(_is_invisible_or_control(ch) for ch in text):
        raise _rejected()
    visible = " ".join(text.split())
    base_visible = "".join(
        ch for ch in visible if not unicodedata.category(ch).startswith("M")
    )
    if (
        len(base_visible) < policy.min_rationale_chars
        or sum(c.isalnum() for c in base_visible) < policy.min_rationale_alnum
    ):
        raise _rejected()
    return text


def _check_commit(value):
    if (
        not isinstance(value, str)
        or not COMMIT_SHA_RE.fullmatch(value)
        or len(set(value)) < 2
    ):
        raise _rejected()
    return value


def _validate_policy(
    severity, action, resolution, fix_commit, rationale, owner_approved, policy
):
    """Enforce the severity triage policy fail-closed before any plan or write."""
    if fix_commit and resolution != "fix":
        raise _rejected()
    if resolution == "ignore":
        raise _rejected()
    if severity in ("critical", "high"):
        if owner_approved:
            raise _rejected()
        if action == "reply_resolve":
            if resolution != "fix" or not fix_commit:
                raise _rejected()
            return
        # action == "reply" (keeps thread open)
        if resolution == "fix":
            if not fix_commit:
                raise _rejected()
            return
        if resolution == "escalate":
            if not rationale:
                raise _rejected()
            return
        raise _rejected()
    if severity == "medium":
        if resolution == "fix":
            if owner_approved:
                raise _rejected()
            if "medium" in policy.require_fix_commit_severities and not fix_commit:
                raise _rejected()
            return
        if resolution not in policy.medium_non_fix_resolutions:
            raise _rejected()
        if not rationale:
            raise _rejected()
        if (
            action == "reply_resolve"
            and "medium" in policy.owner_approval_resolve_severities
            and not owner_approved
        ):
            raise _rejected()
        return
    # severity == "low"
    if resolution == "fix":
        if owner_approved:
            raise _rejected()
        if "low" in policy.require_fix_commit_severities and not fix_commit:
            raise _rejected()
        return
    if resolution not in policy.low_non_fix_resolutions:
        raise _rejected()
    if not rationale:
        raise _rejected()
    if "low" in policy.owner_approval_resolve_severities:
        if action == "reply_resolve" and not owner_approved:
            raise _rejected()
    elif owner_approved:
        raise _rejected()


def _check_rows(rows, *, policy=None):
    """Validate a list of dispositions (already parsed) and return [Disposition, ...]."""
    active = DEFAULT_POLICY if policy is None else policy
    if not isinstance(rows, list) or not rows or len(rows) > MAX_ITEMS:
        raise _rejected()
    items = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise _rejected()
        keys = set(row)
        if not keys <= ALLOWED_KEYS:
            raise _rejected()
        if not {"comment_id", "comment_digest", "severity", "action"} <= keys:
            raise _rejected()
        cid = row["comment_id"]
        digest = row["comment_digest"]
        severity = row["severity"]
        action = row["action"]
        if isinstance(cid, bool) or not isinstance(cid, int) or cid < 1 or cid in seen:
            raise _rejected()
        if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
            raise _rejected()
        if not isinstance(severity, str) or severity not in SEVERITIES:
            raise _rejected()
        if not isinstance(action, str) or action not in ACTIONS:
            raise _rejected()
        seen.add(cid)
        if action == "skip":
            if keys & SKIP_FORBIDDEN_KEYS:
                raise _rejected()
            items.append(
                Disposition(
                    comment_id=cid,
                    comment_digest=digest,
                    severity=severity,
                    action=action,
                )
            )
            continue
        if "resolution" not in row or "body" not in row:
            raise _rejected()
        resolution = row["resolution"]
        if not isinstance(resolution, str) or resolution not in RESOLUTIONS:
            raise _rejected()
        body = _check_body(row["body"], max_len=MAX_BODY)
        fix_commit = _check_commit(row["fix_commit"]) if "fix_commit" in row else ""
        rationale = (
            _check_rationale(row["rationale"], active) if "rationale" in row else ""
        )
        if "owner_approved" in row:
            owner_approved_raw = row["owner_approved"]
            if not isinstance(owner_approved_raw, bool):
                raise _rejected()
            owner_approved = owner_approved_raw
        else:
            owner_approved = False
        _validate_policy(
            severity, action, resolution, fix_commit, rationale, owner_approved, active
        )
        items.append(
            Disposition(
                comment_id=cid,
                comment_digest=digest,
                severity=severity,
                action=action,
                resolution=resolution,
                body=body,
                fix_commit=fix_commit,
                rationale=rationale,
                owner_approved=owner_approved,
            )
        )
    return items


def parse_dispositions(path, base, *, policy=None):
    """Read and validate the dispositions file. Any problem is a refusal; nothing is run by this module."""
    data = read_bounded(
        path, FILE_LIMIT, base
    )  # 5 outside the base or not a regular file, 9 if missing
    return _check_rows(
        records.parse_value(data, FILE_LIMIT, FILE_DEPTH), policy=policy
    )  # 7 limit, 3 hostile


# -- the plan --------------------------------------------------------------------------------------


def _read_request(repo, number):
    owner, name = repo.split("/", 1)
    return {
        "op": "read_threads",
        "method": "POST",
        "endpoint": "graphql",
        "query": QUERY,
        "fields": {"owner": owner, "name": name, "number": number},
    }


def _status_request(repo, number):
    owner, name = repo.split("/", 1)
    return {
        "op": "read_status",
        "method": "POST",
        "endpoint": "graphql",
        "query": STATUS_QUERY,
        "fields": {"owner": owner, "name": name, "number": number},
    }


def _commits_request(repo, number):
    owner, name = repo.split("/", 1)
    return {
        "op": "read_commits",
        "method": "POST",
        "endpoint": "graphql",
        "query": COMMITS_QUERY,
        "fields": {"owner": owner, "name": name, "number": number},
    }


def _disposition_dict(item):
    entry = {
        "comment_id": item.comment_id,
        "comment_digest": item.comment_digest,
        "severity": item.severity,
        "action": item.action,
    }
    if item.action != "skip":
        entry["resolution"] = item.resolution
        if item.fix_commit:
            entry["fix_commit"] = item.fix_commit
        if item.rationale:
            entry["rationale"] = item.rationale
        if item.owner_approved:
            entry["owner_approved"] = True
    return entry


def build_plan(kind, host, repo, number, items=()):
    """The request plan as plain data: thread read, optional PR-commits read, replies, then resolves."""
    if kind == "status":
        requests = [_status_request(repo, number)]
        return {
            "schema": "threads-plan",
            "schema_version": PLAN_SCHEMA_VERSION,
            "kind": kind,
            "host": host,
            "repo": repo,
            "pr": number,
            "requests": requests,
        }
    requests = [_read_request(repo, number)]
    plan = {
        "schema": "threads-plan",
        "schema_version": PLAN_SCHEMA_VERSION,
        "kind": kind,
        "host": host,
        "repo": repo,
        "pr": number,
        "requests": requests,
    }
    if kind == "apply":
        if any(item.fix_commit for item in items):
            requests.append(_commits_request(repo, number))
        for item in items:
            if item.action != "skip":
                requests.append(
                    {
                        "op": "reply",
                        "method": "POST",
                        "comment_id": item.comment_id,
                        "fields": {"body": item.body},
                        "endpoint": f"repos/{repo}/pulls/{number}/comments/{item.comment_id}/replies",
                    }
                )
        for item in items:
            if item.action == "reply_resolve":
                requests.append(
                    {
                        "op": "resolve",
                        "method": "POST",
                        "endpoint": "graphql",
                        "query": MUTATION,
                        "comment_id": item.comment_id,
                        "fields": {},
                    }
                )
        plan["dispositions"] = [_disposition_dict(item) for item in items]
    return plan


def render_plan(plan):
    return json.dumps(plan, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _exact_equal(left, right):
    """Recursive exact-type equality so 2 == 2.0 and 1 == True never match in hand-edited plans."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return False
        return all(_exact_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _exact_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    return left == right


def parse_plan(data, trusted_host=None, *, policy=None):
    """Validate a plan read from a file. It must equal, key for key, the plan this module would have built.

    With `trusted_host` (the launcher's own host, lower case) the plan is compared with the plan built for that
    host: a null host in the file stands for the trusted host, an explicit host must equal it (case aside), and any
    other host is refused. The returned plan always carries the trusted host.

    For `apply` plans, every disposition is re-validated against `policy` (or `DEFAULT_POLICY`) so a hand-edited
    plan can never bypass digest, severity, rationale, commit, or owner-approval requirements.
    """
    plan = records.parse_value(data, PLAN_LIMIT, PLAN_DEPTH)
    try:
        if not isinstance(plan, dict):
            raise _rejected()
        kind, host, repo, number = plan["kind"], plan["host"], plan["repo"], plan["pr"]
        if kind not in KINDS or not isinstance(repo, str) or not valid_repo(repo):
            raise _rejected()
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise _rejected()
        if host is not None:
            config.check_host(host)
        if trusted_host is not None:
            if host is not None and host.lower() != trusted_host.lower():
                raise _rejected()
            host = trusted_host
        if kind in ("list", "status"):
            rebuilt = build_plan(kind, host, repo, number)
        else:
            raw_disps = plan["dispositions"]
            raw_requests = plan["requests"]
            if (
                not isinstance(raw_disps, list)
                or not raw_disps
                or not isinstance(raw_requests, list)
                or not raw_requests
            ):
                raise _rejected()
            reply_bodies = {}
            for request in raw_requests[1:]:
                if not isinstance(request, dict):
                    raise _rejected()
                op = request["op"]
                if op == "read_commits":
                    continue
                if op == "reply":
                    cid = request["comment_id"]
                    if (
                        isinstance(cid, bool)
                        or not isinstance(cid, int)
                        or cid in reply_bodies
                    ):
                        raise _rejected()
                    reply_bodies[cid] = request["fields"]["body"]
                elif op == "resolve":
                    continue
                else:
                    raise _rejected()
            rows = []
            for disp in raw_disps:
                if not isinstance(disp, dict) or "body" in disp:
                    raise _rejected()
                row = dict(disp)
                if row.get("action") != "skip":
                    cid = row.get("comment_id")
                    if (
                        isinstance(cid, bool)
                        or not isinstance(cid, int)
                        or cid not in reply_bodies
                    ):
                        raise _rejected()
                    row["body"] = reply_bodies[cid]
                rows.append(row)
            items = _check_rows(rows, policy=policy)
            rebuilt = build_plan("apply", host, repo, number, items)
    except (KeyError, TypeError, AttributeError, IndexError):
        raise _rejected() from None
    if not _exact_equal(rebuilt, {**plan, "host": host}):
        raise _rejected()
    return rebuilt


def request_args(plan, request, thread_id=None, cursor=None):
    """The `gh` arguments (without the program name) for one request of a validated plan. Data only."""
    args = ["api"]
    if plan["host"]:
        args += ["--hostname", plan["host"]]
    op = request["op"]
    if op in ("read_threads", "read_status", "read_commits"):
        query = {
            "read_threads": QUERY,
            "read_status": STATUS_QUERY,
            "read_commits": COMMITS_QUERY,
        }[op]
        fields = request["fields"]
        args += [
            "graphql",
            "-f",
            f"query={query}",
            "-f",
            f"owner={fields['owner']}",
            "-f",
            f"name={fields['name']}",
            "-F",
            f"number={fields['number']}",
        ]
        if cursor:
            args += ["-f", f"cursor={cursor}"]
    elif op == "reply":
        args += [
            "-X",
            "POST",
            request["endpoint"],
            "-f",
            f"body={request['fields']['body']}",
        ]
    elif op == "resolve":
        if not isinstance(thread_id, str) or not _THREAD_ID.fullmatch(thread_id):
            raise _rejected()
        args += ["graphql", "-f", f"query={MUTATION}", "-f", f"id={thread_id}"]
    else:
        raise _rejected()
    return args


def resolved_ok(answer):
    """A resolve counts only when the answer says isResolved is true and carries no errors."""
    try:
        thread = answer["data"]["resolveReviewThread"]["thread"]
        return thread["isResolved"] is True and not answer.get("errors")
    except (KeyError, TypeError, AttributeError):
        return False


# -- command ---------------------------------------------------------------------------------------


def make_handler(cwd):
    def handler(args):
        repo, number = args.repo, args.pr
        if not valid_repo(repo) or number < 1:
            raise ShitError(USAGE)
        base = Path(cwd) if cwd is not None else Path.cwd()
        host = None
        if args.config is not None:
            host = config.read(base / args.config, base).get("tracker", {}).get("host")
        policy = (
            load_policy(base / args.policy, base)
            if args.policy is not None
            else DEFAULT_POLICY
        )
        items = (
            parse_dispositions(base / args.file, base, policy=policy)
            if args.action == "apply"
            else ()
        )
        return _cli.OK, [
            render_plan(build_plan(args.action, host, repo, number, items))
        ]

    return handler


def register(subparsers, cwd=None):
    parser = subparsers.add_parser(
        "threads", help="print the request plan for pull request review threads"
    )
    parser.add_argument(
        "--config",
        default=None,
        help="configuration file (for the optional tracker host)",
    )
    parser.add_argument(
        "--policy",
        default=None,
        help="JSON severity triage policy file, below the working directory",
    )
    sub = parser.add_subparsers(
        dest="action", required=True, parser_class=_cli.SafeParser
    )
    for name, text in (
        (
            "list",
            "plan for reading unresolved review threads with full comment transcripts",
        ),
        ("status", "plan for lightweight merge-gate unresolved thread status"),
        ("apply", "plan for replying and resolving from a file"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("repo", help="OWNER/NAME")
        p.add_argument("pr", type=int, help="pull request number")
        if name == "apply":
            p.add_argument(
                "file", help="JSON file of dispositions, below the working directory"
            )
    parser.set_defaults(func=make_handler(cwd))
    return parser


def _build(cwd):
    parser = _cli.SafeParser(prog="shit")
    sub = parser.add_subparsers(
        dest="command", required=True, parser_class=_cli.SafeParser
    )
    register(sub, cwd)
    return parser


def main(argv=None, cwd=None):
    args = ["threads", *sys.argv[1:]] if argv is None else argv
    return _cli.run(lambda: _build(cwd), args)


if __name__ == "__main__":
    raise SystemExit(main())
