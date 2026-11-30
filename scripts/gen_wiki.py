#!/usr/bin/env python3
"""Write a flat GitHub wiki tree that mirrors docs/. The wiki is generated, never edited by hand.

    python3 scripts/gen_wiki.py --out DIR [--commit SHA] [--repo-url URL] [--docs DIR] [--sidebar FILE] [--home FILE]

Every docs/*.md becomes one wiki page named with its first letter in upper case (getting-started.md becomes
Getting-started.md); the page named by --home (default home.md) becomes Home.md. Files whose name starts with
an underscore are not pages. The sidebar source is docs/_sidebar.md (--sidebar): a Markdown list of links to
pages. Every page must be listed in it exactly once and every link in it must name a page, so a new page cannot
be forgotten and a removed one cannot linger. It is written as _Sidebar.md.

Links between pages become wiki links. A link to any other file in the repository (for example docs/design/x.md)
points at that file on GitHub at the given commit, which needs --repo-url or the GITHUB_REPOSITORY environment
variable (the GitHub Actions default); without one such a link is an error. A link to a missing file is an error.
Links inside fenced code blocks and code spans are left alone. Use fenced blocks, not indented code, for code that
contains link-like text. Output is deterministic: the same docs and commit write the same bytes.

--out must be inside the repository and either not exist, be empty, or hold exactly the files a previous run
wrote and has not been edited since (a record beside the tree, not inside it, lists them with their hashes).
Anything else makes the run refuse, so it never overwrites a directory it did not create. Nothing is published
here; the wiki workflow calls this script and the shared publish workflow does the rest.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import posixpath
import re
import stat
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
MAX_LINE = 20_000
MAX_PAGES = 500
MAX_BYTES = 2_000_000

_SCHEME = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:|//)")
_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
_PAGE_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.md$")
_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)$")
_LINK = re.compile(r"(!?)\[((?:[^\[\]\\]|\\.)*)\]\(([^()\s]*)\)")
_REFDEF = re.compile(r"^ {0,3}\[[^\]]+\]:[ \t]*(\S+)[ \t]*$", re.MULTILINE)
_ATTR = re.compile(r"\b(?:href|src|srcset|poster|action|formaction)\s*=", re.IGNORECASE)
_RECORD_HEAD = "gen_wiki-v1"
_HASH = re.compile(r"^[0-9a-f]{64}$")
_OWNED_NAME = re.compile(r"^[A-Za-z0-9._-]+\.md$")


class WikiError(Exception):
    """A problem with the docs or the arguments; the message says what to fix."""


def page_name(filename: str, home: str = "home.md") -> str:
    """The wiki page name for a docs file name."""
    if filename == home:
        return "Home"
    stem = filename.removesuffix(".md")
    return stem[:1].upper() + stem[1:]


def _mask_code(line: str) -> str:
    """Blank out code spans (a run of N backticks to the next run of exactly N) so their text is never rewritten."""
    out = list(line)
    runs = [(m.start(), m.end() - m.start()) for m in re.finditer(r"`+", line)]
    i = 0
    while i < len(runs):
        start, size = runs[i]
        close = next((j for j in range(i + 1, len(runs)) if runs[j][1] == size), None)
        if close is None:
            i += 1
            continue
        for x in range(start, runs[close][0] + size):
            out[x] = "\x00"
        i = close + 1
    return "".join(out)


class _Context:
    def __init__(self, source: str, pages: dict[str, str], root: Path, docs_rel: str, blob: str | None):
        self.source, self.pages, self.root, self.docs_rel, self.blob = source, pages, root, docs_rel, blob

    def fail(self, why: str) -> WikiError:
        return WikiError(f"{self.docs_rel}/{self.source}: {why}")

    def resolve(self, target: str, image: bool) -> str:
        if target == "":
            raise self.fail("a link with an empty target")
        if target.startswith("#") or _SCHEME.match(target):
            return target
        if "\\" in target or "&" in target or "\x00" in target:
            raise self.fail(f"link '{target}' uses an escape or entity; write the plain path")
        path, hash_, fragment = target.partition("#")
        suffix = hash_ + fragment
        joined = posixpath.normpath(posixpath.join(self.docs_rel, path))
        if joined.startswith("..") or joined in (".", self.docs_rel):
            raise self.fail(f"link '{target}' leaves the repository or points at the docs folder itself")
        name = joined[len(self.docs_rel) + 1 :] if joined.startswith(self.docs_rel + "/") else None
        if name is not None and "/" not in name:
            if name in self.pages:
                if image:
                    raise self.fail(f"image '{target}' points at a page")
                return self.pages[name] + suffix
            if name.endswith(".md") and (self.root / joined).exists():
                raise self.fail(f"link '{target}' points at {joined}, which is not a wiki page")
        full = self.root / joined
        if not full.exists():
            raise self.fail(f"link '{target}' points at {joined}, which does not exist")
        if full.is_symlink() or self.root.resolve() not in full.resolve().parents:
            raise self.fail(f"link '{target}' points at a symbolic link or outside the repository")
        if self.blob is None:
            raise self.fail(
                f"link '{target}' points at {joined}, which is not a wiki page; "
                "pass --repo-url (or set GITHUB_REPOSITORY) so it can link to the file on GitHub"
            )
        return f"{self.blob}/{quote(joined)}{'?raw=true' if image else ''}{suffix}"


def _rewrite_paragraph(text: str, ctx: _Context, first_line: int) -> str:
    """Rewrite the links of one paragraph (a run of lines with no blank line and no fence); a link may wrap lines."""
    mask = _mask_code(text)
    if _ATTR.search(mask):
        raise ctx.fail(f"line {first_line}: an HTML link attribute is not supported; use Markdown links")
    edits: list[tuple[int, int, str]] = []
    for ref in _REFDEF.finditer(mask):
        edits.append((ref.start(1), ref.end(1), ctx.resolve(text[ref.start(1) : ref.end(1)], False)))
    for m in _LINK.finditer(mask):
        edits.append((m.start(3), m.end(3), ctx.resolve(text[m.start(3) : m.end(3)], m[1] == "!")))
    if mask.count("](") != len(_LINK.findall(mask)):
        raise ctx.fail(f"line {first_line}: cannot read a link (titles and spaces in a target are not supported)")
    for start, end, new in sorted(edits, reverse=True):
        text = text[:start] + new + text[end:]
    return text


def rewrite_links(text: str, ctx: _Context) -> str:
    """Rewrite inline links, images and reference definitions outside code; refuse HTML attributes that link."""
    out: list[str] = []
    para: list[str] = []
    para_start = 1
    fence: str | None = None

    def flush() -> None:
        if para:
            out.extend(_rewrite_paragraph("\n".join(para), ctx, para_start).split("\n"))
            para.clear()

    for number, line in enumerate(text.split("\n"), 1):
        if len(line) > MAX_LINE:
            raise ctx.fail(f"line {number} is longer than {MAX_LINE} characters")
        if fence is not None:
            out.append(line)
            m = re.fullmatch(r" {0,3}(`{3,}|~{3,})[ \t]*", line)
            if m and m[1][0] == fence[0] and len(m[1]) >= len(fence):
                fence = None
            continue
        opened = _FENCE.fullmatch(line)
        if opened and not (opened[1][0] == "`" and "`" in opened[2]):
            flush()
            fence = opened[1]
            out.append(line)
        elif not line.strip():
            flush()
            out.append(line)
        else:
            if not para:
                para_start = number
            para.append(line)
    flush()
    return "\n".join(out)


def _read_regular(path: Path) -> str:
    """Read a regular UTF-8 file without following a link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as err:
        raise WikiError(f"cannot read {path}: {err.strerror or err}") from err
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise WikiError(f"{path} is not a regular file")
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise WikiError(f"{path} is larger than {MAX_BYTES} bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as err:
        raise WikiError(f"{path} is not valid UTF-8") from err


def read_docs(docs: Path) -> dict[str, str]:
    """Map each docs/*.md file name (not starting with an underscore) to its text. Symbolic links are refused."""
    if docs.is_symlink() or not docs.is_dir():
        raise WikiError(f"{docs} is not a plain directory")
    texts: dict[str, str] = {}
    for entry in sorted(docs.iterdir()):
        if entry.is_symlink():
            raise WikiError(f"{entry.name} is a symbolic link; refusing to publish through it")
        if not entry.is_file() or not entry.name.endswith(".md") or entry.name.startswith("_"):
            continue
        if not _PAGE_FILE.match(entry.name):
            raise WikiError(f"{entry.name}: a page name must match [A-Za-z0-9][A-Za-z0-9._-]*.md")
        texts[entry.name] = _read_regular(entry)
    if not texts or len(texts) > MAX_PAGES:
        raise WikiError(f"expected between 1 and {MAX_PAGES} pages in {docs}, found {len(texts)}")
    return texts


def check_sidebar(text: str, pages: dict[str, str], docs_rel: str, sidebar_name: str) -> None:
    """Every page is linked exactly once and every link names a page."""
    listed: list[str] = []
    in_fence = False
    for line in text.split("\n"):
        if _FENCE.fullmatch(line):
            in_fence = not in_fence
        if in_fence:
            continue
        for m in _LINK.finditer(_mask_code(line)):
            target = line[m.start(3) : m.end(3)].partition("#")[0]
            if _SCHEME.match(target):
                continue
            listed.append(posixpath.normpath(target))
    where = f"{docs_rel}/{sidebar_name}"
    unknown = sorted({t for t in listed if t not in pages})
    if unknown:
        raise WikiError(f"{where} links to {', '.join(unknown)}, which is not a page")
    repeated = sorted({t for t in listed if listed.count(t) > 1})
    if repeated:
        raise WikiError(f"{where} lists {', '.join(repeated)} more than once")
    missing = sorted(set(pages) - set(listed))
    if missing:
        raise WikiError(f"{where} does not list {', '.join(missing)}; add each page to the sidebar")


def _plain_name(value: str, option: str) -> str:
    """A file name inside the docs folder: no directory part, no `..`, not absolute."""
    if not _PAGE_FILE.match(value) and not re.fullmatch(r"_[A-Za-z0-9._-]*\.md", value):
        raise WikiError(f"--{option} must be a plain file name ending in .md inside the docs folder")
    return value


def confined_docs(root: Path, docs: Path | None) -> Path:
    """The docs folder as a path under `root`: relative, no `..`, and no symbolic link on the way."""
    docs = docs if docs is not None else Path("docs")
    if docs.is_absolute():
        raise WikiError("--docs must be a path relative to the repository")
    if ".." in docs.parts or not docs.parts:
        raise WikiError("--docs must not contain '..' and must name a folder")
    current = root
    for part in docs.parts:
        current = current / part
        if current.is_symlink():
            raise WikiError(f"--docs passes through a symbolic link ({part}); refusing to read through it")
    return current


def render(
    root: Path,
    docs: Path | None,
    commit: str | None,
    repo_url: str | None,
    sidebar: str = "_sidebar.md",
    home: str = "home.md",
) -> dict[str, str]:
    """Return {wiki file name: text} for every page and the sidebar."""
    if commit is not None and not _SHA.match(commit):
        raise WikiError("--commit must be the full 40 hex character commit id")
    root = root.resolve()
    docs = confined_docs(root, docs)
    sidebar, home = _plain_name(sidebar, "sidebar"), _plain_name(home, "home")
    try:
        docs_rel = docs.resolve().relative_to(root).as_posix()
    except ValueError as err:
        raise WikiError(f"{docs} must be inside the repository {root}") from err
    short = commit[:7].lower() if commit else "an unknown commit"
    blob = f"{repo_url.rstrip('/')}/blob/{commit.lower() if commit else 'main'}" if repo_url else None
    texts = read_docs(docs)
    if home not in texts:
        raise WikiError(f"{docs_rel}/{home} is missing: it becomes the wiki's Home page")
    names: dict[str, str] = {}
    for filename in texts:
        name = page_name(filename, home)
        if name.casefold() in {n.casefold() for n in names.values()}:
            raise WikiError(f"{filename} maps to the page name {name}, which another file already uses")
        names[filename] = name
    result: dict[str, str] = {}
    for filename, text in texts.items():
        body = rewrite_links(text, _Context(filename, names, root, docs_rel, blob))
        notice = f"> Generated from {docs_rel}/{filename} at {short}. Edit the repository file, not the wiki.\n\n"
        result[f"{names[filename]}.md"] = notice + body
    side_text = _read_regular(docs / sidebar)
    check_sidebar(side_text, names, docs_rel, sidebar)
    result["_Sidebar.md"] = rewrite_links(side_text, _Context(sidebar, names, root, docs_rel, blob)).rstrip("\n") + "\n"
    return result


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record_body(hashes: dict[str, str]) -> str:
    lines = [f"{name} {hashes[name]}" for name in sorted(hashes)]
    return f"{_RECORD_HEAD} {_digest(chr(10).join(lines).encode())}\n" + "".join(f"{x}\n" for x in lines)


def _read_record(path: Path) -> dict[str, str] | None:
    """What a previous run wrote, or None when there is no valid, unaltered record."""
    try:
        text = _read_regular(path)
    except WikiError:
        return None
    head, _, rest = text.partition("\n")
    hashes: dict[str, str] = {}
    for line in rest.split("\n"):
        if not line:
            continue
        name, _, digest = line.partition(" ")
        if not _OWNED_NAME.match(name) or not _HASH.match(digest) or name in hashes:
            return None
        hashes[name] = digest
    if not hashes or text != _record_body(hashes) or head.split(" ")[0] != _RECORD_HEAD:
        return None
    return hashes


def _write(path: Path, data: bytes) -> None:
    """Write through a new temporary file and rename it over `path`, never following a link."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, path)
    except BaseException:
        if tmp.exists() or tmp.is_symlink():
            tmp.unlink()
        raise


def _check_target(out: Path, root: Path) -> dict[str, str]:
    """Validate --out; return the files a previous run owns in it (empty for a new or empty directory)."""
    root = root.resolve()
    if out.is_symlink():
        raise WikiError(f"--out {out} is a symbolic link")
    resolved = out.resolve()
    if resolved == root or root not in resolved.parents:
        raise WikiError(f"--out {out} must be a directory inside the repository {root}")
    if not resolved.exists():
        return {}
    if not resolved.is_dir():
        raise WikiError(f"--out {out} exists and is not a directory")
    entries = sorted(os.listdir(resolved))
    if not entries:
        return {}
    owned = _read_record(resolved.parent / f".{resolved.name}.gen_wiki")
    if owned is None:
        raise WikiError(f"--out {out} is not empty and was not written by gen_wiki; refusing to write into it")
    stray = [e for e in entries if e not in owned or not (resolved / e).is_file() or (resolved / e).is_symlink()]
    if stray:
        raise WikiError(f"--out {out} holds files not written by gen_wiki ({', '.join(stray)}); refusing")
    gone = [n for n in owned if n not in entries]
    if gone:
        raise WikiError(f"--out {out}: {', '.join(sorted(gone))} missing since gen_wiki wrote it; refusing")
    changed = [n for n in entries if _digest((resolved / n).read_bytes()) != owned[n]]
    if changed:
        raise WikiError(f"--out {out}: {', '.join(changed)} changed since gen_wiki wrote it; refusing")
    return owned


def generate(
    root: Path,
    out: Path,
    commit: str | None,
    repo_url: str | None,
    docs: Path | None = None,
    sidebar: str = "_sidebar.md",
    home: str = "home.md",
) -> list[str]:
    """Write the wiki tree into `out` and return the page file names."""
    root = root.resolve()
    pages = render(root, docs, commit, repo_url, sidebar, home)
    owned = _check_target(out, root)
    resolved = out.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    for old in owned:
        (resolved / old).unlink(missing_ok=True)
    data = {name: text.encode("utf-8") for name, text in pages.items()}
    for name, raw in data.items():
        _write(resolved / name, raw)
    record = _record_body({n: _digest(r) for n, r in data.items()})
    _write(resolved.parent / f".{resolved.name}.gen_wiki", record.encode())
    return sorted(pages)


def _default_repo_url() -> str | None:
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+", repo):
        return None
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    return f"{server.rstrip('/')}/{repo}" if re.fullmatch(r"https://[A-Za-z0-9.-]+(?::\d+)?", server) else None


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, type=Path, help="directory to write the wiki tree into")
    parser.add_argument("--commit", help="the full commit id the pages were generated from")
    parser.add_argument("--repo-url", help="repository URL for links to files that are not pages (default: from GITHUB_REPOSITORY)")
    parser.add_argument("--docs", type=Path, help="docs folder inside the repository (default: docs)")
    parser.add_argument("--sidebar", default="_sidebar.md", help="sidebar source file name inside the docs folder")
    parser.add_argument("--home", default="home.md", help="docs file that becomes the Home page")
    args = parser.parse_args(argv)
    try:
        names = generate(
            root, args.out, args.commit, args.repo_url or _default_repo_url(), args.docs, args.sidebar, args.home
        )
    except WikiError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    print(f"wrote {len(names)} files to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
