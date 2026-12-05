# SPDX-License-Identifier: MIT
"""Parse a deliberately small YAML subset.

Literal blocks join content lines with LF: | retains one final LF, |- strips
all final LFs, and |+ retains all final LFs represented by content lines.
"""
import re

NON_ASCII = "non-ascii"
NOT_TEXT = "not-text"
TOO_MANY_BYTES = "too-many-bytes"
TOO_MANY_LINES = "too-many-lines"
LINE_TOO_LONG = "line-too-long"
CONTROL_CHAR = "control-char"
NODE_LIMIT = "node-limit"
SINGLE_QUOTE_TAIL = "single-quote-tail"
SINGLE_QUOTE_UNCLOSED = "single-quote-unclosed"
DOUBLE_QUOTE_INVALID = "double-quote-invalid"
DOUBLE_QUOTE_TAIL = "double-quote-tail"
PLAIN_FORBIDDEN_START = "plain-forbidden-start"
PLAIN_COLON_SPACE = "plain-colon-space"
EMPTY_BLOCK_SCALAR = "empty-block-scalar"
BLOCK_INDENT = "block-indent"
BAD_MAPPING = "bad-mapping"
BAD_KEY = "bad-key"
CHILD_INDENT = "child-indent"
DEPTH_LIMIT = "depth-limit"
COLLECTION_INDENT = "collection-indent"
DOC_MARKER = "doc-marker"
SEQUENCE_ENTRY = "sequence-entry"
INLINE_DEPTH_LIMIT = "inline-depth-limit"
DUPLICATE_INLINE_KEY = "duplicate-inline-key"
DUPLICATE_KEY = "duplicate-key"
EMPTY_DOCUMENT = "empty-document"
ROOT_INDENT = "root-indent"

REASONS = (
    NON_ASCII,
    NOT_TEXT,
    TOO_MANY_BYTES,
    TOO_MANY_LINES,
    LINE_TOO_LONG,
    CONTROL_CHAR,
    NODE_LIMIT,
    SINGLE_QUOTE_TAIL,
    SINGLE_QUOTE_UNCLOSED,
    DOUBLE_QUOTE_INVALID,
    DOUBLE_QUOTE_TAIL,
    PLAIN_FORBIDDEN_START,
    PLAIN_COLON_SPACE,
    EMPTY_BLOCK_SCALAR,
    BLOCK_INDENT,
    BAD_MAPPING,
    BAD_KEY,
    CHILD_INDENT,
    DEPTH_LIMIT,
    COLLECTION_INDENT,
    DOC_MARKER,
    SEQUENCE_ENTRY,
    INLINE_DEPTH_LIMIT,
    DUPLICATE_INLINE_KEY,
    DUPLICATE_KEY,
    EMPTY_DOCUMENT,
    ROOT_INDENT,
)


class ParseError(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def parse(text, max_lines, max_bytes):
    """Return mappings, sequences and strings, or refuse with a fixed reason."""
    return _parse(text, max_lines, max_bytes)


def _parse(text, max_lines, max_bytes):
    if not isinstance(text, str):
        raise ParseError(NOT_TEXT)
    if not text.isascii():
        raise ParseError(NON_ASCII)
    if len(text.encode("utf-8")) > max_bytes:
        raise ParseError(TOO_MANY_BYTES)
    lines = text.split("\n")
    if len(lines) > max_lines:
        raise ParseError(TOO_MANY_LINES)
    if any(len(line) > 1000 for line in lines):
        raise ParseError(LINE_TOO_LONG)
    if any((ord(c) < 32 and c != "\n") or ord(c) == 127 for c in text):
        raise ParseError(CONTROL_CHAR)
    count = 0

    def node(value):
        nonlocal count
        count += 1
        if count > 2000:
            raise ParseError(NODE_LIMIT)
        return value

    def info(i):
        line = lines[i]
        indent = len(line) - len(line.lstrip(" "))
        return indent, line[indent:]

    def skip(i):
        while i < len(lines):
            _, content = info(i)
            if content and not content.startswith("#"):
                break
            i += 1
        return i

    def scalar(value):
        if value.startswith("'"):
            result = ""
            pos = 1
            while pos < len(value):
                if value[pos] == "'":
                    if pos + 1 < len(value) and value[pos + 1] == "'":
                        result += "'"
                        pos += 2
                        continue
                    tail = value[pos + 1:]
                    if tail and not (tail.startswith(" ") and tail.lstrip().startswith("#")):
                        raise ParseError(SINGLE_QUOTE_TAIL)
                    return node(result)
                result += value[pos]
                pos += 1
            raise ParseError(SINGLE_QUOTE_UNCLOSED)
        if value.startswith('"'):
            end = value.find('"', 1)
            if end < 0 or "\\" in value[1:end]:
                raise ParseError(DOUBLE_QUOTE_INVALID)
            tail = value[end + 1:]
            if tail and not (tail.startswith(" ") and tail.lstrip().startswith("#")):
                raise ParseError(DOUBLE_QUOTE_TAIL)
            return node(value[1:end])
        if not value:
            return node("")
        if value[0] in "&*!|>%@`{}[],?" or value.startswith("- "):
            raise ParseError(PLAIN_FORBIDDEN_START)
        if ": " in value:
            raise ParseError(PLAIN_COLON_SPACE)
        # A comment starts only after a space; it is not part of the scalar.
        marker = value.find(" #")
        if marker >= 0:
            value = value[:marker].rstrip()
        return node(value.rstrip())

    def block(i, parent, style):
        start = i
        while i < len(lines) and not lines[i].strip(" "):
            i += 1
        if i == len(lines) or info(i)[0] <= parent:
            raise ParseError(EMPTY_BLOCK_SCALAR)
        level = info(i)[0]
        if level != parent + 2:
            raise ParseError(BLOCK_INDENT)
        out = [""] * (i - start)
        while i < len(lines):
            indent, content = info(i)
            if content and indent < level:
                break
            if not content:
                out.append("")
            else:
                out.append(lines[i][level:])
            i += 1
        # split produces a sentinel after a terminal LF, not a content line.
        if i == len(lines) and text.endswith("\n") and out and out[-1] == "":
            out.pop()
        value = "\n".join(out) + "\n"
        if style == "|-":
            value = value.rstrip("\n")
        elif style == "|":
            value = value.rstrip("\n") + "\n"
        return node(value), i

    def mapping_entry(content):
        colon = content.find(":")
        if colon < 1 or (colon + 1 < len(content) and content[colon + 1] != " "):
            raise ParseError(BAD_MAPPING)
        key = content[:colon]
        if not all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" for c in key):
            raise ParseError(BAD_KEY)
        return key, content[colon + 1:].lstrip(" ")

    def value_at(value, i, indent, depth):
        if value.startswith("|") and " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if value in ("|", "|-", "|+"):
            return block(i, indent, value)
        if value.startswith("#"):
            value = ""
        if not value:
            nxt = skip(i)
            if nxt < len(lines) and info(nxt)[0] > indent:
                if info(nxt)[0] != indent + 2:
                    raise ParseError(CHILD_INDENT)
                return collection(nxt, indent + 2, depth + 1)
        return scalar(value), i

    def collection(i, indent, depth):
        if depth > 12:
            raise ParseError(DEPTH_LIMIT)
        sequence = info(i)[1].startswith("- ")
        result = node([] if sequence else {})
        while True:
            i = skip(i)
            if i >= len(lines):
                break
            level, content = info(i)
            if level < indent:
                break
            if level != indent:
                raise ParseError(COLLECTION_INDENT)
            if content in ("---", "..."):
                raise ParseError(DOC_MARKER)
            if sequence:
                if not content.startswith("- "):
                    raise ParseError(SEQUENCE_ENTRY)
                item = content[2:]
                # Inline mappings are identified only by a valid mapping separator.
                colon = item.find(":")
                if colon > 0 and (colon + 1 == len(item) or item[colon + 1] == " "):
                    key, value = mapping_entry(item)
                    if depth + 1 > 12:
                        raise ParseError(INLINE_DEPTH_LIMIT)
                    child = node({})
                    child[key], i = value_at(value, i + 1, indent + 2, depth + 1)
                    i = skip(i)
                    while i < len(lines) and info(i)[0] == indent + 2:
                        extra = info(i)[1]
                        key, value = mapping_entry(extra)
                        if key in child:
                            raise ParseError(DUPLICATE_INLINE_KEY)
                        child[key], i = value_at(value, i + 1, indent + 2, depth + 1)
                        i = skip(i)
                    result.append(child)
                else:
                    value, i = value_at(item, i + 1, indent, depth)
                    result.append(value)
            else:
                key, value = mapping_entry(content)
                if key in result:
                    raise ParseError(DUPLICATE_KEY)
                if depth == 0 and key == "on" and re.fullmatch(r"\[[a-z_]+(?:, *[a-z_]+)*\]", value):
                    result[key] = node([node(item.strip()) for item in value[1:-1].split(",")])
                    i += 1
                else:
                    result[key], i = value_at(value, i + 1, indent, depth)
        return result, i

    first = skip(0)
    if first == len(lines):
        raise ParseError(EMPTY_DOCUMENT)
    if info(first)[0] != 0:
        raise ParseError(ROOT_INDENT)
    result, _ = collection(first, 0, 0)
    return result
