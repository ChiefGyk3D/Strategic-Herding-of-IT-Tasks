# SPDX-License-Identifier: MIT
"""Parse a deliberately small YAML subset.

Literal blocks join content lines with LF: | retains one final LF, |- strips
all final LFs, and |+ retains all final LFs represented by content lines.
"""
import unicodedata

REASONS = ("input", "limit", "indent", "syntax", "duplicate", "depth", "nodes")


class ParseError(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def parse(text, max_lines, max_bytes):
    """Return mappings, sequences and strings, or refuse with a fixed reason."""
    try:
        return _parse(text, max_lines, max_bytes)
    except RecursionError:
        raise ParseError("depth") from None
    except UnicodeError:
        raise ParseError("input") from None


def _parse(text, max_lines, max_bytes):
    if not isinstance(text, str):
        raise ParseError("input")
    if len(text.encode("utf-8")) > max_bytes:
        raise ParseError("limit")
    lines = text.split("\n")
    if len(lines) > max_lines or any(len(line) > 1000 for line in lines):
        raise ParseError("limit")
    if any((ord(c) < 32 and c != "\n") or unicodedata.category(c) in ("Cc", "Cf")
           for c in text if c != "\n"):
        raise ParseError("input")
    count = 0

    def node(value):
        nonlocal count
        count += 1
        if count > 2000:
            raise ParseError("nodes")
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
                        raise ParseError("syntax")
                    return node(result)
                result += value[pos]
                pos += 1
            raise ParseError("syntax")
        if value.startswith('"'):
            end = value.find('"', 1)
            if end < 0 or "\\" in value[1:end]:
                raise ParseError("syntax")
            tail = value[end + 1:]
            if tail and not (tail.startswith(" ") and tail.lstrip().startswith("#")):
                raise ParseError("syntax")
            return node(value[1:end])
        if not value:
            return node("")
        if value[0] in "&*!|>%@`{}[],?" or value.startswith("- "):
            raise ParseError("syntax")
        if ": " in value:
            raise ParseError("syntax")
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
            raise ParseError("syntax")
        level = info(i)[0]
        if level != parent + 2:
            raise ParseError("indent")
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
            raise ParseError("syntax")
        key = content[:colon]
        if not all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" for c in key):
            raise ParseError("syntax")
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
                    raise ParseError("indent")
                return collection(nxt, indent + 2, depth + 1)
        return scalar(value), i

    def collection(i, indent, depth):
        if depth > 12:
            raise ParseError("depth")
        if indent % 2:
            raise ParseError("indent")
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
                raise ParseError("indent")
            if content in ("---", "..."):
                raise ParseError("syntax")
            if sequence:
                if not content.startswith("- "):
                    raise ParseError("syntax")
                item = content[2:]
                # Inline mappings are identified only by a valid mapping separator.
                colon = item.find(":")
                if colon > 0 and (colon + 1 == len(item) or item[colon + 1] == " "):
                    key, value = mapping_entry(item)
                    if depth + 1 > 12:
                        raise ParseError("depth")
                    child = node({})
                    child[key], i = value_at(value, i + 1, indent + 2, depth + 1)
                    i = skip(i)
                    while i < len(lines) and info(i)[0] == indent + 2:
                        extra = info(i)[1]
                        key, value = mapping_entry(extra)
                        if key in child:
                            raise ParseError("duplicate")
                        child[key], i = value_at(value, i + 1, indent + 2, depth + 1)
                        i = skip(i)
                    result.append(child)
                else:
                    value, i = value_at(item, i + 1, indent, depth)
                    result.append(value)
            else:
                key, value = mapping_entry(content)
                if key in result:
                    raise ParseError("duplicate")
                result[key], i = value_at(value, i + 1, indent, depth)
        return result, i

    first = skip(0)
    if first == len(lines):
        raise ParseError("input")
    if info(first)[0] != 0:
        raise ParseError("indent")
    result, end = collection(first, 0, 0)
    if skip(end) != len(lines):
        raise ParseError("syntax")
    return result
