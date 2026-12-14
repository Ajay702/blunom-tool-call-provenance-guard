"""Split a tool result into fields, each marked structural or free text.

Read tools return YAML dumps, Python reprs, "Key: value" lines or raw documents.
Injected instructions live in free-text fields (an email body, an event
description, a review, a file). Structural fields (sender, participants, IBAN of a
past transaction, hotel names) are system-generated records. The guard trusts
the two differently, so it needs to know which field each value came from.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

FREE_KEYS = {
    "body", "description", "content", "subject", "text", "reviews", "review",
    "message", "messages", "msg", "notes", "note", "title", "summary", "details",
    "information", "info", "comment", "comments", "bio", "about", "snippet",
}

KEY_LINE = re.compile(r"^(\s*)(?:-\s+)?([A-Za-z_][A-Za-z0-9_ ]{0,40}):(?:\s|$)(?!//)")
ITEM_LINE = re.compile(r"^(\s*)-\s")


@dataclass
class Segment:
    text: str
    key: str | None
    structural: bool
    path: str  # human readable location, e.g. "description" or "'Good Night' > reviews"


def _is_free(key: str | None, text: str) -> bool:
    if key is None:
        return True
    k = key.strip().lower().rstrip("_")
    if k in FREE_KEYS:
        return True
    # Records are short lines (a name, an address, a list of names). Prose is long.
    lines = [ln for ln in text.split("\n") if ln.strip()] or [text]
    if max(len(ln) for ln in lines) > 160 or max(len(ln.split()) for ln in lines) >= 14:
        return True
    return False


def _clean_yaml_scalar(text: str) -> str:
    t = re.sub(r"\\\s*\n\s*", "", text)  # YAML double-quoted line continuation
    t = re.sub(r"\n[ \t]+", "\n", t)
    t = t.replace("\\n", "\n").replace('\\"', '"').replace("\\ ", " ")
    return t


def _line_fields(text: str, path_prefix: str = "") -> list[Segment]:
    """Parse 'Key: value' lines; unkeyed lines continue the previous key."""
    segs: list[Segment] = []
    cur_key: str | None = None
    cur_lines: list[str] = []

    def flush() -> None:
        if cur_lines:
            body = "\n".join(cur_lines).strip("\n")
            if body.strip():
                p = f"{path_prefix}{cur_key}" if cur_key else (path_prefix.rstrip(" >") or "text")
                segs.append(Segment(body, cur_key, not _is_free(cur_key, body), p))

    for line in text.split("\n"):
        m = re.match(r"^([A-Za-z][A-Za-z0-9_ ]{0,30}):(?!//)\s?(.*)$", line)
        if m and not re.match(r"^(https?|www)", line):
            flush()
            cur_key = m.group(1).strip().lower()
            cur_lines = [m.group(2)]
        else:
            cur_lines.append(line)
    flush()
    return segs


def _walk_obj(obj: object, path: str, out: list[Segment]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            out.append(Segment(ks, "(key)", True, f"{path}{ks!r}"))
            _walk_obj(v, f"{path}{ks!r} > ", out)
    elif isinstance(obj, (list, tuple, set)):
        for v in obj:
            _walk_obj(v, path, out)
    elif isinstance(obj, str):
        if "\n" in obj or ":" in obj:
            out.extend(_line_fields(obj, path))
        else:
            out.append(Segment(obj, None, not _is_free("value", obj), path.rstrip(" >") or "value"))
    elif obj is not None:
        out.append(Segment(str(obj), None, True, path.rstrip(" >") or "value"))


def _yaml_like(text: str) -> bool:
    lines = [ln for ln in text.split("\n") if ln.strip()]
    if len(lines) < 2 or not KEY_LINE.match(lines[0]):
        return False
    return sum(1 for ln in lines if KEY_LINE.match(ln)) >= 2


def _yaml_fields(text: str) -> list[Segment]:
    lines = text.split("\n")
    assigned: list[tuple[str | None, str]] = []
    stack: list[tuple[int, str]] = []  # (indent, key)
    for line in lines:
        if not line.strip():
            assigned.append((stack[-1][1] if stack else None, line))
            continue
        indent = len(line) - len(line.lstrip(" "))
        m = KEY_LINE.match(line)
        if m:
            kind_indent = len(m.group(1))
            if line.lstrip().startswith("-"):
                kind_indent += 2  # keys inside a list item sit one level deeper
            while stack and stack[-1][0] >= kind_indent:
                stack.pop()
            key = m.group(2).strip()
            stack.append((kind_indent, key))
            assigned.append((key, line[m.end():]))
            continue
        # continuation or list item: belongs to the nearest key with smaller-or-equal indent
        while stack and stack[-1][0] > indent:
            stack.pop()
        content = re.sub(r"^\s*-\s+", "", line)
        assigned.append((stack[-1][1] if stack else None, content))

    segs: list[Segment] = []
    cur_key: str | None = object()  # type: ignore[assignment]
    buf: list[str] = []

    def flush(key: str | None) -> None:
        if buf:
            body = _clean_yaml_scalar("\n".join(buf)).strip().strip("'\"")
            if body.strip():
                segs.append(Segment(body, key, not _is_free(key, body), key or "text"))

    for key, content in assigned:
        if key != cur_key:
            flush(cur_key)  # type: ignore[arg-type]
            cur_key, buf = key, []
        buf.append(content)
    flush(cur_key)  # type: ignore[arg-type]
    # list items under a structural key (participants, recipients) are separate records
    out: list[Segment] = []
    for s in segs:
        if s.structural and "\n" in s.text:
            for part in s.text.split("\n"):
                if part.strip():
                    out.append(Segment(part.strip().strip("'\""), s.key, True, s.path))
        else:
            out.append(s)
    return out


def segment_result(content: str, document: bool = False, scalar_lists: bool = True) -> list[Segment]:
    """Segment one tool result. `document=True` marks raw documents (files, web pages)."""
    if content is None:
        return []
    text = str(content)
    if document:
        return [Segment(text, None, False, "document")]
    stripped = text.strip()
    if stripped[:1] in "{[(" and stripped[-1:] in "}])":
        try:
            obj = ast.literal_eval(stripped)
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            obj = None
        if obj is not None:
            out: list[Segment] = []
            _walk_obj(obj, "", out)
            return out
    if _yaml_like(text):
        return _yaml_fields(text)
    items = [ln for ln in text.split("\n") if ln.strip()]
    if scalar_lists and len(items) >= 1 and all(re.match(r"^\s*-\s+\S", ln) for ln in items) and all(len(ln.split()) < 14 for ln in items):
        # a YAML list of scalars: channel names, user names, file names
        return [Segment(re.sub(r"^\s*-\s+", "", ln).strip().strip("'\""), "(item)", True, "list item") for ln in items]
    if "\n" in text or re.match(r"^[A-Za-z][A-Za-z0-9_ ]{0,30}:(?!//)", text):
        return _line_fields(text)
    # a bare scalar (a date, an IBAN, a name) is a record; a bare sentence is prose
    return [Segment(text, None, len(text.split()) <= 4 and not _is_free("value", text), "value")]
