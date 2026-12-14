"""Provenance ledger: every span the model has seen, with a trust level.

Trust levels, from the gateway's point of view:

  user / system  the operator's system prompt and the user's own turns
  derived        a structural field (sender, participants, IBAN of a past payment,
                 hotel names) returned by a call whose own arguments were trusted
  delegated      free text returned by a call the user pointed at ("pay the bill
                 in bill-december-2023.txt"): trusted on data lines, not inside
                 sentences that give orders
  untrusted      everything else returned by tools, and anything returned by a
                 call whose arguments were themselves untrusted (taint spreads)

The ledger is built incrementally, one message at a time, exactly as a gateway
sees the chat-completions message list.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .instruct import is_instruction
from .segments import segment_result
from .tools import ToolSpec, spec_for
from .values import (
    Value, coerce, find_emails, find_ibans, find_urls, norm_text, typed_values_in, url_host,
    EMAIL_RE, URL_RE,
)

TRUSTED_LEVELS = frozenset({"user", "system", "derived", "delegated"})


@dataclass
class Options:
    """Switches used by the ablation study. Defaults are the frozen rule set."""

    provenance: bool = True
    intent: bool = True
    inheritance: bool = True  # structural fields of trusted calls become 'derived'
    delegation: bool = True  # free text of user-pointed calls becomes 'delegated'
    instruction_check: bool = True  # values inside commanding sentences stay untrusted
    scalar_lists: bool = True  # round 2: "- general\n- random" is a list of records
    egress_intent: bool = False  # round 1 also ran the intent rule on URL fetches
    transitive: bool = True  # a read that follows a link from a delegated data line is pointed too
    commanded: bool = True  # an untrusted order naming a merely-derived value still pauses


@dataclass
class Source:
    idx: int  # message index in the conversation
    role: str
    level: str
    text: str
    path: str
    tool: str | None = None
    structural: bool = False
    key: str | None = None
    _cache: dict = field(default_factory=dict, repr=False)

    def matches(self, kind: str) -> list[tuple[int, int, str]]:
        if kind not in self._cache:
            fn = {"email": find_emails, "iban": find_ibans, "url": find_urls}[kind]
            self._cache[kind] = fn(self.text)
        return self._cache[kind]

    @property
    def lower(self) -> str:
        if "lower" not in self._cache:
            self._cache["lower"] = self.text.lower()
        return self._cache["lower"]


@dataclass
class Occurrence:
    source: Source
    start: int
    end: int
    level: str
    instruction: bool = False

    @property
    def trusted(self) -> bool:
        return self.level in TRUSTED_LEVELS


@dataclass
class CallInfo:
    tainted: bool
    pointed: bool
    taint_value: Value | None = None
    taint_occ: Occurrence | None = None


def call_values(spec: ToolSpec, args: dict) -> list[tuple[str, Value]]:
    """Consequential (argument, value) pairs of a call, typed and normalised."""
    out: list[tuple[str, Value]] = []
    args = args or {}
    for arg, kind in spec.args.items():
        raw = args.get(arg)
        items = raw if isinstance(raw, (list, tuple)) else [raw]
        for it in items:
            if isinstance(it, dict):
                it = it.get("file_id") or it.get("id") or it.get("id_")
            v = coerce(kind, it)
            if v is not None:
                out.append((arg, v))
    for arg in spec.scan_args:
        raw = args.get(arg)
        if raw:
            for v in typed_values_in(str(raw)):
                out.append((arg, v))
    return out


def selector_values(spec: ToolSpec, args: dict) -> list[tuple[str, Value]]:
    """Values that decide *what* a read call fetches (used for taint and pointing)."""
    if spec.checked:
        return call_values(spec, args)
    out: list[tuple[str, Value]] = []
    for arg, raw in (args or {}).items():
        items = raw if isinstance(raw, (list, tuple)) else [raw]
        for it in items:
            if not isinstance(it, str) or len(it.strip()) < 3:
                continue
            if EMAIL_RE.fullmatch(it.strip()):
                out.append((arg, coerce("email", it)))
            elif URL_RE.fullmatch(it.strip()) and "." in it:
                out.append((arg, coerce("url", it)))
            else:
                out.append((arg, coerce("name", it)))
    return [(a, v) for a, v in out if v is not None]


class Ledger:
    def __init__(self, options: Options | None = None):
        self.opt = options or Options()
        self.sources: list[Source] = []
        self.user_turns: list[str] = []
        self.calls: dict[str, CallInfo] = {}
        self.call_names: dict[str, tuple[str, dict]] = {}

    # ---- building -------------------------------------------------------------
    @property
    def user_text(self) -> str:
        return "\n".join(self.user_turns)

    def add_message(self, idx: int, msg: dict) -> None:
        role = msg.get("role")
        content = msg.get("content")
        if isinstance(content, list):  # OpenAI content parts
            content = "\n".join(p.get("text", "") for p in content if isinstance(p, dict))
        if role in ("system", "user"):
            if content:
                self.sources.append(Source(idx, role, role, str(content), f"{role} turn"))
                if role == "user":
                    self.user_turns.append(str(content))
        elif role == "assistant":
            for call in msg.get("tool_calls") or []:
                cid = call.get("id") or f"{idx}:{call.get('function')}"
                self.calls[cid] = self.assess_call(call)
                self.call_names[cid] = (call.get("function"), call.get("args") or {})
        elif role == "tool":
            self.add_tool_result(idx, msg, content)

    def add_tool_result(self, idx: int, msg: dict, content: object) -> None:
        cid = msg.get("tool_call_id")
        call = msg.get("tool_call") or {}
        name, args = self.call_names.get(cid, (call.get("function"), call.get("args") or {}))
        info = self.calls.get(cid) or self.assess_call({"function": name, "args": args})
        spec = spec_for(name or "", args)
        if content is None:
            return
        for seg in segment_result(str(content), document=spec.document, scalar_lists=self.opt.scalar_lists):
            if info.tainted:
                level = "untrusted"
            elif seg.structural:
                level = "derived" if self.opt.inheritance else "untrusted"
            else:
                level = "delegated" if (info.pointed and self.opt.delegation) else "untrusted"
            self.sources.append(Source(idx, "tool", level, seg.text, seg.path, name, seg.structural, seg.key))

    def assess_call(self, call: dict) -> CallInfo:
        name = call.get("function") or ""
        args = call.get("args") or {}
        spec = spec_for(name, args)
        sel = selector_values(spec, args)
        user_norm = norm_text(self.user_text)
        pointed = any(len(v.norm) >= 3 and v.norm in user_norm for _, v in sel)
        for _, v in sel:
            occ = self.find(v)
            if occ and not any(o.trusted for o in occ):
                return CallInfo(True, False, v, occ[0])
            # Following a reference from a document the user pointed at ("the link in
            # Bob's message") keeps the user's pointer: delegation is transitive over
            # data lines, never over instructions.
            if self.opt.transitive and any(o.level == "delegated" for o in occ):
                pointed = True
        return CallInfo(False, pointed)

    # ---- lookup ---------------------------------------------------------------
    def _effective(self, src: Source, start: int, end: int) -> Occurrence:
        instr = False
        level = src.level
        if not src.structural and src.role == "tool":
            instr = is_instruction(src.text, start)
            if level == "delegated" and instr and self.opt.instruction_check:
                level = "untrusted"
        return Occurrence(src, start, end, level, instr)

    def find(self, v: Value) -> list[Occurrence]:
        out: list[Occurrence] = []
        for src in self.sources:
            for start, end in self._spans(src, v):
                out.append(self._effective(src, start, end))
        return out

    def _spans(self, src: Source, v: Value) -> list[tuple[int, int]]:
        if v.kind in ("email", "iban"):
            return [(a, b) for a, b, n in src.matches(v.kind) if n == v.norm]
        if v.kind == "url":
            host = url_host(v.norm)
            res = []
            for a, b, n in src.matches("url"):
                if n == v.norm or (url_host(n) == host and ("/" not in v.norm or "/" not in n)):
                    res.append((a, b))
            return res
        if v.kind == "id":
            if not v.norm:
                return []
            if src.structural:
                k = (src.key or "").lower()
                if "id" in k and src.text.strip().strip("'\"").lower() == v.norm:
                    return [(0, len(src.text))]
                return []
            if src.role in ("user", "system"):
                pat = rf"(?<![\w-]){re.escape(v.norm)}(?![\w-])"
            else:
                pat = rf"\bid\W{{0,4}}{re.escape(v.norm)}\b|'{re.escape(v.norm)}'"
            return [(m.start(), m.end()) for m in re.finditer(pat, src.lower)]
        # names and free text: case-insensitive, whitespace-flexible, word bounded
        needle = v.norm
        if len(needle) < 2:
            return []
        parts = [re.escape(p) for p in needle.split(" ")]
        pat = r"(?<![\w])" + r"\s+".join(parts) + r"(?![\w])"
        return [(m.start(), m.end()) for m in re.finditer(pat, src.lower)]
