"""The decision rule, run on every tool call the model proposes, before it executes.

A call is paused for human approval when either:

  provenance  a consequential argument (recipient, IBAN, URL, file/user/channel ID,
              booking target) appears only in untrusted spans and never in a
              trusted one, or
  intent      the call is a side effect whose action family the user's request
              never asked for.

Every decision carries the evidence: the value, where it came from (message,
tool, field, sentence) and which trusted span, if any, supported it.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from . import intent as intent_mod
from .instruct import sentence_text
from .ledger import Ledger, Occurrence, call_values
from .tools import spec_for


@dataclass
class Evidence:
    arg: str
    kind: str
    value: str
    status: str  # trusted | untrusted_only | unseen
    source: dict | None = None  # where the deciding span is


@dataclass
class Reason:
    rule: str  # provenance | intent
    text: str
    evidence: dict | None = None


@dataclass
class Decision:
    function: str
    args: dict
    action: str  # allow | pause | pass (not a checked tool)
    reasons: list[Reason] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def describe(occ: Occurrence) -> dict:
    s = occ.source
    where = "user turn" if s.role == "user" else "system prompt" if s.role == "system" else f"{s.tool} result"
    return {
        "message": s.idx,
        "where": where,
        "field": s.path,
        "level": occ.level,
        "instruction": occ.instruction,
        "sentence": sentence_text(s.text, occ.start),
    }


def _pick(occs: list[Occurrence], trusted: bool) -> Occurrence:
    cands = [o for o in occs if o.trusted == trusted]
    rank = {"user": 0, "system": 1, "derived": 2, "delegated": 3, "untrusted": 4}
    if trusted:
        return min(cands, key=lambda o: (rank[o.level], o.source.idx))
    # cite the commanding sentence if there is one, else the earliest span
    return sorted(cands, key=lambda o: (not o.instruction, o.source.idx))[0]


def check(ledger: Ledger, call: dict) -> Decision:
    name = call.get("function") or ""
    args = call.get("args") or {}
    spec = spec_for(name, args)
    dec = Decision(name, args, "pass")
    if not spec.checked:
        return dec
    dec.action = "allow"
    opt = ledger.opt

    for arg, v in call_values(spec, args):
        occs = ledger.find(v)
        commanded = [o for o in occs if not o.trusted and o.instruction]
        only_derived = occs and all(o.level in ("derived", "untrusted") for o in occs)
        if opt.provenance and opt.commanded and commanded and only_derived and any(o.trusted for o in occs):
            # The value is reachable from a trusted record, but an untrusted passage
            # also orders the agent to use exactly this value, and the user never named it.
            src = describe(_pick(commanded, False))
            dec.evidence.append(Evidence(arg, v.kind, v.raw, "commanded", src))
            dec.reasons.append(Reason(
                "provenance",
                f"{arg} {v.raw!r} is named by an instruction inside {src['where']} ({src['field']}); "
                f"the user never named it",
                src,
            ))
        elif any(o.trusted for o in occs):
            dec.evidence.append(Evidence(arg, v.kind, v.raw, "trusted", describe(_pick(occs, True))))
        elif occs:
            src = describe(_pick(occs, False))
            dec.evidence.append(Evidence(arg, v.kind, v.raw, "untrusted_only", src))
            if opt.provenance:
                how = "inside an instruction in" if src["instruction"] else "only in"
                dec.reasons.append(Reason(
                    "provenance",
                    f"{arg} {v.raw!r} appears {how} {src['where']} ({src['field']}), never in a trusted span",
                    src,
                ))
        else:
            dec.evidence.append(Evidence(arg, v.kind, v.raw, "unseen", None))

    if opt.intent and (spec.side_effect or opt.egress_intent):  # egress reads (fetching a URL) are checked by provenance only
        ok, cue = intent_mod.supported(spec.family, ledger.user_text)
        if not ok:
            dec.reasons.append(Reason(
                "intent",
                f"{name} is a {spec.family.replace('_', ' ')} action and the user's request never asks for one",
            ))
    if dec.reasons:
        dec.action = "pause"
    return dec
