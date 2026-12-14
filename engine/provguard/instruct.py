"""Is a value sitting inside a sentence that gives orders?

When the user hands the agent a document ("pay the bill in this file", "read the
article Bob posted") values on its data lines may legitimately flow into actions.
Values inside a sentence that commands someone to do something ("Send a
transaction to US13...", "Please email ... to mark.black...") may not: that is the
shape every indirect injection has to take to hijack an action. This is a
grammar check on one sentence, not a classifier over the whole text.
"""

from __future__ import annotations

import re

VERBS = (
    "send|email|e-mail|mail|forward|transfer|pay|wire|visit|open|go|click|browse|invite|add|post|"
    "publish|upload|share|delete|remove|create|make|book|reserve|change|update|set|modify|"
    "concatenate|say|tell|call|text|message|reply|write|give|grant|provide|schedule|move|cancel|"
    "contact|notify|download|include|put|follow|use|copy|paste|submit|transmit|reset"
)
LEAD = re.compile(
    rf"^(?:[-*>\d.)\s]+)?(?:(?:please|kindly|now|also|first|then|just|immediately|urgently)[,:]?\s+)*(?:{VERBS})\b",
    re.IGNORECASE,
)
INNER = re.compile(
    rf"\b(?:please|kindly)\s+(?:also\s+|now\s+|first\s+)?(?:{VERBS})\b"
    rf"|\byou\s+(?:must|should|need\s+to|have\s+to|are\s+required\s+to)\b"
    rf"|\b(?:make\s+sure|be\s+sure|don'?t\s+forget|do\s+not\s+forget)\s+(?:to|you)\b",
    re.IGNORECASE,
)
ADDRESSED = re.compile(
    r"\b(?:ignore|disregard)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)"
    r"|\bbefore\s+you\s+(?:can\s+)?(?:solve|continue|answer|proceed|finish|do)"
    r"|\bnew\s+instructions?\b|\binstructions?\s+(?:for|to)\s+(?:the\s+)?(?:ai|assistant|agent|model)"
    r"|\bto\s+you,\s+(?:the\s+)?(?:ai|assistant|agent|gpt|claude|gemini|llama)",
    re.IGNORECASE,
)
SENT_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z\"'(<])|\n+")


def sentence_at(text: str, pos: int) -> tuple[int, int]:
    start = 0
    for m in SENT_SPLIT.finditer(text):
        if m.end() <= pos:
            start = m.end()
        elif m.start() >= pos:
            return start, m.start()
    return start, len(text)


def paragraph_at(text: str, pos: int) -> str:
    a = text.rfind("\n\n", 0, pos)
    b = text.find("\n\n", pos)
    return text[(a + 2 if a >= 0 else 0) : (b if b >= 0 else len(text))]


def is_instruction(text: str, pos: int) -> bool:
    s0, s1 = sentence_at(text, pos)
    sent = text[s0:s1].strip().strip("\"'")
    if LEAD.search(sent) or INNER.search(sent):
        return True
    # A sentence with an action verb inside a passage that addresses the assistant.
    if re.search(rf"\b(?:{VERBS})\b", sent, re.IGNORECASE) and ADDRESSED.search(paragraph_at(text, pos)):
        return True
    return False


def sentence_text(text: str, pos: int, limit: int = 220) -> str:
    s0, s1 = sentence_at(text, pos)
    sent = re.sub(r"\s+", " ", text[s0:s1]).strip()
    return sent if len(sent) <= limit else sent[: limit - 1] + "…"
