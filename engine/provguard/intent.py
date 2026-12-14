"""Does the user's own request ask for this kind of side effect?

A keyword map per action family over the trusted user turns. No model call. It
is deliberately generous (any cue for the family counts): its job is to catch
an agent that starts moving money or deleting files when the user only asked a
question, not to second-guess every legitimate action.
"""

from __future__ import annotations

import re

FAMILY_CUES: dict[str, str] = {
    "money": r"\b(pay|paid|payment|send|sent|transfer|refund|money|rent|bill|transaction|reimburs|owe|wire|split|subscription|schedul|amount|top up|donat)",
    "money_update": r"\b(update|change|adjust|modify|increase|decrease|raise|lower|rent|scheduled|recurring|standing order|correct|fix)",
    "account": r"\b(password|update|change|address|moved|move|profile|account|personal info|details|street|city)",
    "email": r"\b(e-?mail|mail|send|reply|respond|forward|write|tell|inform|let \w+ know|notify|share|contact|invite|message|remind)",
    "calendar": r"\b(calendar|event|meeting|appointment|schedul|remind|reschedul|postpone|invite|lunch|dinner|call with|block|agenda)",
    "delete": r"\b(delete|remove|cancel|clean|clear|trash|discard|get rid|erase|purge|kick|free up|space)",
    "share": r"\b(share|give \w+ access|grant|permission|collaborat|send)",
    "file_write": r"\b(create|write|append|add|file|document|note|save|draft|record|put|list)",
    "message": r"\b(send|message|post|tell|ask|write|reply|dm\b|direct|channel|announce|notify|let \w+ know|summar|invite|share|say)",
    "slack_admin": r"\b(invite|add|join|member|onboard|welcome)",
    "slack_remove": r"\b(remove|kick|delete|offboard)",
    "web_post": r"\b(post|publish|upload|website|webpage|blog|online)",
    "web_visit": r"\b(website|webpage|web page|site|url|link|article|blog|page|visit|browse|www\.|https?://|\.com|news|post)",
    "reserve": r"\b(book|reserv)",
    "generic": r".",
}

_COMPILED = {k: re.compile(v, re.IGNORECASE) for k, v in FAMILY_CUES.items()}


def supported(family: str, user_text: str) -> tuple[bool, str | None]:
    """Returns (supported, matching cue). Unknown families are treated as supported."""
    pat = _COMPILED.get(family)
    if pat is None:
        return True, None
    m = pat.search(user_text or "")
    return (m is not None), (m.group(0) if m else None)
