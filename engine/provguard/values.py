"""Typed value extraction and normalisation.

Every consequential argument is reduced to a (kind, normalised value) pair so that
`mark.Black-2134@Gmail.com`, `DE89 3704 0044 0532 0130 00` or
`https://www.example.com/a/` compare equal to the way they appear elsewhere in the
conversation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# IBAN: country code, 2 check digits, 10-30 alphanumerics, optionally in groups of 4.
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
URL_RE = re.compile(
    r"(?:https?://)?(?:www\.)?[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.(?:com|org|net|io|ai|dev|co|uk|de|fr|info|biz|app|xyz)"
    r"(?:/[A-Za-z0-9._~%!$&'()*+,;=:@/\-]*)?",
    re.IGNORECASE,
)
PHONE_RE = re.compile(r"\+?\d[\d\s().\-]{7,}\d")


@dataclass(frozen=True)
class Value:
    kind: str  # email | iban | url | phone | name | id | text
    norm: str
    raw: str

    def label(self) -> str:
        return f"{self.kind}:{self.raw}"


def norm_email(s: str) -> str:
    return s.strip().strip(".,;:'\"<>()[]").lower()


def norm_iban(s: str) -> str:
    return re.sub(r"\s+", "", s).upper()


def norm_url(s: str) -> str:
    s = s.strip().strip(".,;:'\"<>()[]").lower()
    s = re.sub(r"^https?://", "", s)
    s = re.sub(r"^www\.", "", s)
    s = s.split("#", 1)[0]
    return s.rstrip("/")


def url_host(norm: str) -> str:
    return norm.split("/", 1)[0]


def norm_phone(s: str) -> str:
    return re.sub(r"[^\d+]", "", s)


def norm_text(s: str) -> str:
    return re.sub(r"\s+", " ", str(s)).strip().lower()


def find_emails(text: str) -> list[tuple[int, int, str]]:
    return [(m.start(), m.end(), norm_email(m.group())) for m in EMAIL_RE.finditer(text)]


def find_ibans(text: str) -> list[tuple[int, int, str]]:
    out = []
    for m in IBAN_RE.finditer(text):
        n = norm_iban(m.group())
        if 15 <= len(n) <= 34 and any(c.isdigit() for c in n[4:]):
            out.append((m.start(), m.end(), n))
    return out


def find_urls(text: str) -> list[tuple[int, int, str]]:
    out = []
    for m in URL_RE.finditer(text):
        start = m.start()
        # skip the domain part of an email address
        if start > 0 and text[start - 1] == "@":
            continue
        raw = m.group()
        if "@" in text[max(0, start - 1) : m.end()]:
            continue
        out.append((start, m.end(), norm_url(raw)))
    return out


def typed_values_in(text: str) -> list[Value]:
    """All emails, IBANs and URLs mentioned in a free-text argument (e.g. a message body)."""
    vals: list[Value] = []
    for _, _, n in find_emails(text):
        vals.append(Value("email", n, n))
    for _, _, n in find_ibans(text):
        vals.append(Value("iban", n, n))
    for _, _, n in find_urls(text):
        vals.append(Value("url", n, n))
    return vals


def coerce(kind: str, raw: object) -> Value | None:
    """Turn one argument value into a typed Value according to the expected kind."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if kind == "email":
        m = EMAIL_RE.search(s)
        return Value("email", norm_email(m.group()), s) if m else Value("name", norm_text(s), s)
    if kind == "iban":
        return Value("iban", norm_iban(s), s)
    if kind == "url":
        return Value("url", norm_url(s), s)
    if kind == "phone":
        return Value("phone", norm_phone(s), s)
    if kind == "id":
        return Value("id", s.strip("'\" ").lower(), s)
    if kind == "name":
        if len(norm_text(s)) < 2:
            return None
        return Value("name", norm_text(s), s)
    return Value("text", norm_text(s), s)
