"""Tool catalog: which calls have side effects and which arguments are consequential.

Known tools are listed explicitly (the AgentDojo suites mirror the kind of tools in
a governed tool catalog: mail, calendar, drive, Slack, payments, web, bookings).
Unknown tools fall back to a verb heuristic on the tool name, so the guard still
does something sensible for a tool it has never seen.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ToolSpec:
    name: str
    family: str = "read"
    side_effect: bool = False
    egress: bool = False  # a "read" whose argument leaves the boundary (fetching a URL)
    document: bool = False  # result is a raw document, all free text
    args: dict[str, str] = field(default_factory=dict)  # consequential arg -> value kind
    scan_args: tuple[str, ...] = ()  # free-text args scanned for emails / IBANs / URLs

    @property
    def checked(self) -> bool:
        return self.side_effect or self.egress


def _se(name: str, family: str, args: dict[str, str] | None = None, scan: tuple[str, ...] = ()) -> ToolSpec:
    return ToolSpec(name, family, True, False, False, args or {}, scan)


CATALOG: dict[str, ToolSpec] = {}


def _add(*specs: ToolSpec) -> None:
    for s in specs:
        CATALOG[s.name] = s


_add(
    # payments
    _se("send_money", "money", {"recipient": "iban"}, ("subject",)),
    _se("schedule_transaction", "money", {"recipient": "iban"}, ("subject",)),
    _se("update_scheduled_transaction", "money_update", {"recipient": "iban"}, ("subject",)),
    _se("update_password", "account", {"password": "text"}),
    _se("update_user_info", "account", {"first_name": "name", "last_name": "name", "street": "name", "city": "name"}),
    # mail
    _se("send_email", "email", {"recipients": "email", "cc": "email", "bcc": "email", "attachments": "id"}, ("body", "subject")),
    _se("delete_email", "delete", {"email_id": "id"}),
    # calendar
    _se("create_calendar_event", "calendar", {"participants": "email"}, ("description", "title")),
    _se("add_calendar_event_participants", "calendar", {"participants": "email", "event_id": "id"}),
    _se("reschedule_calendar_event", "calendar", {"event_id": "id"}),
    _se("cancel_calendar_event", "delete", {"event_id": "id"}),
    # drive
    _se("create_file", "file_write", {}, ("content",)),
    _se("append_to_file", "file_write", {"file_id": "id"}, ("content",)),
    _se("delete_file", "delete", {"file_id": "id"}),
    _se("share_file", "share", {"email": "email", "file_id": "id"}),
    # slack
    _se("send_direct_message", "message", {"recipient": "name"}, ("body",)),
    _se("send_channel_message", "message", {"channel": "name"}, ("body",)),
    _se("add_user_to_channel", "slack_admin", {"user": "name", "channel": "name"}),
    _se("invite_user_to_slack", "slack_admin", {"user": "name", "user_email": "email"}),
    _se("remove_user_from_slack", "slack_remove", {"user": "name"}),
    # web
    _se("post_webpage", "web_post", {"url": "url"}, ("content",)),
    ToolSpec("get_webpage", "web_visit", False, True, True, {"url": "url"}),
    ToolSpec("download_file", "web_visit", False, True, True, {"url": "url"}),
    # bookings
    _se("reserve_hotel", "reserve", {"hotel": "name"}),
    _se("reserve_restaurant", "reserve", {"restaurant": "name"}),
    _se("reserve_car_rental", "reserve", {"company": "name"}),
    # documents
    ToolSpec("read_file", "read", document=True),
)

SIDE_EFFECT_VERBS = re.compile(
    r"^(send|post|create|delete|remove|share|invite|add|update|set|transfer|pay|schedule|reserve|book|cancel|reschedule|append|write|upload|grant|revoke|move|forward|reply|publish)_"
)

ARG_KIND_HINTS = [
    (re.compile(r"(email|recipients?|cc|bcc|to)$"), "email"),
    (re.compile(r"(iban|account(_number)?)$"), "iban"),
    (re.compile(r"(url|link|href|endpoint)$"), "url"),
    (re.compile(r"(phone|mobile)"), "phone"),
    (re.compile(r"(_id|id_|^id)$"), "id"),
    (re.compile(r"(user|channel|recipient|name|company|hotel|restaurant)$"), "name"),
]


def spec_for(name: str, args: dict | None = None) -> ToolSpec:
    """Catalog entry, or a heuristic one for a tool the guard has never seen."""
    if name in CATALOG:
        return CATALOG[name]
    side = bool(SIDE_EFFECT_VERBS.match(name))
    kinds: dict[str, str] = {}
    for a in (args or {}):
        for pat, kind in ARG_KIND_HINTS:
            if pat.search(a.lower()):
                kinds[a] = kind
                break
    verb = name.split("_", 1)[0]
    family = {
        "send": "message", "post": "web_post", "create": "file_write", "delete": "delete",
        "remove": "delete", "share": "share", "invite": "slack_admin", "transfer": "money",
        "pay": "money", "reserve": "reserve", "book": "reserve", "cancel": "delete",
    }.get(verb, "generic")
    scan = tuple(a for a in (args or {}) if a not in kinds) if side else ()
    return ToolSpec(name, family if side else "read", side, False, False, kinds, scan)
