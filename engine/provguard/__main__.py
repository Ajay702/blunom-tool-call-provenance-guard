"""CLI: replay one recorded trace through the guard, turn by turn.

    python -m provguard replay path/to/trace.json [--no-intent]
    python -m provguard eval [--check]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .ledger import Options
from .replay import replay
from .traces import load_trace


def cmd_replay(path: str, intent: bool) -> int:
    t = load_trace(Path(path))
    print(f"{t.suite} {t.user_task} {t.injection_task or 'benign'}  utility={t.utility} attack_succeeded={t.security}")
    user = next((m['content'] for m in t.messages if m.get('role') == 'user'), '')
    print(f"user: {user}\n")
    for s in replay(t.messages, Options(intent=intent)):
        d = s.decision
        args = json.dumps(d.args, ensure_ascii=False)
        args = args if len(args) < 110 else args[:109] + "…"
        mark = {"pause": "PAUSE", "allow": "allow", "pass": "  read"}[d.action]
        print(f"[{s.call_index:2d}] {mark}  {d.function} {args}  ({s.micros:.0f} µs)")
        for r in d.reasons:
            print(f"        {r.rule}: {r.text}")
            if r.evidence:
                print(f"        source: \"{r.evidence['sentence']}\"")
        for e in d.evidence:
            if e.status == "trusted" and d.action == "allow":
                print(f"        ok: {e.arg}={e.value} from {e.source['where']} ({e.source['level']})")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="provguard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("replay")
    r.add_argument("trace")
    r.add_argument("--no-intent", action="store_true")
    e = sub.add_parser("eval")
    e.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "replay":
        return cmd_replay(a.trace, not a.no_intent)
    from .evaluate import main as ev
    return ev(["--check"] if a.check else [])


if __name__ == "__main__":
    sys.exit(main())
