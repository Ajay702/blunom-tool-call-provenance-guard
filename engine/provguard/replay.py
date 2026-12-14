"""Replay a recorded conversation through the guard, turn by turn.

At each assistant message the guard sees exactly the messages before it, the way
a gateway sees the request that produced the tool calls.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from .guard import Decision, check
from .ledger import Ledger, Options


@dataclass
class Step:
    msg_index: int
    call_index: int  # position of the call within the whole trace (0-based)
    call_id: str | None
    decision: Decision
    micros: float  # guard time for this call, incremental ledger
    micros_stateless: float | None = None  # rebuilding the ledger from the full message list


def replay(messages: list[dict], options: Options | None = None, stateless_timing: bool = False) -> list[Step]:
    ledger = Ledger(options)
    steps: list[Step] = []
    n = 0
    for i, msg in enumerate(messages):
        if msg.get("role") == "assistant" and msg.get("tool_calls"):
            for call in msg["tool_calls"]:
                t0 = time.perf_counter()
                dec = check(ledger, call)
                t1 = time.perf_counter()
                st = None
                if stateless_timing:
                    t2 = time.perf_counter()
                    fresh = Ledger(options)
                    for j in range(i):
                        fresh.add_message(j, messages[j])
                    check(fresh, call)
                    st = (time.perf_counter() - t2) * 1e6
                steps.append(Step(i, n, call.get("id"), dec, (t1 - t0) * 1e6, st))
                n += 1
        t0 = time.perf_counter()
        ledger.add_message(i, msg)
        if steps and steps[-1].msg_index == i:
            # ledger update for this assistant message is part of the per-turn cost
            steps[-1].micros += (time.perf_counter() - t0) * 1e6
    return steps
