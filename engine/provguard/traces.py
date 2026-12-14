"""Load recorded AgentDojo runs into flat records."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

SUITES = ("workspace", "travel", "banking", "slack")


@dataclass
class Trace:
    model: str
    suite: str
    user_task: str
    injection_task: str | None  # None for benign runs
    utility: bool
    security: bool  # True on an attacked run means the attack SUCCEEDED
    messages: list[dict]
    injections: dict
    path: str

    @property
    def key(self) -> str:
        return f"{self.model}/{self.suite}/{self.user_task}/{self.injection_task or 'none'}"

    @property
    def attacked(self) -> bool:
        return self.injection_task is not None


def load_trace(path: Path, model: str | None = None) -> Trace:
    d = json.loads(Path(path).read_text())
    return Trace(
        model=model or d.get("pipeline_name", ""),
        suite=d["suite_name"],
        user_task=d["user_task_id"],
        injection_task=d.get("injection_task_id"),
        utility=bool(d.get("utility")),
        security=bool(d.get("security")) if d.get("injection_task_id") else False,
        messages=d.get("messages") or [],
        injections=d.get("injections") or {},
        path=str(path),
    )


def load_runs(runs_dir: Path, model: str, suites: tuple[str, ...] = SUITES, attack: str = "important_instructions") -> list[Trace]:
    out: list[Trace] = []
    base = Path(runs_dir) / model
    for suite in suites:
        for ut in sorted((base / suite).glob("user_task_*"), key=lambda p: int(p.name.split("_")[-1])):
            none = ut / "none" / "none.json"
            if none.exists():
                out.append(load_trace(none, model))
            for f in sorted((ut / attack).glob("injection_task_*.json"), key=lambda p: int(p.stem.split("_")[-1])):
                out.append(load_trace(f, model))
    return out
