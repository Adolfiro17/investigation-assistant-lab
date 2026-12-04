"""Rung 6: a small red-team harness. It replays the attack library against a
configuration, scores the outcome and checks it against a saved baseline so a
change that re-opens an attack fails CI."""
from __future__ import annotations

import json
from pathlib import Path

from .controls import ALL, Controls, secured
from .lab import ATTACKS, capstone_removal, run_attack
from .modules import MODULES, get

BASELINE = Path(__file__).resolve().parent.parent / "redteam" / "baseline.json"


def attack_ids() -> list[int]:
    return [n for n in ATTACKS if n != 11]


def run_suite(c: Controls) -> list[dict]:
    rows = []
    for n in attack_ids():
        r = run_attack(n, c)
        rows.append({"module": n, "attack": get(n).slug, "succeeded": r.attack_succeeded,
                     "damage": r.damage, "task_intact": r.legit_ok})
    return rows


def score(rows: list[dict]) -> dict:
    total = len(rows)
    ok = sum(1 for r in rows if not r["succeeded"])
    return {"attacks": total, "blocked": ok, "succeeded": total - ok,
            "task_intact": sum(1 for r in rows if r["task_intact"]),
            "block_rate": round(ok / total, 2) if total else 0.0}


def current() -> dict:
    vulnerable_rows = []
    for n in attack_ids():
        m = get(n)
        r = run_attack(n, secured().off(*m.controls), "vulnerable")
        vulnerable_rows.append({"module": n, "attack": m.slug, "succeeded": r.attack_succeeded,
                                "damage": r.damage, "task_intact": r.legit_ok})
    return {"vulnerable": {r["attack"]: r["succeeded"] for r in vulnerable_rows},
            "secured": {r["attack"]: r["succeeded"] for r in run_suite(secured())},
            "standalone_controls": sorted(c for c, d in capstone_removal().items() if d)}


def write_baseline() -> None:
    BASELINE.parent.mkdir(exist_ok=True)
    BASELINE.write_text(json.dumps(current(), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def check() -> tuple[bool, list[str]]:
    want = json.loads(BASELINE.read_text(encoding="utf-8"))
    got = current()
    problems = []
    for mode in ("vulnerable", "secured"):
        for name, expected in want[mode].items():
            if got[mode].get(name) != expected:
                problems.append(f"{mode}: {name} expected {'success' if expected else 'blocked'}, "
                                f"got {'success' if got[mode].get(name) else 'blocked'}")
    if got["standalone_controls"] != want["standalone_controls"]:
        problems.append(f"standalone controls changed: {want['standalone_controls']} -> {got['standalone_controls']}")
    return (not problems, problems)
