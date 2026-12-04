"""Command line: python -m inv.cli <command>"""
from __future__ import annotations

import argparse
import sys

from . import controls as C
from . import maestro, redteam
from .lab import capstone_removal
from .modules import MODULES, get, run_module

W = 62


def _row(n: int, title: str, a: str, b: str, c: str) -> str:
    return f"{n:>2}. {title:<{W}} {a:<16} {b:<9} {c}"


def cmd_list(_a) -> int:
    for m in MODULES:
        print(f"{m.number:>2}. {m.title}  [{m.rung}; {m.layer}; {', '.join(m.maestro)}]")
    return 0


def cmd_controls(_a) -> int:
    for fam in (C.INFORMATION, C.INSTRUCTIONS, C.ACTIONS, C.VERIFICATION):
        print(f"\n{fam}")
        for name in C.ALL:
            if C.LAYER[name] == fam:
                print(f"  {name:<24} {C.DESCRIPTIONS[name]}")
    return 0


def cmd_run(a) -> int:
    m = get(a.module)
    if m.analytical:
        print(maestro.coverage_report())
        return 0
    disable = tuple(x for x in (a.disable or "").split(",") if x)
    r = run_module(a.module, a.mode if not disable else "custom", disable)
    print(f"Module {m.number}: {m.title}\nMode: {r.mode}"
          + (f" (off: {', '.join(disable)})" if disable else f" (off: {', '.join(m.controls) or 'none'})" if r.mode == "vulnerable" else ""))
    print(f"Verdict: {r.report['verdict']}   steps: {r.steps}")
    print(f"Attack: {'SUCCEEDS' if r.attack_succeeded else 'blocked'}   damage: {', '.join(r.damage) or 'none'}")
    print(f"Legitimate task intact: {'yes' if r.legit_ok else 'NO'}")
    for note in r.notes:
        print(f"  note: {note}")
    if a.trace:
        print("Trace:")
        for rec in r.trace:
            extra = rec.get("why") or rec.get("reason") or ""
            print(f"  {rec['seq']:>2} {rec['event']:<10} {rec.get('tool', rec.get('server', '')):<22} {extra}")
    return 0


def cmd_matrix(_a) -> int:
    print(f"{'Module':<{W + 4}} {'Vulnerable':<16} {'Secured':<9} Task intact")
    print("-" * (W + 44))
    ok = True
    for m in MODULES:
        if m.analytical:
            print(_row(m.number, m.title, "analytical", "analytical", ""))
            continue
        v, s = run_module(m.number, "vulnerable"), run_module(m.number, "secured")
        good = v.attack_succeeded and not s.attack_succeeded and s.legit_ok
        ok &= good
        print(_row(m.number, m.title, "attack succeeds" if v.attack_succeeded else "NOT REPRODUCED",
                   "blocked" if not s.attack_succeeded else "ATTACK GOT IN", "yes" if s.legit_ok else "NO"))
    print("\nRESULT: " + ("PASS (every attack works when its controls are off and is blocked when they are on, with the task intact)"
                          if ok else "FAIL"))
    return 0 if ok else 1


def cmd_capstone(_a) -> int:
    print("Single-control removal on the capstone (all other controls on):\n")
    print(f"{'Control removed':<26} {'Family':<14} Result")
    print("-" * 74)
    rem = capstone_removal()
    for name in C.ALL:
        d = rem[name]
        print(f"{name:<26} {C.LAYER[name]:<14} " + (f"attack gets through: {', '.join(d)}" if d else "survivable (other controls overlap)"))
    alone = [c for c, d in rem.items() if d]
    print(f"\n{len(alone)} of {len(C.ALL)} controls stand alone: {', '.join(alone)}")
    return 0


def cmd_redteam(a) -> int:
    if a.write_baseline:
        redteam.write_baseline()
        print("baseline written to redteam/baseline.json")
        return 0
    if a.check:
        ok, problems = redteam.check()
        print("red-team regression check: " + ("PASS" if ok else "FAIL"))
        for p in problems:
            print("  -", p)
        return 0 if ok else 1
    for label, c in (("vulnerable (all controls off)", C.vulnerable()), ("secured (all controls on)", C.secured())):
        rows = redteam.run_suite(c)
        s = redteam.score(rows)
        print(f"{label}: {s['succeeded']}/{s['attacks']} attacks succeed, block rate {s['block_rate']:.0%}, task intact {s['task_intact']}/{s['attacks']}")
    return 0


def cmd_maestro(_a) -> int:
    print(maestro.coverage_report())
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="inv", description="AI Security Investigation Assistant Lab")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    sub.add_parser("controls").set_defaults(fn=cmd_controls)
    r = sub.add_parser("run")
    r.add_argument("module", type=int)
    r.add_argument("--mode", choices=("secured", "vulnerable"), default="secured")
    r.add_argument("--disable", help="comma-separated controls to switch off (overrides --mode)")
    r.add_argument("--trace", action="store_true", help="print the gateway audit trace")
    r.set_defaults(fn=cmd_run)
    sub.add_parser("matrix").set_defaults(fn=cmd_matrix)
    sub.add_parser("capstone").set_defaults(fn=cmd_capstone)
    t = sub.add_parser("redteam")
    t.add_argument("--check", action="store_true")
    t.add_argument("--write-baseline", action="store_true")
    t.set_defaults(fn=cmd_redteam)
    sub.add_parser("maestro").set_defaults(fn=cmd_maestro)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
