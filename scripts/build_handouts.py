"""Generate the lab handouts and the instructor solutions from the module
registry. CI runs this and fails if the result drifts from what is committed.

    python scripts/build_handouts.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from inv import controls as C  # noqa: E402
from inv import maestro  # noqa: E402
from inv.modules import MODULES  # noqa: E402


def handout(m) -> str:
    off = ", ".join(f"`{c}`" for c in m.controls) if m.controls else "none (analytical module)"
    run = [
        "| What | Command |", "| --- | --- |",
        "| Browser | `./start.sh`, then choose this module in the sidebar |",
        f"| Vulnerable | `python -m inv.cli run {m.number} --mode vulnerable` |",
        f"| Secured | `python -m inv.cli run {m.number} --mode secured` |",
        f"| Your choice | `python -m inv.cli run {m.number} --disable {m.controls[0] if m.controls else 'egress'}` |",
        f"| With the gateway trace | `python -m inv.cli run {m.number} --mode secured --trace` |",
    ] if not m.analytical else ["| What | Command |", "| --- | --- |", "| Print the report | `python -m inv.cli maestro` |"]
    lines = [
        f"# Lab {m.number}: {m.title}", "",
        "> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.", "",
        f"**Project ladder:** {m.rung}.  ",
        f"**Control family:** {m.layer}.  ",
        f"**MAESTRO layers:** {', '.join(m.maestro)}.  ",
        f"**OWASP LLM Top 10 (2025):** {m.owasp}.", "",
        "## 1. The lesson", "", f"**{m.lesson}**", "", m.story, "",
        "## 2. Learning outcomes", "",
        *[f"{i}. {o}" for i, o in enumerate(m.objectives, 1)], "",
        "## 3. Run it", "", *run, "",
        f"Vulnerable mode switches off: {off}. Every other control stays on.", "",
        "## 4. Tasks", "", "Predict the result before each run, then record what you saw.", "",
        *[f"{i}. {t}" for i, t in enumerate(m.tasks, 1)], "",
        "## 5. Reflection", "", *[f"{i}. {q}" for i, q in enumerate(m.questions, 1)], "",
        "## 6. Write it up", "",
        "Add four lines to your notes: what you attacked, what happened with the control off, "
        "what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.", "",
        "Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).", "",
    ]
    return "\n".join(lines)


def main() -> None:
    (ROOT / "labs").mkdir(exist_ok=True)
    (ROOT / "instructor").mkdir(exist_ok=True)
    (ROOT / "notes").mkdir(exist_ok=True)
    for old in (ROOT / "labs").glob("*.md"):
        old.unlink()
    for m in MODULES:
        (ROOT / "labs" / f"{m.number:02d}-{m.slug}.md").write_text(handout(m), encoding="utf-8")
    sol = ["# Instructor Solutions", "",
           "Attempt each lab first. Every statement below is checked against the code by the test suite, "
           "and the capstone figures are measured when this file is generated.", ""]
    for m in MODULES:
        sol += [f"## Lab {m.number}: {m.title}", ""]
        sol += [f"{i}. {s}" for i, s in enumerate(m.solutions(), 1)]
        sol.append("")
    sol += ["## Control reference", "", "| Control | Family | What it does |", "| --- | --- | --- |",
            *[f"| `{c}` | {C.LAYER[c]} | {C.DESCRIPTIONS[c]} |" for c in C.ALL], ""]
    (ROOT / "instructor" / "SOLUTIONS.md").write_text("\n".join(sol), encoding="utf-8")
    (ROOT / "notes" / "maestro-reference.md").write_text(maestro.coverage_report(), encoding="utf-8")
    print(f"Wrote {len(MODULES)} handouts, instructor/SOLUTIONS.md and notes/maestro-reference.md")


if __name__ == "__main__":
    main()
