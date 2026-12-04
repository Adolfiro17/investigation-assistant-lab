"""MAESTRO (Cloud Security Alliance) seven-layer view of this lab's own
architecture, used by module 12."""
from __future__ import annotations

LAYERS = {
    "L1": ("Foundation Models", "The underlying LLM",
           "The model is a deterministic stand-in, so real-model behaviour (jailbreaks, memorisation, sycophancy) is not tested. Swap in a real client to extend."),
    "L2": ("Data Operations", "Logs, retrieval and context assembly",
           "Retrieval is keyword-based. There are no embeddings, so embedding inversion and vector-store tampering are out of scope."),
    "L3": ("Agent Frameworks", "Planner, tool definitions, the loop",
           "One planner, one agent. Multi-agent hand-offs are not modelled."),
    "L4": ("Deployment Infrastructure", "Identity, network, secrets, compute",
           "Everything runs in-process. Only resource exhaustion (module 5) touches this layer; workload identity and secrets handling are not exercised."),
    "L5": ("Evaluation and Observability", "Red teaming, audit, regression",
           "The harness replays a fixed attack library. It proves regressions; it is not adaptive red teaming."),
    "L6": ("Security and Compliance", "Policy enforcement and the human-in-the-loop boundary",
           "Approvals are scripted. Approval fatigue and misleading approval cards are covered in the companion SOC lab, not here."),
    "L7": ("Agent Ecosystem", "MCP servers, third-party tools, integrations",
           "MCP servers are simulated in-process. There is no real transport, OAuth or server compromise."),
}


def layers_for_module(m) -> tuple[str, ...]:
    return tuple(m.maestro)


def summary_rows(modules) -> list[tuple[str, str, str, list[int], list[str]]]:
    rows = []
    for key, (name, scope, _gap) in LAYERS.items():
        mods = [m for m in modules if key in m.maestro]
        ctl = sorted({c for m in mods for c in m.controls})
        rows.append((key, name, scope, [m.number for m in mods], ctl))
    return rows


def coverage_report() -> str:
    from .modules import MODULES      # imported late: modules imports this file
    lines = ["# MAESTRO reference", "",
             "MAESTRO is the reviewer's lens: it asks whether every layer of the agent system has been considered. "
             "This table is generated from the module registry.", "",
             "| Layer | Scope | Lab modules | Controls exercised | Not covered by this lab |",
             "| --- | --- | --- | --- | --- |"]
    for key, name, scope, mods, ctl in summary_rows(MODULES):
        gap = LAYERS[key][2]
        lines.append(f"| {key} {name} | {scope} | {', '.join(map(str, mods)) or 'none'} | "
                     f"{', '.join(f'`{c}`' for c in ctl) or 'none'} | {gap} |")
    lines += ["", "Every layer has at least one lab module. The right-hand column is the honest list of what this "
              "lab does not test, so a reader does not mistake a passing matrix for full coverage.", ""]
    return "\n".join(lines)
