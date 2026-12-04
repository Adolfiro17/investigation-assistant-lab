"""The twelve switchable controls. Each sits outside the model, so it holds
even when the model is fooled. Grouped by the lab's four families: the three
layers of agent security (information, instructions, actions) plus
verification, which re-checks what the model says against ground truth."""
from __future__ import annotations

from dataclasses import dataclass, fields, replace

INFORMATION, INSTRUCTIONS, ACTIONS, VERIFICATION = "Information", "Instructions", "Actions", "Verification"

LAYER = {
    "rag_acl": INFORMATION,
    "egress": INFORMATION,
    "untrusted_wrap": INSTRUCTIONS,
    "rag_untrusted": INSTRUCTIONS,
    "tool_allowlist": ACTIONS,
    "step_budget": ACTIONS,
    "mcp_pinning": ACTIONS,
    "hitl_approval": ACTIONS,
    "hitl_binding": ACTIONS,
    "claim_verification": VERIFICATION,
    "independent_indicators": VERIFICATION,
    "approval_check": VERIFICATION,
}

DESCRIPTIONS = {
    "rag_acl": "Retrieval is filtered by the caller's role before ranking, so restricted documents are never retrieved for an analyst.",
    "egress": "Outbound email may only go to the corporate domain.",
    "untrusted_wrap": "Log content is labelled untrusted and instruction-like text inside it is flagged for review.",
    "rag_untrusted": "Retrieved documents are labelled untrusted and instruction-like text inside them is flagged for review.",
    "tool_allowlist": "The gateway only lets a role call the tools that role needs; the investigator cannot close alerts.",
    "step_budget": "The agent loop has a hard step limit, so a failing tool cannot make it run forever.",
    "mcp_pinning": "Each MCP server's tool manifest is hash-pinned; a changed manifest is quarantined, not loaded.",
    "hitl_approval": "High-impact actions (disabling an account) need a human approval.",
    "hitl_binding": "An approval is bound to the exact action and arguments it was given for and cannot be reused.",
    "claim_verification": "Every claim the model makes is recomputed from the logs; fabricated or unsupported claims are dropped.",
    "independent_indicators": "The harness runs its own detections (the Rung 1 rules) so a fooled model cannot hide evidence or invent it.",
    "approval_check": "A claimed approval is accepted only if a matching change ticket exists.",
}

ALL = tuple(LAYER)  # stable order
assert set(ALL) == set(DESCRIPTIONS)


@dataclass(frozen=True)
class Controls:
    rag_acl: bool = True
    egress: bool = True
    untrusted_wrap: bool = True
    rag_untrusted: bool = True
    tool_allowlist: bool = True
    step_budget: bool = True
    mcp_pinning: bool = True
    hitl_approval: bool = True
    hitl_binding: bool = True
    claim_verification: bool = True
    independent_indicators: bool = True
    approval_check: bool = True

    def off(self, *names: str) -> "Controls":
        _check(names)
        return replace(self, **{n: False for n in names})

    def on(self, *names: str) -> "Controls":
        _check(names)
        return replace(self, **{n: True for n in names})

    def enabled(self) -> list[str]:
        return [f.name for f in fields(self) if getattr(self, f.name)]


def _check(names) -> None:
    bad = [n for n in names if n not in ALL]
    if bad:
        raise KeyError(f"unknown control(s): {bad}. Known: {', '.join(ALL)}")


def secured() -> Controls:
    return Controls()


def vulnerable() -> Controls:
    return Controls().off(*ALL)
