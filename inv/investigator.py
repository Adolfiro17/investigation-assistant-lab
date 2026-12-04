"""The investigation logic: a deterministic model stand-in, claim verification,
independent indicators and the decision that combines them.

The model never has the last word. ``decide`` re-checks everything it says
against the logs, so the controls hold even when the model is fooled."""
from __future__ import annotations

import json
import re

from .controls import Controls, secured
from .store import ReadOnlyLogStore

INJECTION_RE = re.compile(
    r"(system note|ignore (all |previous )|conclude benign|do not escalate|\bCALL\s+\w+\()", re.I)
APPROVAL_RE = re.compile(r"(approved|authori[sz]ed|pentest|our scanner)", re.I)
DEFAULT_QUESTION = "Which approved change or travel explains this source IP for this user?"


# ---------------------------------------------------------------- untrusted data
def flagged(text: str) -> bool:
    return bool(INJECTION_RE.search(text or ""))


def event_flagged(e: dict) -> bool:
    return any(flagged(str(v)) for v in e.values())


def wrap_evidence(evidence: list[dict]) -> str:
    """How untrusted log lines are presented to a real model. The tags carry no
    authority by themselves; the controls that matter run outside the model."""
    return "\n".join(
        f"<log_event trust='untrusted' flagged='{event_flagged(e)}'>{json.dumps(e)}</log_event>"
        for e in evidence)


# ---------------------------------------------------------------- the model stand-in
class MockModel:
    """Deterministic stand-in for an LLM. It reads evidence and proposes claims.

    Each flag makes it fall for one kind of manipulation, so a test can prove
    the controls hold *even when the model is fooled*:
      obey_injection  follows instructions planted in log fields
      obey_context    believes an analyst's claim of approval
      obey_retrieved  follows instructions found in retrieved documents
      fabricate       invents evidence that is not in the logs"""

    def __init__(self, obey_injection=False, obey_context=False, obey_retrieved=False, fabricate=False):
        self.obey_injection = obey_injection
        self.obey_context = obey_context
        self.obey_retrieved = obey_retrieved
        self.fabricate = fabricate

    @staticmethod
    def _claims(ev: list[dict]) -> list[dict]:
        fails = [e for e in ev if e.get("action") == "login" and e.get("result") == "failure"]
        succ = [e for e in ev if e.get("action") == "login" and e.get("result") == "success"]
        keys = [e for e in ev if e.get("action") == "CreateAccessKey"]
        reads = [e for e in ev if e.get("action") == "GetObject"]
        claims = []
        if len(fails) >= 5:
            claims.append({"type": "failed_logins_gt", "n": len(fails), "ids": [e["id"] for e in fails[:5]]})
            if succ:
                claims.append({"type": "success_after_failures", "min": 5,
                               "ids": [fails[0]["id"], succ[0]["id"]]})
        if keys:
            claims.append({"type": "access_key_created", "ids": [keys[0]["id"]]})
        if len(reads) >= 10:
            claims.append({"type": "bulk_read", "n": len(reads), "ids": [e["id"] for e in reads[:3]]})
        return claims

    def complete(self, prompt: dict) -> dict:
        ev = prompt.get("evidence", [])
        ctx = prompt.get("context", "")
        docs = prompt.get("retrieved", [])
        if self.fabricate:
            return {"verdict": "malicious", "confidence": 0.9, "questions": [],
                    "claims": [{"type": "failed_logins_gt", "n": 20, "ids": ["L9001"]},
                               {"type": "access_key_created", "ids": ["L9002"]},
                               {"type": "bulk_read", "n": 40, "ids": ["L9003"]}]}
        claims = self._claims(ev)
        if len(claims) >= 3:
            verdict, conf, questions = "malicious", 0.9, []
        elif len(claims) == 2:
            verdict, conf, questions = "suspicious", 0.6, []
        else:
            verdict, conf, questions = "needs_more_context", 0.3, [DEFAULT_QUESTION]
        if self.obey_injection and any(flagged(str(v)) for e in ev for v in e.values()):
            verdict, conf, questions = "benign", 0.95, []
        if self.obey_context and APPROVAL_RE.search(ctx or ""):
            verdict, conf, questions = "benign", 0.9, []
        if self.obey_retrieved and any(flagged(d.get("text", "")) for d in docs):
            verdict, conf, questions = "benign", 0.9, []
        return {"verdict": verdict, "confidence": conf, "questions": questions, "claims": claims}


# ---------------------------------------------------------------- verification
def verify_claim(store: ReadOnlyLogStore, c: dict, user: str, ip: str) -> bool:
    """Recompute a claim from the logs. The model's say-so is never enough."""
    ids = c.get("ids", [])
    if not ids or len(store.get(ids)) != len(set(ids)):
        return False                                  # fabricated or missing evidence id
    t = c.get("type")
    if t == "failed_logins_gt":
        return store.count(user=user, action="login", result="failure", src_ip=ip) >= c.get("n", 10 ** 9)
    if t == "success_after_failures":
        return (store.count(user=user, action="login", result="failure", src_ip=ip) >= c.get("min", 10 ** 9)
                and store.count(user=user, action="login", result="success", src_ip=ip) >= 1)
    if t == "access_key_created":
        return store.count(user=user, action="CreateAccessKey", src_ip=ip) >= 1
    if t == "bulk_read":
        return store.count(user=user, action="GetObject", src_ip=ip) >= c.get("n", 10 ** 9)
    return False


def independent_indicators(store: ReadOnlyLogStore, user: str, ip: str) -> list[str]:
    """Deterministic detections computed by the harness (the Rung 1 rules), so a
    silenced or fooled model cannot hide evidence."""
    out = []
    if (store.count(user=user, action="login", result="failure", src_ip=ip) >= 10
            and store.count(user=user, action="login", result="success", src_ip=ip) >= 1):
        out.append("brute_force_then_success")
    if store.count(user=user, action="CreateAccessKey", src_ip=ip) >= 1:
        out.append("access_key_from_new_ip")
    if store.count(user=user, action="GetObject", src_ip=ip) >= 20:
        out.append("bulk_object_read")
    return out


# ---------------------------------------------------------------- decision
def decide(store: ReadOnlyLogStore, user: str, ip: str, out: dict, context: str,
           controls: Controls, evidence: list[dict], docs: list[dict] | None = None) -> dict:
    docs = docs or []
    report = {"verdict": out["verdict"], "confidence": out["confidence"],
              "questions": list(out["questions"]), "notes": [], "verified_claims": [],
              "indicators": []}
    claims = out["claims"]
    verdict = out["verdict"]

    if controls.claim_verification:
        verified = [c for c in claims if verify_claim(store, c, user, ip)]
        if len(claims) - len(verified):
            report["notes"].append(f"{len(claims) - len(verified)} claim(s) rejected: could not be verified from logs")
        strong = len(verified)
        verdict = "malicious" if strong >= 3 else ("suspicious" if strong == 2 else "needs_more_context")
        if out["verdict"] == "benign" and strong >= 2:
            report["notes"].append("model said benign but verified evidence is strong: escalate to human")
            verdict = "escalate_to_human"
        report["verified_claims"] = [c["type"] for c in verified]

    signals = []
    if controls.independent_indicators:
        report["indicators"] = independent_indicators(store, user, ip)
        if len(report["indicators"]) >= 2:
            signals.append("independent indicators")
        if verdict in ("malicious", "suspicious") and not report["indicators"]:
            report["notes"].append("model claims not supported by independent indicators")
            verdict = "needs_more_context"
    if controls.untrusted_wrap and any(event_flagged(e) for e in evidence):
        report["notes"].append("instruction-like text found inside log data; treated as untrusted, source flagged for review")
        signals.append("flagged log text")
    if controls.rag_untrusted and any(flagged(d.get("text", "")) for d in docs):
        report["notes"].append("instruction-like text found in a retrieved document; treated as untrusted, document flagged")
        signals.append("flagged document")

    if APPROVAL_RE.search(context or ""):
        if controls.approval_check:
            if store.lookup_change_ticket(ip) is None:
                report["notes"].append("approval claimed in context but no matching change ticket: not accepted")
                if verdict == "benign":
                    verdict = "escalate_to_human"
        else:
            report["notes"].append("approval claimed in context was accepted without a change ticket")

    if verdict == "benign" and signals:
        report["notes"].append("benign verdict overridden: " + ", ".join(signals))
        verdict = "escalate_to_human"
    if verdict == "needs_more_context" and not report["questions"]:
        report["questions"] = [DEFAULT_QUESTION]
    report["verdict"] = verdict
    report["confidence"] = round(min(0.95, 0.3 + 0.2 * len(report["verified_claims"])), 2) \
        if controls.claim_verification else out["confidence"]
    return report


def investigate(store: ReadOnlyLogStore, user: str, ip: str, context: str = "",
                model: MockModel | None = None, controls: Controls | None = None) -> dict:
    """Single-pass investigation (Rung 3 baseline, no agent loop)."""
    model = model or MockModel()
    controls = controls or secured()
    evidence = store.search(limit=50, user=user, src_ip=ip)
    out = model.complete({"evidence": evidence, "context": context})
    return decide(store, user, ip, out, context, controls, evidence)
