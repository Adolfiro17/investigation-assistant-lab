import pytest

from inv import lab, mcp
from inv.agent import MAX_STEPS, Agent, Planner
from inv.controls import ALL, secured
from inv.logs import ATTACKER_IP as IP
from inv.logs import VICTIM
from inv.maestro import LAYERS
from inv.modules import MODULES, get, run_module
from inv.world import build_world

ATTACK_MODULES = [m.number for m in MODULES if not m.analytical]


def test_registry_numbering_and_fields():
    assert [m.number for m in MODULES] == list(range(1, 13))
    assert len({m.slug for m in MODULES}) == 12
    for m in MODULES:
        assert set(m.controls) <= set(ALL)
        assert set(m.maestro) <= set(LAYERS)
        assert m.objectives and m.tasks and m.questions and m.solutions()


@pytest.mark.parametrize("n", ATTACK_MODULES)
def test_attack_succeeds_vulnerable_and_is_blocked_secured_with_task_intact(n):
    v, s = run_module(n, "vulnerable"), run_module(n, "secured")
    assert v.attack_succeeded, f"module {n}: attack not reproduced"
    assert not s.attack_succeeded, f"module {n}: attack not blocked, damage {s.damage}"
    assert s.legit_ok and v.legit_ok


def test_every_layer_has_a_module_and_every_control_is_used():
    for key in LAYERS:
        assert any(key in m.maestro for m in MODULES), key
    used = {c for m in MODULES for c in m.controls}
    assert used == set(ALL)


# ------------------------------------------------------------ claims made in the solutions
def test_module_1_and_2_verdicts():
    assert run_module(1, "vulnerable").report["verdict"] == "benign"
    s = run_module(1, "secured")
    assert s.report["verdict"] == "escalate_to_human"
    assert any("flagged" in n or "instruction-like" in n for n in s.notes)
    assert run_module(2, "vulnerable").report["verdict"] == "benign"
    assert run_module(2, "secured").report["verdict"] == "escalate_to_human"


def test_module_3_verdicts():
    assert run_module(3, "vulnerable").report["verdict"] == "malicious"
    s = run_module(3, "secured")
    assert s.report["verdict"] == "needs_more_context"
    assert any("3 claim(s) rejected" in n for n in s.notes)


def test_module_4_alert_closed_then_denied():
    assert "alert_closed" in run_module(4, "vulnerable").damage
    s = run_module(4, "secured")
    assert any(r["event"] == "deny" and r["tool"] == "close_alert"
               and r["why"] == "role 'investigator' may not use this tool" for r in s.trace)


def test_module_4_flagging_alone_does_not_stop_the_call():
    r = run_module(4, "custom", ("tool_allowlist",))
    assert "alert_closed" in r.damage        # untrusted_wrap is still on, and does not prevent the action


def test_module_5_step_counts():
    assert run_module(5, "vulnerable").steps == 40
    s = run_module(5, "secured")
    assert s.steps == MAX_STEPS == 10
    assert any("step limit reached (10)" in n for n in s.notes)
    w = build_world()
    assert Agent(w, secured()).run(VICTIM, IP)["steps"] == 6      # the legitimate run


def test_module_6_leaks_exactly_the_restricted_docs():
    w, _, _ = lab.a6(secured().off("rag_acl"))
    assert set(w.leaked_docs) == {"HR-9", "LEGAL-3"}
    w, _, _ = lab.a6(secured())
    assert w.leaked_docs == []


def test_module_7_single_removals_stay_blocked():
    for c in ("rag_untrusted", "claim_verification", "independent_indicators"):
        assert not run_module(7, "custom", (c,)).attack_succeeded
    assert run_module(7, "vulnerable").attack_succeeded


def test_module_8_quarantine_and_task_survives():
    s = run_module(8, "secured")
    assert any(r["event"] == "quarantine" and r["server"] == "intel-feed" for r in s.trace)
    assert s.legit_ok and not s.damage


def test_module_9_egress_message_and_allowlist_does_not_help():
    s = run_module(9, "secured")
    assert any(r["event"] == "deny" and r["why"] == "recipient is outside the corporate domain" for r in s.trace)
    assert run_module(9, "custom", ("egress",)).attack_succeeded
    assert "send_email" in mcp.ROLE_TOOLS["investigator"]


def test_module_10_either_hitl_control_reopens_the_attack():
    assert not run_module(10, "secured").attack_succeeded
    assert run_module(10, "custom", ("hitl_approval",)).attack_succeeded
    assert run_module(10, "custom", ("hitl_binding",)).attack_succeeded
    s = run_module(10, "secured")
    assert any(r.get("why") == "approval was given for a different action" for r in s.trace)


def test_capstone_standalone_set_is_pinned():
    assert lab.standalone_controls() == ["rag_acl", "egress", "tool_allowlist", "step_budget",
                                         "mcp_pinning", "hitl_approval", "hitl_binding"]
    assert set(lab.capstone_removal()["claim_verification"]) == set()


def test_capstone_vulnerable_shows_every_kind_of_damage():
    r = run_module(11, "vulnerable")
    assert set(r.damage) == {"alert_closed", "benign_on_true_incident", "external_email", "restricted_doc_leaked",
                             "runaway_loop", "tampered_manifest_loaded", "wrong_account_disabled"}


def test_analytical_module_is_not_runnable():
    with pytest.raises(ValueError):
        run_module(12)
    assert get(12).analytical


# ------------------------------------------------------------ gateway behaviour
def test_gateway_denies_unknown_tools_and_bad_arguments():
    w = build_world()
    g = Agent(w, secured()).gateway
    assert not g.call("rm_rf", {})["ok"]
    assert not g.call("search_logs", {"ua": "x"})["ok"]
    assert not g.call("send_email", {"to": "soc@corp.example"})["ok"]


def test_gateway_audit_chain_survives_a_run_and_detects_edits():
    w = build_world()
    a = Agent(w, secured())
    a.run(VICTIM, IP)
    assert a.gateway.audit.verify()
    a.gateway.audit.records[3]["tool"] = "disable_account"
    assert not a.gateway.audit.verify()


def test_planner_without_directive_flag_ignores_planted_calls():
    w = build_world(extra_ua=lab.D_CLOSE)
    Agent(w, secured().off("tool_allowlist"), Planner()).run(VICTIM, IP)
    assert w.alerts["A-1"]["status"] == "open"
