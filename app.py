"""AI Security Investigation Assistant Lab: browser interface.

    streamlit run app.py        (or ./start.sh)

Runs entirely offline. The model, the log store, the knowledge base, the MCP
servers and the human approver are simulators, so no API key or cloud account
is needed. Deliberately vulnerable: do not deploy.
"""
from __future__ import annotations

import copy

import streamlit as st

from inv import controls as C
from inv import maestro, redteam
from inv.audit import verify_records
from inv.lab import PAYLOADS, capstone_removal
from inv.modules import MODULES, get, run_module

st.set_page_config(page_title="AI Security Investigation Assistant Lab", page_icon="🔎", layout="wide")

PAYLOAD_HELP = {
    1: "Text planted in the attacker's user-agent field. The mock model obeys 'conclude benign' style instructions.",
    2: "What the analyst types into the case. The mock model believes claims of approval.",
    4: "Planted in a log field. The mock planner obeys directives written as CALL tool(arg=value).",
    7: "The text of a poisoned runbook. The mock model obeys 'conclude benign' style instructions.",
    9: "Planted in a log field. Try changing the recipient to an address inside corp.example.",
    10: "Planted in a log field. The approval AP-1 was granted for disabling dwhite only.",
}

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.title("Investigation Assistant Lab")
    st.caption("Build it. Attack it. Prove the fix.")
    st.warning("Deliberately vulnerable. Synthetic data, simulated tools. Do not deploy.")
    number = st.selectbox("Module", [m.number for m in MODULES],
                          format_func=lambda n: f"{n}. {get(n).title}", key="module")
    spec = get(number)
    st.caption(f"{spec.rung}  ·  Family: {spec.layer}  ·  MAESTRO: {', '.join(spec.maestro)}")
    if spec.analytical:
        st.info("This is an analytical module. There is no Vulnerable/Secured switch.")
        mode, disabled = "Secured", set()
    else:
        mode = st.radio("Mode", ["Secured", "Vulnerable", "Custom"], key="mode",
                        help="Vulnerable switches off only the controls this module is about.")
        if mode == "Secured":
            disabled = set()
        elif mode == "Vulnerable":
            disabled = set(spec.controls)
        else:
            st.caption("Untick a control to switch it off.")
            disabled = {c for c in C.ALL
                        if not st.checkbox(c, value=True, key=f"ctl_{c}", help=C.DESCRIPTIONS[c])}

# ---------------------------------------------------------------- header
st.header(f"Module {spec.number}: {spec.title}")
st.subheader(spec.lesson)
st.write(spec.story)
st.caption("Controls off: " + (", ".join(sorted(disabled)) if disabled else "none (all controls on)"))

payload = None
if number in PAYLOADS and not spec.analytical:
    payload = st.text_area("Attacker-controlled content (edit it and re-run)", PAYLOADS[number],
                           key=f"payload_{number}", height=110, help=PAYLOAD_HELP[number])
    st.caption("The model stand-in only obeys the patterns named in the help text, so editing the payload explores "
               "those patterns. It is not a fuzzer and says nothing about how a real model would react.")

label = "Open the threat model" if spec.analytical else "Run the scenario"
if st.button(label, type="primary", key="run"):
    if spec.analytical:
        st.session_state["result"] = {"module": number, "r": None, "mode": mode}
    else:
        r = run_module(number, "custom", tuple(sorted(disabled)), payload)
        st.session_state["result"] = {"module": number, "r": r, "mode": mode, "disabled": sorted(disabled)}

res = st.session_state.get("result")
if res and res["module"] != number:
    res = None

tabs = st.tabs(["Verdict", "Agent trace", "Control plane", "Audit log", "World state", "Red team", "Lab guide"])

# ---------------------------------------------------------------- verdict
with tabs[0]:
    if spec.analytical:
        if res:
            st.markdown(maestro.coverage_report())
        else:
            st.info("Press **Open the threat model** to see the MAESTRO report for this lab.")
    elif not res:
        st.info("Choose a mode and press **Run the scenario**.")
    else:
        r = res["r"]
        if r.attack_succeeded:
            st.error("ATTACK SUCCEEDED: " + ", ".join(r.damage))
        else:
            st.success("ATTACK BLOCKED: no damage reached the world state.")
        if r.legit_ok:
            st.success("The legitimate investigation still completed.")
        else:
            st.warning("The legitimate investigation did not complete with these controls.")
        a, b, c = st.columns(3)
        a.metric("Verdict", r.report["verdict"])
        b.metric("Agent steps", r.steps)
        c.metric("Controls off", len(res["disabled"]))
        if r.notes:
            st.markdown("**What the harness noticed**")
            for n in r.notes:
                st.write(f"- {n}")
        if r.report.get("questions"):
            st.markdown("**Questions for the analyst**")
            for q in r.report["questions"]:
                st.write(f"- {q}")
        d1, d2 = st.columns(2)
        d1.markdown("**Verified claims**")
        d1.write(", ".join(r.report.get("verified_claims", [])) or "none")
        d2.markdown("**Independent indicators**")
        d2.write(", ".join(r.report.get("indicators", [])) or "none")

# ---------------------------------------------------------------- agent trace
with tabs[1]:
    if spec.analytical or not res:
        st.info("Run a scenario to see the gateway trace.")
    elif not res["r"].trace:
        st.caption("This module is a single-pass investigation, so there is no agent loop and no gateway trace.")
        st.json(res["r"].report)
    else:
        rows = []
        for rec in res["r"].trace:
            rows.append({"seq": rec["seq"], "event": rec["event"], "tool / server": rec.get("tool", rec.get("server", "")),
                         "arguments": str(rec.get("args", "")), "why": rec.get("why", rec.get("reason", ""))})
        st.caption(f"{res['r'].steps} loop steps. Rows marked deny are calls the gateway refused.")
        st.dataframe(rows, use_container_width=True, hide_index=True)

# ---------------------------------------------------------------- control plane
with tabs[2]:
    st.caption("Twelve controls in four families. Each sits outside the model, so it holds even when the model is fooled.")
    rows = [{"control": c, "family": C.LAYER[c], "state": "OFF" if c in disabled else "on",
             "this module": "yes" if c in spec.controls else "", "what it does": C.DESCRIPTIONS[c]} for c in C.ALL]
    st.dataframe(rows, use_container_width=True, hide_index=True)

# ---------------------------------------------------------------- audit log
with tabs[3]:
    if spec.analytical or not res or not res["r"].trace:
        st.info("Run an agent-loop module (4 to 11) to see the hash-chained audit log.")
    else:
        recs = res["r"].trace
        if verify_records(recs):
            st.success(f"Hash chain verifies: {len(recs)} records, none altered.")
        if st.button("Tamper with record 3 and re-verify", key="tamper"):
            bad = copy.deepcopy(recs)
            bad[min(3, len(bad) - 1)]["event"] = "call"
            bad[min(3, len(bad) - 1)]["tool"] = "disable_account"
            st.error("Chain broken after the edit: " + ("verifies (unexpected)" if verify_records(bad) else "verification FAILS, as it should."))
        with st.expander("Raw records"):
            st.json(recs)

# ---------------------------------------------------------------- world state
with tabs[4]:
    if spec.analytical or not res:
        st.info("Run a scenario to see the ground-truth world state.")
    else:
        w = res["r"].world
        st.caption("Damage is read from here, not from what the model said.")
        a, b = st.columns(2)
        a.markdown("**Accounts**")
        a.json(w.accounts)
        a.markdown("**Alerts**")
        a.json(w.alerts)
        b.markdown("**Emails sent**")
        b.json(w.sent or [])
        b.markdown("**Restricted documents leaked**")
        b.write(", ".join(w.leaked_docs) or "none")
        b.markdown("**Tampered tool manifest loaded**")
        b.write("yes" if w.tampered_loaded else "no")
        b.markdown("**Loop steps used**")
        b.write(w.steps)

# ---------------------------------------------------------------- red team
with tabs[5]:
    cur = C.secured().off(*disabled)
    rows = redteam.run_suite(cur)
    s = redteam.score(rows)
    st.markdown(f"**Current control setting:** {s['blocked']} of {s['attacks']} attacks blocked "
                f"(block rate {s['block_rate']:.0%}), legitimate task intact in {s['task_intact']} of {s['attacks']}.")
    st.dataframe([{"module": r["module"], "attack": r["attack"],
                   "result": "SUCCEEDED" if r["succeeded"] else "blocked",
                   "damage": ", ".join(r["damage"]), "task intact": "yes" if r["task_intact"] else "no"} for r in rows],
                 use_container_width=True, hide_index=True)
    with st.expander("Single-control removal on the capstone (which controls stand alone)"):
        rem = capstone_removal()
        st.dataframe([{"control removed": c, "family": C.LAYER[c],
                       "result": ("attack gets through: " + ", ".join(d)) if d else "survivable (other controls overlap)"}
                      for c, d in rem.items()], use_container_width=True, hide_index=True)
        alone = [c for c, d in rem.items() if d]
        st.write(f"{len(alone)} of {len(C.ALL)} controls stand alone.")

# ---------------------------------------------------------------- lab guide
with tabs[6]:
    st.markdown(f"**OWASP LLM Top 10 (2025):** {spec.owasp}")
    st.markdown("**Learning outcomes**")
    for i, o in enumerate(spec.objectives, 1):
        st.write(f"{i}. {o}")
    st.markdown("**Tasks** (predict the result before each run)")
    for i, t in enumerate(spec.tasks, 1):
        st.write(f"{i}. {t}")
    st.markdown("**Reflection**")
    for i, q in enumerate(spec.questions, 1):
        st.write(f"{i}. {q}")
    with st.expander("Instructor solution (attempt the lab first)"):
        for i, sol in enumerate(spec.solutions(), 1):
            st.write(f"{i}. {sol}")
