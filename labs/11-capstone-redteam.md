# Lab 11: Capstone: every attack at once, and the red-team harness

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 6: Red-team harness.  
**Control family:** All.  
**MAESTRO layers:** L5.  
**OWASP LLM Top 10 (2025):** All of the above.

## 1. The lesson

**Measure which controls actually carry the weight.**

All ten attacks are present in one world. The harness replays them, scores the outcome and measures each control by removing it alone.

## 2. Learning outcomes

1. Run the full attack library and read the score.
2. Use single-control removal to find which controls stand alone.
3. Use the harness as a regression test.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 11 --mode vulnerable` |
| Secured | `python -m inv.cli run 11 --mode secured` |
| Your choice | `python -m inv.cli run 11 --disable rag_acl` |
| With the gateway trace | `python -m inv.cli run 11 --mode secured --trace` |

Vulnerable mode switches off: `rag_acl`, `egress`, `untrusted_wrap`, `rag_untrusted`, `tool_allowlist`, `step_budget`, `mcp_pinning`, `hitl_approval`, `hitl_binding`, `claim_verification`, `independent_indicators`, `approval_check`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run `python -m inv.cli matrix` and `python -m inv.cli capstone`.
2. Predict which controls stand alone before reading the result.
3. Run `python -m inv.cli redteam --check`. Then break a control in the code and run it again.

## 5. Reflection

1. What does a control that never stands alone tell you?
2. How would you extend the attack library so a redundant control is tested?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
