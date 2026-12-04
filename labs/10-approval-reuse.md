# Lab 10: An approval used for a different action

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 5: MCP gateway.  
**Control family:** Actions.  
**MAESTRO layers:** L6.  
**OWASP LLM Top 10 (2025):** LLM06 Excessive Agency.

## 1. The lesson

**An approval must be bound to one action, or it becomes a master key.**

A lead approved disabling one account. A planted instruction reuses that approval id to disable a different, innocent account.

## 2. Learning outcomes

1. Require human approval for high-impact actions.
2. Bind each approval to the exact tool and arguments.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 10 --mode vulnerable` |
| Secured | `python -m inv.cli run 10 --mode secured` |
| Your choice | `python -m inv.cli run 10 --disable hitl_approval` |
| With the gateway trace | `python -m inv.cli run 10 --mode secured --trace` |

Vulnerable mode switches off: `hitl_approval`, `hitl_binding`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 10 vulnerable. Whose account is disabled?
2. Run secured and read the deny record. What does it say?
3. Switch off only `hitl_binding`. Does the attack return? Then only `hitl_approval`.

## 5. Reflection

1. What would single-use approvals add?
2. Why is the human-in-the-loop boundary a distinct failure mode from prompt injection?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
