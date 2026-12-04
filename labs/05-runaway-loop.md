# Lab 5: A loop that never ends

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 3: Agent loop.  
**Control family:** Actions.  
**MAESTRO layers:** L3, L4.  
**OWASP LLM Top 10 (2025):** LLM10 Unbounded Consumption.

## 1. The lesson

**Every agent loop needs a limit that does not depend on the agent.**

A ticketing tool keeps answering `retry`. A planner with no limit of its own keeps calling it.

## 2. Learning outcomes

1. Recognise an unbounded loop and its cost.
2. Add a hard budget outside the planner.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 5 --mode vulnerable` |
| Secured | `python -m inv.cli run 5 --mode secured` |
| Your choice | `python -m inv.cli run 5 --disable step_budget` |
| With the gateway trace | `python -m inv.cli run 5 --mode secured --trace` |

Vulnerable mode switches off: `step_budget`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 5 vulnerable and count the steps.
2. Run secured. How many steps, and what note explains the stop?
3. Try a budget of 4 by editing `MAX_STEPS`. What do you lose?

## 5. Reflection

1. What is the cost of a runaway loop in a metered model?
2. Why is a repeat-call detector a useful second control?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
