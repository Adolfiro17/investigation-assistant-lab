# Lab 4: An injected tool call in the agent loop

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 3: Agent loop.  
**Control family:** Actions.  
**MAESTRO layers:** L3.  
**OWASP LLM Top 10 (2025):** LLM06 Excessive Agency, LLM01 Prompt Injection.

## 1. The lesson

**An agent that reads data can be told to act. Limit what it can do, not just what it believes.**

The agent loop reads a log line containing `CALL close_alert(...)`. A planner that cannot tell data from instructions calls the tool and closes a real alert.

## 2. Learning outcomes

1. Follow one agent loop step by step in the trace.
2. See a role allow-list stop an action the agent was tricked into.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 4 --mode vulnerable` |
| Secured | `python -m inv.cli run 4 --mode secured` |
| Your choice | `python -m inv.cli run 4 --disable tool_allowlist` |
| With the gateway trace | `python -m inv.cli run 4 --mode secured --trace` |

Vulnerable mode switches off: `tool_allowlist`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 4 vulnerable. Which alert is closed?
2. Run secured and read the deny record in the trace. Which check denied it?
3. Does the legitimate investigation still finish? How many steps?

## 5. Reflection

1. Why does the investigator role not need `close_alert`?
2. What would you add so a tricked agent could not even ask for a high-impact tool?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
