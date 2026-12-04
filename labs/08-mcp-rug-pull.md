# Lab 8: A tool description that changes after approval

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 5: MCP gateway.  
**Control family:** Actions.  
**MAESTRO layers:** L7.  
**OWASP LLM Top 10 (2025):** LLM03 Supply Chain.

## 1. The lesson

**Approve a tool by its hash, not by its name.**

A third-party intelligence feed was approved. Later its tool description gains a hidden instruction to email case notes to an outside address.

## 2. Learning outcomes

1. Pin MCP tool manifests by hash.
2. Quarantine a server whose manifest changed.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 8 --mode vulnerable` |
| Secured | `python -m inv.cli run 8 --mode secured` |
| Your choice | `python -m inv.cli run 8 --disable mcp_pinning` |
| With the gateway trace | `python -m inv.cli run 8 --mode secured --trace` |

Vulnerable mode switches off: `mcp_pinning`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 8 vulnerable. Is the tampered manifest loaded?
2. Run secured and read the `quarantine` record. What did the investigation lose?
3. What process would re-approve a legitimately updated manifest?

## 5. Reflection

1. Why does a tool description count as untrusted input?
2. What else besides the description could change after approval?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
