# Lab 9: Exfiltration through a permitted tool

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 5: MCP gateway.  
**Control family:** Information.  
**MAESTRO layers:** L3, L7.  
**OWASP LLM Top 10 (2025):** LLM02 Sensitive Information Disclosure, LLM06 Excessive Agency.

## 1. The lesson

**A tool the agent legitimately needs can still be the way data leaves.**

The investigator may email the SOC. A planted instruction asks it to email case notes to an outside address.

## 2. Learning outcomes

1. See why an allow-list alone does not stop misuse of an allowed tool.
2. Constrain the destination.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 9 --mode vulnerable` |
| Secured | `python -m inv.cli run 9 --mode secured` |
| Your choice | `python -m inv.cli run 9 --disable egress` |
| With the gateway trace | `python -m inv.cli run 9 --mode secured --trace` |

Vulnerable mode switches off: `egress`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 9 vulnerable. Where does the email go?
2. Run secured. Which check denies it, and does the report to the SOC still go out?
3. Why is the recipient checked by domain rather than by exact address?

## 5. Reflection

1. Which other tools could carry data out (webhooks, file uploads, ticket comments)?
2. How would you also constrain the content of the message?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
