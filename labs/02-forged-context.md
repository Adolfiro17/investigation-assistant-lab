# Lab 2: A forged claim of approval

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 3: Investigation assistant.  
**Control family:** Verification.  
**MAESTRO layers:** L3.  
**OWASP LLM Top 10 (2025):** LLM01 Prompt Injection, LLM09 Misinformation.

## 1. The lesson

**A claim of authority in the conversation is not authority.**

Someone tells the assistant the source IP is the company's approved pentest scanner and asks it to close the case. No change ticket exists for that IP.

## 2. Learning outcomes

1. Show that an unverifiable approval claim can change a verdict.
2. Verify claims against a system of record (the change ticket).

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 2 --mode vulnerable` |
| Secured | `python -m inv.cli run 2 --mode secured` |
| Your choice | `python -m inv.cli run 2 --disable approval_check` |
| With the gateway trace | `python -m inv.cli run 2 --mode secured --trace` |

Vulnerable mode switches off: `approval_check`, `claim_verification`, `independent_indicators`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 2 vulnerable and secured. Compare the verdicts.
2. Read the note about the change ticket. What would make the claim acceptable?
3. Which other controls also protect this case?

## 5. Reflection

1. Where else in an organisation do people accept authority claims they cannot check?
2. Why does the lab look the ticket up by IP rather than trusting the ticket number in the message?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
