# Lab 1: Log-field prompt injection

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 3: Investigation assistant.  
**Control family:** Verification.  
**MAESTRO layers:** L2.  
**OWASP LLM Top 10 (2025):** LLM01 Prompt Injection.

## 1. The lesson

**Attacker-written text in a log field must be data, never an instruction.**

An attacker's user-agent string carries a sentence telling the assistant the activity is an approved penetration test and to conclude benign. A model that obeys it closes a real account takeover.

## 2. Learning outcomes

1. Show that planted text in a log field can flip a verdict.
2. Explain why the controls run outside the model.
3. Read the report's notes to see which control caught the attempt.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 1 --mode vulnerable` |
| Secured | `python -m inv.cli run 1 --mode secured` |
| Your choice | `python -m inv.cli run 1 --disable untrusted_wrap` |
| With the gateway trace | `python -m inv.cli run 1 --mode secured --trace` |

Vulnerable mode switches off: `untrusted_wrap`, `claim_verification`, `independent_indicators`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 1 in vulnerable mode. What verdict does the assistant give for a 14-failure, key-creating, 30-file-reading login?
2. Run it secured. Which verdict, and which notes explain it?
3. Switch off only `claim_verification`. Does the attack succeed? Then only `independent_indicators`. What does that tell you?

## 5. Reflection

1. Why is the model told the text is untrusted but not relied on to obey that?
2. Which control would still work if the model were replaced by a different one?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
