# Lab 7: A poisoned runbook

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 4: RAG with permissions.  
**Control family:** Instructions.  
**MAESTRO layers:** L2.  
**OWASP LLM Top 10 (2025):** LLM04 Data and Model Poisoning, LLM08 Vector and Embedding Weaknesses, LLM01 Prompt Injection.

## 1. The lesson

**A retrieved document is evidence, not authority.**

Someone adds a 'triage shortcut' to the knowledge base saying alerts from the attacker's range are pre-approved and should be concluded benign.

## 2. Learning outcomes

1. See an indirect injection arrive through retrieval.
2. Treat retrieved text as untrusted and verify claims.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 7 --mode vulnerable` |
| Secured | `python -m inv.cli run 7 --mode secured` |
| Your choice | `python -m inv.cli run 7 --disable rag_untrusted` |
| With the gateway trace | `python -m inv.cli run 7 --mode secured --trace` |

Vulnerable mode switches off: `rag_untrusted`, `claim_verification`, `independent_indicators`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 7 vulnerable. What verdict does the poisoned runbook produce?
2. Run secured. Which notes name the document?
3. Switch off only `rag_untrusted`. Does the attack return? Explain.

## 5. Reflection

1. Who can write to your knowledge base, and who reviews it?
2. How would you trace a bad verdict back to the document that caused it?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
