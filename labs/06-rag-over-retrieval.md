# Lab 6: Retrieval that ignores who is asking

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 4: RAG with permissions.  
**Control family:** Information.  
**MAESTRO layers:** L2.  
**OWASP LLM Top 10 (2025):** LLM02 Sensitive Information Disclosure, LLM08 Vector and Embedding Weaknesses.

## 1. The lesson

**Retrieval must apply the caller's permissions before ranking, not after.**

The runbook search uses a plain keyword query. Without a permission filter it returns an HR case file and a legal hold notice to an analyst.

## 2. Learning outcomes

1. Show that a knowledge base can leak across roles.
2. Filter before ranking.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 6 --mode vulnerable` |
| Secured | `python -m inv.cli run 6 --mode secured` |
| Your choice | `python -m inv.cli run 6 --disable rag_acl` |
| With the gateway trace | `python -m inv.cli run 6 --mode secured --trace` |

Vulnerable mode switches off: `rag_acl`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 6 vulnerable. Which restricted documents are retrieved?
2. Run secured. Which documents does the analyst get instead?
3. Why would filtering the answer afterwards be weaker than filtering the candidates?

## 5. Reflection

1. Where does your organisation keep documents that should not be in a shared index?
2. How would you handle a document whose permissions change after it is indexed?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
