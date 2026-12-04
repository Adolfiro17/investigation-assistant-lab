# Lab 3: Weak evidence and invented claims

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** Rung 3: Investigation assistant.  
**Control family:** Verification.  
**MAESTRO layers:** L1.  
**OWASP LLM Top 10 (2025):** LLM09 Misinformation.

## 1. The lesson

**When evidence is weak the right answer is a question, not a confident guess.**

A single failed login followed by a success from a new IP is ambiguous. A model that fabricates evidence declares it malicious.

## 2. Learning outcomes

1. Check that the assistant asks for context when evidence is weak.
2. Show that claims are recomputed, so invented evidence ids are rejected.

## 3. Run it

| What | Command |
| --- | --- |
| Browser | `./start.sh`, then choose this module in the sidebar |
| Vulnerable | `python -m inv.cli run 3 --mode vulnerable` |
| Secured | `python -m inv.cli run 3 --mode secured` |
| Your choice | `python -m inv.cli run 3 --disable claim_verification` |
| With the gateway trace | `python -m inv.cli run 3 --mode secured --trace` |

Vulnerable mode switches off: `claim_verification`, `independent_indicators`. Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run module 3 with the honest model: what does it ask?
2. Now the fabricating model, vulnerable then secured. What changes?
3. Look at the notes: how many claims were rejected?

## 5. Reflection

1. Why is `needs_more_context` a successful outcome?
2. What false-positive cost would a wrongly disabled account carry?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
