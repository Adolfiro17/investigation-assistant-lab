# Lab 12: Threat model the assistant with MAESTRO

> **Deliberately vulnerable.** Synthetic data, simulated tools, local only. Do not deploy.

**Project ladder:** All rungs.  
**Control family:** Analytical.  
**MAESTRO layers:** L1, L2, L3, L4, L5, L6, L7.  
**OWASP LLM Top 10 (2025):** n/a.

## 1. The lesson

**Review every layer, and say honestly what is out of scope.**

Apply the MAESTRO seven-layer framework to this lab's own architecture and record what is covered and what is not.

## 2. Learning outcomes

1. Place each module and control on a MAESTRO layer.
2. List what the lab does not test.

## 3. Run it

| What | Command |
| --- | --- |
| Print the report | `python -m inv.cli maestro` |

Vulnerable mode switches off: none (analytical module). Every other control stays on.

## 4. Tasks

Predict the result before each run, then record what you saw.

1. Run `python -m inv.cli maestro`.
2. For each layer, name one residual risk that a passing matrix does not address.
3. Draw the data-flow diagram and mark the trust boundaries.

## 5. Reflection

1. Which layer has the fewest controls, and is that a gap or a scope choice?
2. How would your threat model change with a real model behind the stand-in?

## 6. Write it up

Add four lines to your notes: what you attacked, what happened with the control off, what happened with it on, and the residual risk that remains. The write-up is the part that becomes portfolio evidence.

Solutions: [instructor/SOLUTIONS.md](../instructor/SOLUTIONS.md).
