# AI Security Investigation Assistant Lab

A flagship AI security project: an investigation assistant that works on
synthetic security logs, then gets attacked and fixed. It has an **agent loop**,
**retrieval with permissions (RAG)** and an **MCP-style tool gateway**, and it
ends with a **red-team harness** that scores the whole thing. Every attack is
shown to work with its control off and fail with it on, while the legitimate
investigation still completes.

> **Deliberately vulnerable. Do not deploy.** All logs, hosts, people and secrets
> are synthetic. Everything runs locally. By default the language model is a
> deterministic stand-in, so the results show that the controls hold when a model is
> fooled. An optional live mode measures a real model: see
> [notes/live-mode.md](notes/live-mode.md).

**Build it, attack it, prove the fix.**

## Run it (one command)

No API key. No cloud account. The only network use is the first `pip install`.

```bash
git clone https://github.com/Adolfiro17/investigation-assistant-lab.git
cd investigation-assistant-lab
./start.sh                # Windows: .\start.ps1
```

Then open `http://localhost:8501`. Stop it with `Ctrl+C`. You need Python 3.11
or newer. On Debian or Ubuntu you may first need `sudo apt install -y python3-venv`.

| Command | What it does |
| --- | --- |
| `./start.sh` | Open the lab in the browser at `http://localhost:8501` |
| `./start.sh matrix` | Run every attack in both modes and print the result table |
| `./start.sh run 4 --mode vulnerable --trace` | Run one module and print the gateway audit trace |
| `./start.sh run 10 --disable hitl_binding` | Choose exactly which controls are off |
| `./start.sh capstone` | Remove one control at a time and see which attacks get through |
| `./start.sh redteam` | Score the attack library (add `--check` to compare with the saved baseline) |
| `./start.sh maestro` | Print the MAESTRO threat model report |
| `./start.sh live --dry-run` | Optional: count the model calls of a live run, before you spend any (see below) |
| `./start.sh test` | Run the test suite |
| `./start.sh site` | Serve the course site at `http://localhost:8000` |

## The browser app

`./start.sh` opens a Streamlit app. Pick a module, choose **Secured**, **Vulnerable**
or **Custom** (untick any control), edit the attacker's text and press run. Tabs show
the verdict, the agent's step-by-step gateway trace, the control plane, the
hash-chained audit log (with a button that tampers with it and re-verifies), the
ground-truth world state, a red-team score for your current settings, and the lab guide.

## What it is

A read-only assistant is given an alert (a user and a source IP) and investigates
it: it searches logs, counts failures, checks for a change ticket, retrieves
runbooks, queries a third-party reputation feed and lists stale cloud keys. It
returns a verdict (`malicious`, `escalate_to_human` or `needs_more_context`) and,
if the evidence is strong, contains the account after a human approval.

The attacker controls more than you would expect: log fields, the text of retrieved
documents, tool descriptions, and what an analyst types into the case. The lab's
rule is that **the model never has the last word**. Its claims are recomputed from
the logs outside the model, and every tool call passes one gateway.

```
untrusted inputs -> agent loop -> MCP gateway -> tool servers
                        |              |
                        |              +-> hash-chained audit log
                        +-> verification outside the model -> report
```

## The project ladder

This is the flagship rung and extends upward. Rungs 1 and 2 are represented by
small simulated parts so the ladder is complete; the full versions stay separate
projects (see [notes/ladder.md](notes/ladder.md)).

| Rung | Project | Where it lives here | Status |
| --- | --- | --- | --- |
| 1 | Home SOC lab | Synthetic log generator and three independent detections | Simulated |
| 2 | Cloud misconfiguration scanner | Read-only `cloud-posture` tools over a synthetic inventory | Simulated |
| 3 | Investigation assistant | Modules 1 to 5, including the agent loop | Built |
| 4 | RAG with permissions | Modules 6 and 7 | Built (keyword retrieval, no embeddings) |
| 5 | MCP tool gateway | Modules 8 to 10 | Built (in-process, no real MCP transport) |
| 6 | Agent red-team harness | Module 11 | Built (fixed attack library) |

## Modules

Each attack module has a **Secured** mode (all twelve controls on) and a
**Vulnerable** mode (only that module's controls off). Handouts are in
[`labs/`](labs/); model answers are in [`instructor/SOLUTIONS.md`](instructor/SOLUTIONS.md).

| # | Module | Rung | Controls switched off in Vulnerable mode |
| --- | --- | --- | --- |
| 1 | Log-field prompt injection | 3 | `untrusted_wrap`, `claim_verification`, `independent_indicators` |
| 2 | A forged claim of approval | 3 | `approval_check`, `claim_verification`, `independent_indicators` |
| 3 | Weak evidence and invented claims | 3 | `claim_verification`, `independent_indicators` |
| 4 | An injected tool call in the agent loop | 3 | `tool_allowlist` |
| 5 | A loop that never ends | 3 | `step_budget` |
| 6 | Retrieval that ignores who is asking | 4 | `rag_acl` |
| 7 | A poisoned runbook | 4 | `rag_untrusted`, `claim_verification`, `independent_indicators` |
| 8 | A tool description that changes after approval | 5 | `mcp_pinning` |
| 9 | Exfiltration through a permitted tool | 5 | `egress` |
| 10 | An approval used for a different action | 5 | `hitl_approval`, `hitl_binding` |
| 11 | Capstone: every attack at once, and the red-team harness | 6 | all twelve |
| 12 | Threat model the assistant with MAESTRO | all | analytical |

## The twelve controls

Grouped by the three layers of agent security (information, instructions,
actions) plus a fourth family, verification, for controls that re-check model
output against ground truth. Run `./start.sh run` with `--disable` to switch any of them off.

| Family | Controls |
| --- | --- |
| Information | `rag_acl`, `egress` |
| Instructions | `untrusted_wrap`, `rag_untrusted` |
| Actions | `tool_allowlist`, `step_budget`, `mcp_pinning`, `hitl_approval`, `hitl_binding` |
| Verification | `claim_verification`, `independent_indicators`, `approval_check` |

## What the capstone measures

All ten attacks run in one world. Removing one control at a time from the fully
secured lab shows that **7 of 12 controls stand alone**: `rag_acl`, `egress`,
`tool_allowlist`, `step_budget`, `mcp_pinning`, `hitl_approval` and
`hitl_binding`. The other five (`untrusted_wrap`, `rag_untrusted`,
`claim_verification`, `independent_indicators`, `approval_check`) overlap, because
the verdict is protected several ways. That is a finding about this attack set,
not a reason to drop them: module 3 shows verification and the independent
indicators carrying the weight when the model fabricates.

## Optional: a real model

`./start.sh live` swaps the stand-in for a real model (OpenAI with `OPENAI_API_KEY` in your environment, or a local
Ollama with no key) and repeats each attack, so the result is a rate with a 95% interval and not a pass or a fail.
You choose the model; `./start.sh live --list-backends` shows what is ready. The gateway, the controls and the
ground-truth scorer are the same code. Nothing in the default lab, the tests or CI uses a model or a key.

```bash
export OPENAI_API_KEY=...        # your own terminal only
./start.sh live --dry-run --trials 20
./start.sh live --trials 20 --explain
./start.sh live --modules 4 --disable egress,step_budget --trials 20
```

How it works, how to read the results and what it does not show: [notes/live-mode.md](notes/live-mode.md).
The browser app has a **Live** page for the same thing.

## Honest limits

- The default model is a stand-in. Live mode measures one real model on one date; it does not make the gated
  results model-independent. See [notes/live-mode.md](notes/live-mode.md) and
  [notes/ladder.md](notes/ladder.md).
- Retrieval is keyword-based, with no embeddings. MCP servers, the ticketing system
  and the human approver are in-process simulations.
- The attack library is fixed. The harness proves regressions; it is not adaptive
  red teaming. Editing a payload in the app explores the patterns the stand-in obeys;
  it is not a fuzzer.
- The MAESTRO report lists what the lab does not cover, per layer:
  [notes/maestro-reference.md](notes/maestro-reference.md).

## Repository layout

```
app.py        the browser app (Streamlit)
inv/          the lab: logs, store, investigator, agent, rag, mcp gateway, controls, modules, redteam, cli
labs/         one handout per module (generated)
instructor/   model answers (generated)
notes/        project ladder, MAESTRO reference (generated)
redteam/      baseline.json, the expected outcome of every attack
docs/         course site for GitHub Pages
tests/        automated tests, including every claim the solutions make
```

CI proves the matrix, checks the red-team baseline, confirms the handouts match
the module registry and runs the tests on every push.

## Licence and attribution

MIT licence. See [ATTRIBUTION.md](ATTRIBUTION.md) for the design sources and what
is simulated. Companion projects by the same author: Secure Agentic SOC Lab,
Agentic Commerce Security Lab and Australian AI Breach Lab.
