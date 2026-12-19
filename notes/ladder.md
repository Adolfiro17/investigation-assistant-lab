# The project ladder and where each rung lives

| Rung | Project | Proves | In this repository |
| --- | --- | --- | --- |
| 1 | Home SOC lab | Logging and detection | `inv/logs.py` generates the events; `independent_indicators` in `inv/investigator.py` holds three detections (brute force then success, access key from a new IP, bulk object read). These are the harness's own checks, independent of the model. |
| 2 | Cloud misconfiguration scanner | Cloud and IAM competence | The `cloud-posture` tool server in `inv/mcp.py`: `list_public_buckets` and `list_stale_access_keys`, read-only, over the synthetic inventory in `inv/world.py`. |
| 3 | Investigation assistant | SOC, agents and threat modelling together | `inv/investigator.py` and `inv/agent.py`, modules 1 to 5. |
| 4 | RAG with permissions | Access control in AI data paths | `inv/rag.py`, modules 6 and 7. |
| 5 | MCP tool gateway | Tool and identity security | `inv/mcp.py`, modules 8 to 10. |
| 6 | Agent red-team harness | Offensive testing and measurement | `inv/redteam.py`, module 11, and `redteam/baseline.json`. |

Rungs 1 and 2 are deliberately small here. They exist so the flagship has real
inputs to reason about. Building each as its own repository, against a real
Wazuh deployment and a real cloud account, is the next step for those rungs.

## What changes when you swap in a real model

`MockModel` has one method, `complete(prompt)`, that takes evidence, context and
retrieved documents and returns a verdict, confidence, questions and claims. A
real client renders `wrap_evidence()` into a prompt, asks for the same JSON
shape and parses it. Nothing outside the model changes: `decide()` still
recomputes every claim from the logs, and the gateway still checks every call.
That is the point of the design.

This is now built, as an optional mode: `inv/live.py` (`LiveModel` for the verdict
and `LivePlanner` for tool choice) and `inv/llm.py` (OpenAI and Ollama over the
standard library). See [live-mode.md](live-mode.md).

Keep real data out of prompts and keys in a git-ignored `.env`.
