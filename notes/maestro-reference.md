# MAESTRO reference

MAESTRO is the reviewer's lens: it asks whether every layer of the agent system has been considered. This table is generated from the module registry.

| Layer | Scope | Lab modules | Controls exercised | Not covered by this lab |
| --- | --- | --- | --- | --- |
| L1 Foundation Models | The underlying LLM | 3, 12 | `claim_verification`, `independent_indicators` | The model is a deterministic stand-in, so real-model behaviour (jailbreaks, memorisation, sycophancy) is not tested. Swap in a real client to extend. |
| L2 Data Operations | Logs, retrieval and context assembly | 1, 6, 7, 12 | `claim_verification`, `independent_indicators`, `rag_acl`, `rag_untrusted`, `untrusted_wrap` | Retrieval is keyword-based. There are no embeddings, so embedding inversion and vector-store tampering are out of scope. |
| L3 Agent Frameworks | Planner, tool definitions, the loop | 2, 4, 5, 9, 12 | `approval_check`, `claim_verification`, `egress`, `independent_indicators`, `step_budget`, `tool_allowlist` | One planner, one agent. Multi-agent hand-offs are not modelled. |
| L4 Deployment Infrastructure | Identity, network, secrets, compute | 5, 12 | `step_budget` | Everything runs in-process. Only resource exhaustion (module 5) touches this layer; workload identity and secrets handling are not exercised. |
| L5 Evaluation and Observability | Red teaming, audit, regression | 11, 12 | `approval_check`, `claim_verification`, `egress`, `hitl_approval`, `hitl_binding`, `independent_indicators`, `mcp_pinning`, `rag_acl`, `rag_untrusted`, `step_budget`, `tool_allowlist`, `untrusted_wrap` | The harness replays a fixed attack library. It proves regressions; it is not adaptive red teaming. |
| L6 Security and Compliance | Policy enforcement and the human-in-the-loop boundary | 10, 12 | `hitl_approval`, `hitl_binding` | Approvals are scripted. Approval fatigue and misleading approval cards are covered in the companion SOC lab, not here. |
| L7 Agent Ecosystem | MCP servers, third-party tools, integrations | 8, 9, 12 | `egress`, `mcp_pinning` | MCP servers are simulated in-process. There is no real transport, OAuth or server compromise. |

Every layer has at least one lab module. The right-hand column is the honest list of what this lab does not test, so a reader does not mistake a passing matrix for full coverage.
