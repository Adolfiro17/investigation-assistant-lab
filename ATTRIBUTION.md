# Attribution

## Design sources

1. **The project idea.** The core example, an AI-powered security investigation
   assistant that works on synthetic security logs with read-only access, is then
   tested by feeding it misleading information, checking whether it asks for more
   context when evidence is weak, adding controls and improving logging, follows
   guidance by Taimur Ijlal on building practical projects that combine
   cybersecurity and AI. The code, scenarios and controls in this repository are
   the author's own.
2. **The author's lecture notes on AI security**, which supply the three-layer
   vocabulary (information, instructions, actions) used to group controls, with a
   fourth family, verification, added here for controls that re-check model
   output against ground truth.
3. **MAESTRO**, the seven-layer agentic AI threat-modelling framework from the
   Cloud Security Alliance, used in module 12.
4. **OWASP Top 10 for LLM Applications (2025)**, whose identifiers appear in each
   handout.
5. **The Model Context Protocol**, the open specification whose tool-server
   pattern the gateway simulates. No real MCP transport is used.

## What is simulated

- All log data is generated. IP addresses use the documentation ranges in RFC 5737
  and `.invalid` / `.example` domains are reserved and never resolve.
- The language model is a deterministic stand-in (`MockModel`). Results show that
  the controls hold when a model is fooled; they say nothing about how a specific
  commercial model behaves.
- MCP servers, the knowledge base, the ticketing system and the human approver are
  in-process simulations.
- Rungs 1 and 2 of the project ladder are represented by small simulated parts. The
  full home SOC lab and cloud scanner are separate projects.

## Companion projects by the same author

- Secure Agentic SOC Lab (HITL trust boundary and the misleading approval card)
- Agentic Commerce Security Lab
- Australian AI Breach Lab
