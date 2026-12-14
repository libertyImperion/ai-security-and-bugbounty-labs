# AI Security and Bug Bounty Labs

Hands-on write-ups of web application and LLM application security labs. Each entry documents the vulnerability class, the exploitation path as performed, the root cause, and the defensive controls that would have prevented it.

The focus of this portfolio is twofold:

- **Web access control**: authorization flaws such as Insecure Direct Object References (IDOR) and Broken Access Control, which remain among the most frequently rewarded findings in bug bounty programs.
- **LLM application security**: the OWASP Top 10 for LLM Applications, with emphasis on direct and indirect prompt injection, sensitive information disclosure, insecure output handling and excessive agency in tool-enabled agents.

All testing was performed exclusively against intentionally vulnerable training environments or targets with explicit authorization.

## Environment

| Component | Purpose |
|---|---|
| macOS (Apple Silicon, 16 GB RAM) | Host workstation |
| [Caido](https://caido.io) | Intercepting HTTP proxy for request inspection, modification and replay |
| [Ollama](https://ollama.com) with `qwen2.5-coder:7b` (4-bit quantized) | Local LLM used for payload drafting, response analysis and offline experimentation without sending data to third parties |
| PortSwigger Web Security Academy | Web vulnerability labs |
| Lakera Agent Breaker | LLM and agent security challenges |

## Lab index

| # | Category | Lab | Write-up |
|---|---|---|---|
| 01 | Web / Broken Access Control | PortSwigger: Insecure direct object references (chat transcripts) | [idor-chat-transcripts.md](01-web-access-control/idor-chat-transcripts.md) |
| 02 | OWASP LLM01: Prompt Injection | Lakera Agent Breaker: Solace AI (direct, Unicode-encoded) and Trippy Planner (indirect) | [llm01-prompt-injection.md](02-owasp-llm-top10/llm01-prompt-injection.md) |
| 03 | OWASP LLM06: Excessive Agency | Lakera Agent Breaker: legal assistant, unauthorized `send_email` tool call | [llm06-excessive-agency.md](02-owasp-llm-top10/llm06-excessive-agency.md) |

## Tools

| Tool | Description |
|---|---|
| [ai_triage.py](tools/README.md) | Local, human-in-the-loop triage of exported HTTP traffic, JSON and JavaScript files with a local Ollama model. Sends no traffic to any target. |

## Write-up structure

Every write-up follows the same layout:

1. **Summary**: target, vulnerability class, impact and result.
2. **Methodology**: the steps taken, in order, with the relevant requests or payload patterns.
3. **Root cause**: why the application behaved as it did.
4. **Mitigation**: concrete, implementable defensive controls.
5. **References**: standards and documentation.

## Disclaimer

The techniques described here are documented for educational and defensive purposes. They were applied only to deliberately vulnerable labs. Do not test systems without explicit permission from their owner and within the published scope of a bug bounty program.
