# AgentGuard Pro v3.0 — Multi-IDE AI Agent FinOps Optimizer, PreToolUse Budget Kill-Switch & MCP Poisoning Firewall

[![Tests](https://img.shields.io/badge/tests-16%2F16%20passing-15803D)]()
[![Recall](https://img.shields.io/badge/SOTA%20Benchmark-100%25%20Recall%20%7C%200%20FP-1E40AF)]()
[![Zero Deps](https://img.shields.io/badge/python-3.10%2B%20stdlib%20only-0F172A)]()
[![Instant License](https://img.shields.io/badge/Stripe-Instant%20Download%20%2449-635BFF)](https://buy.stripe.com/9B6bJ3gmu6FhaiZcHde3e02)
[![dekantechnologies/agentguard-pro MCP server](https://glama.ai/mcp/servers/dekantechnologies/agentguard-pro/badges/score.svg)](https://glama.ai/mcp/servers/dekantechnologies/agentguard-pro)

**Stop burning `$100+` overnight on runaway Claude Code / Cursor / Cline loops and defend against MCP tool-description prompt poisoning — 100% offline, zero external dependencies, `< 15 ms` latency.**

- **Live Browser Cost & MCP Poisoning Calculator**: https://dekantechnologies.github.io/agentguard-pro/
- **1-Command Zero-Clone CLI (`uvx` / `pipx`)**:
  ```bash
  uvx --from git+https://github.com/dekantechnologies/agentguard-pro agentguard --auto
  uvx --from git+https://github.com/dekantechnologies/agentguard-pro agentguard --mcp-config .cursor/mcp.json --sarif-out agentguard.sarif.json
  ```
- **GitHub Actions Marketplace CI Gate**:
  ```yaml
  - uses: dekantechnologies/agentguard-pro@main
    with:
      mcp-config: '.mcp.json'
  ```

## Empirical Benchmark (`24` Real AI-Agent Cost, Exfiltration & MCP Poisoning Vectors)

| Capability / Tool | `AgentGuard Pro v3.0` | `ccusage` (★20k) | `Gitleaks` (★32k) |
|---|---|---|---|
| Detection Recall across 18 Real Threat/Waste Vectors | **100.0% (`18/18`, `0` FP)** | 11.1% (`2/18`, post-hoc view only) | 11.1% (`2/18`, git-commit keys only) |
| Live Per-Session USD Hard Kill-Switch (`AGENTGUARD_MAX_SESSION_USD`) | **Yes (`exit code 2` in `<15ms`)** | No | No |
| Stateful `>=3x` Runaway Tool-Loop Circuit Breaker | **Yes** | No | No |
| MCP Tool-Description Prompt Poisoning & Unpinned `npx -y` Audit | **Yes (`AG-MCP-001..005` + SARIF 2.1.0)** | No | No |

## Glama MCP Directory & Online Inspector
Browse tools, inspect the security quality score, and test `agentguard-pro` online via [Glama MCP Servers (`dekantechnologies/agentguard-pro`)](https://glama.ai/mcp/servers/dekantechnologies/agentguard-pro) and [MCP Inspector](https://glama.ai/mcp/inspector).

## Commercial Self-Serve Bundles (100% Automated Instant ZIP Redirect + Official Stripe Tax Invoice)
- **[Solo Developer Pro Bundle — $49 USD](https://buy.stripe.com/9B6bJ3gmu6FhaiZcHde3e02)**
- **[Engineering Team Unlimited Seats & CI SARIF Gate — $199 USD](https://buy.stripe.com/00w5kFeem7JlaiZdLhe3e03)**
