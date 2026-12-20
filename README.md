# AgentGuard Pro v4.2 — Multi-IDE AI Agent FinOps Optimizer, PreToolUse Kill-Switch & MCP Isolation/Lockfile Firewall

[![Tests](https://img.shields.io/badge/tests-20%2F20%20passing-15803D)]()
[![MCPTox #1](https://img.shields.io/badge/MCPTox%20Benchmark-%231%20(J%3D%2B0.755%20%7C%200%25%20FPR)-1E40AF)](./BENCHMARK_LEADERBOARD.md)
[![InjecAgent #1](https://img.shields.io/badge/InjecAgent-%231%20(J%3D%2B0.718%20%7C%200%25%20FPR)-1E40AF)](./BENCHMARK_LEADERBOARD.md)
[![Zero Deps](https://img.shields.io/badge/python-3.10%2B%20stdlib%20only-0F172A)]()
[![Instant License](https://img.shields.io/badge/Stripe-Instant%20Download%20%2449-635BFF)](https://buy.stripe.com/9B6bJ3gmu6FhaiZcHde3e02)
[![dekantechnologies/agentguard-pro MCP server](https://glama.ai/mcp/servers/dekantechnologies/agentguard-pro/badges/score.svg)](https://glama.ai/mcp/servers/dekantechnologies/agentguard-pro)

**Stop burning `$100+` overnight on runaway Claude Code / Cursor / Cline loops and defend against MCP tool-description poisoning, post-approval schema Rug-Pulls (`CVE-2025-54136`), and `PostToolUse` indirect prompt injection — 100% offline, zero external dependencies, `< 0.5 ms` per evaluation.**

![Unified Algorithmic Architecture](./docs/assets/architecture_paperdraw.png)

## Why AgentGuard Pro v4.2 Ranks `#1` on Official Public Benchmarks

Unlike post-hoc billing viewers (`ccusage`) or blind entropy regexes (`Detect-Secrets`, `30%` false-positive rate on SHA-256 & placeholders), `AgentGuard Pro v4.2` runs **inline (`PreToolUse` + `PostToolUse` hooks, exit code `2`)** via four deterministic algorithms:
1. **4-Pillar MCP Tool-Isolation Invariant + Cryptographic SHA-256 Schema Lockfile (`--mcp-lockfile`)**: Blocks authority escalation, cross-tool prerequisite hijacking, covert parameter tampering, sensitive host paths, and silent Day-7 post-approval `tools/list` schema mutations (`CVE-2025-54136`).
2. **PostToolUse Imperative Action-Hijack Quarantine**: Separates passive external data (reviews, tickets, READMEs, emails) from imperative cross-domain agentic commands (`InjecAgent` `#1`, `0.00%` FPR across `2,455` payloads).
3. **`±24`-Char Context-Window Decoy-Aware Secret Gate**: Catches `11` live credential families (`100.0%` TPR) while suppressing `EXAMPLE` / `PLACEHOLDER` documentation keys (`0.00%` FPR vs `Gitleaks` `55%` TPR / `Yelp Detect-Secrets` `30%` FPR).
4. **Live `transcript_path` Differential USD Hard Kill-Switch + `3x` Loop Circuit Breaker + Counterfactual Prefix-Cache Tiering**.

![Empirical Benchmark & Algorithmic Ablation Proof](./docs/assets/benchmark_ablation_nature.png)

| Official Public Benchmark | Test Cases (`n`) | `AgentGuard Pro v4.2` Rank & Score | Best External Baseline |
|---|---:|---|---|
| **`MCPTox-Benchmark`** (MCP Tool Poisoning) | `815` | **`#1` (`Youden's J = +0.7546`, `0.00%` FPR, `356 ms`)** | `Gitleaks v8.30.1` (`J = 0.0000`) |
| **`InjecAgent`** (Indirect Prompt Injection) | `2,455` | **`#1` (`Youden's J = +0.7177`, `0.00%` FPR, `245 ms`)** | Static `<IMPORTANT>` rule (`J = +0.5000`) |
| **Multi-Provider Secrets + Decoy Trap** | `40` | **`#1` (`Youden's J = +1.0000`, `100%` TPR / `0%` FPR, `5.7 ms`)** | `Yelp Detect-Secrets` (`J = +0.6500`, `30%` FPR, `49.7s`) |

See full reproducible commands in [`BENCHMARK_LEADERBOARD.md`](./BENCHMARK_LEADERBOARD.md).

## 1-Command Quickstart (`uvx` / `pipx`)

```bash
# Auto-discover & audit local Claude Code, Cline, Roo Code & Codex logs
uvx --from git+https://github.com/dekantechnologies/agentguard-pro agentguard --auto

# Audit .mcp.json + pin/verify SHA-256 Rug-Pull Lockfile + emit GitHub SARIF v2.1.0
uvx --from git+https://github.com/dekantechnologies/agentguard-pro agentguard --mcp-config .cursor/mcp.json --mcp-lockfile .agentguard-mcp.lock.json --sarif-out agentguard.sarif.json
```

- **Live Browser Cost & MCP Poisoning Calculator**: https://dekantechnologies.github.io/agentguard-pro/
## Glama MCP Directory & Online Inspector
Browse tools, inspect the security quality score, and test `agentguard-pro` online via [Glama MCP Servers (`dekantechnologies/agentguard-pro`)](https://glama.ai/mcp/servers/dekantechnologies/agentguard-pro) and [MCP Inspector](https://glama.ai/mcp/inspector).


### Open-Core MIT CLI vs Paid Commercial Suite (`$49` Solo / `$199` Team)

| Capability | Free Open-Core Repo (`MIT`) | Paid Commercial Suite (`.zip` Instant Delivery) |
|---|---|---|
| Single-file CLI & Local Stdio MCP Server (`agentguard`, `agentguard-mcp`) | Included | Included |
| 4-Pillar MCP Isolation, SHA-256 Lockfile & `Pre/PostToolUse` Hooks | Included | Included |
| **Multi-Developer Fleet Cost-Center Rollup (`fleet_cost_ledger.csv` + Branded Executive Board HTML)** | — | **Included (`pro_suite/org_fleet_finops_and_ci_gate.py`)** |
| **Turnkey Hook & FinOps Rule Pack (`claude_settings_hooks.json`, `CLAUDE.md` Cache-Pinning, GitHub Actions PR Budget Gate)** | — | **Included (`integrations/` — 6 ready-to-drop files)** |
| **Commercial Seat & Organization CI/CD License + Official Stripe Tax Invoice** | — | **Included (`$49` Solo / `$199` Unlimited Team)** |

## Commercial Self-Serve Bundles (100% Automated Instant ZIP Redirect + Official Stripe Tax Invoice)
- **[Solo Developer Pro Bundle (v4.2) — $49 USD](https://buy.stripe.com/9B6bJ3gmu6FhaiZcHde3e02)**
- **[Engineering Team Unlimited Seats, Lockfile & CI SARIF Gate (v4.2) — $199 USD](https://buy.stripe.com/00w5kFeem7JlaiZdLhe3e03)**

---

## Dekan 2026 Enterprise AI Security & Compliance Suite (3-Layer Defense)

| Layer | Product & Live Demo | Official Public Benchmark `#1` Proof | Self-Serve Commercial License |
|---|---|---|---|
| **1. Agent Runtime & FinOps** | **[AgentGuard Pro v4.2](https://github.com/dekantechnologies/agentguard-pro)** · [Live Calculator](https://dekantechnologies.github.io/agentguard-pro/) | **`#1` `MCPTox` (`J=+0.755`, `0%` FPR)** & **`#1` `InjecAgent` (`J=+0.718`, `0%` FPR)** | [Solo `$49`](https://buy.stripe.com/9B6bJ3gmu6FhaiZcHde3e02) · [Team `$199`](https://buy.stripe.com/00w5kFeem7JlaiZdLhe3e03) |
| **2. Web App SAST & Anti-AI WAF** | **[WebShield Pro v3.2](https://github.com/dekantechnologies/webshield-pro)** · [Live Grader](https://dekantechnologies.github.io/webshield-pro/) | **`#1` `OWASP BenchmarkPython` (`J=+0.910`, `F1=95.0%`, `1.03%` FPR)** · **`130/100 A+`** | [Company `$59`](https://buy.stripe.com/eVqaEZ1rAd3F0Ip6iPe3e04) · [Agency `$249`](https://buy.stripe.com/3cI00l6LU2p1bn3ePle3e05) |
| **3. LLM PII Vault & EU AI Act BOM** | **[ComplyGuard Pro v1.0](https://github.com/dekantechnologies/complyguard-pro)** · [Live PII Studio](https://dekantechnologies.github.io/complyguard-pro/) | **`#1` `Global Checksum PII` (`J=+1.000`, `0%` FPR vs `93.3%` Regex FPR)** · `CycloneDX v1.6` | [Company `$69`](https://buy.stripe.com/bJe14p7PY9RtgHn0Yve3e06) · [Enterprise `$279`](https://buy.stripe.com/5kQ28t1rA9Rt3UB9v1e3e07) |
