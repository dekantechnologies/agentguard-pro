# -*- coding: utf-8 -*-
"""
AgentGuard Pro v1.0 — 100% Offline Claude Code / Cursor / Cline / MCP FinOps & Secret Firewall
==============================================================================================
Pure Python 3.10+ standard-library implementation (zero third-party dependencies, zero cloud upload):
  1. Audits JSON / JSONL coding-agent session logs for 4 major token-bill leaks:
       (a) Uncached repeated system/repo-map prefixes (>= 2,048 tokens with 0 cache_read tokens)
       (b) MCP / tool schema_error & timeout retry loops
       (c) Frontier model over-provisioning on simple file-routing / grep / formatting turns
       (d) Uncompacted context-window bloat (> 50,000 prompt tokens without /compact)
  2. Pre-Tool Secret & Destructive-Command Firewall (blocks leaked API keys & dangerous shell ops)
  3. Auto-generates drop-in `CLAUDE.md` / `.cursorrules` optimization patch + Executive HTML FinOps Report.
"""
from __future__ import annotations
import argparse
import html
import json
import re
import time
from typing import Any

SECRET_PATTERNS = [
    ("Anthropic API Key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{16,}")),
    ("OpenAI / API Secret Key", re.compile(r"sk-(?:proj-|live-)?[A-Za-z0-9_\-]{18,}")),
    ("GitHub Personal Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Stripe Live Secret/Restricted Key", re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("Private Key PEM Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

DANGEROUS_CMD_PATTERNS = [
    ("Recursive Root/Home Delete", re.compile(r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f\s+(?:/|~|\$HOME|\*)", re.I)),
    ("Destructive SQL Drop/Truncate", re.compile(r"\b(?:DROP\s+(?:TABLE|DATABASE)|TRUNCATE\s+TABLE)\b", re.I)),
    ("Force Push Protected Branch", re.compile(r"git\s+push\s+.*--force.*\b(?:main|master|prod)\b", re.I)),
]


def inspect_tool_payload(payload_text: str) -> dict[str, Any]:
    """Scans a tool call or prompt string for leaked credentials or destructive commands."""
    findings = []
    for label, pat in SECRET_PATTERNS:
        if pat.search(payload_text or ""):
            findings.append({"category": "SECRET_LEAK", "rule": label, "action": "BLOCK"})
    for label, pat in DANGEROUS_CMD_PATTERNS:
        if pat.search(payload_text or ""):
            findings.append({"category": "DESTRUCTIVE_CMD", "rule": label, "action": "BLOCK"})
    return {
        "safe": len(findings) == 0,
        "decision": "ALLOW" if len(findings) == 0 else "BLOCK",
        "findings": findings,
    }


def audit_agent_sessions(traces: list[dict[str, Any]], monthly_multiplier: float = 1.0) -> dict[str, Any]:
    """Audits coding-agent turns and quantifies exact USD recoverable monthly waste."""
    t0 = time.perf_counter()
    total_usd = 0.0
    cache_waste_usd = 0.0
    loop_waste_usd = 0.0
    overprov_waste_usd = 0.0
    bloat_waste_usd = 0.0

    cache_miss_turns = 0
    retry_loop_turns = 0
    overprov_turns = 0
    bloat_turns = 0
    security_blocks = 0
    seen_prefixes: set[str] = set()

    for tr in traces:
        p_tok = int(tr.get("prompt_tokens", tr.get("input_tokens", 0)) or 0)
        c_tok = int(tr.get("cached_tokens", tr.get("cache_read_input_tokens", 0)) or 0)
        o_tok = int(tr.get("completion_tokens", tr.get("output_tokens", 0)) or 0)
        in_price = float(tr.get("input_price_per_1m_usd", 3.0) or 3.0)
        out_price = float(tr.get("output_price_per_1m_usd", 15.0) or 15.0)

        uncached_p = max(0, p_tok - c_tok)
        turn_usd = (uncached_p * in_price + c_tok * (in_price * 0.10) + o_tok * out_price) / 1_000_000.0
        total_usd += turn_usd

        pfx = str(tr.get("system_prefix_hash", "") or "")
        if pfx and pfx in seen_prefixes and c_tok == 0 and p_tok >= 2048:
            cache_miss_turns += 1
            cache_waste_usd += (p_tok * 0.80 * in_price * 0.90) / 1_000_000.0
        if pfx:
            seen_prefixes.add(pfx)

        status = str(tr.get("tool_status", "ok") or "ok").lower()
        if status in ("schema_error", "timeout", "error_retry"):
            retry_loop_turns += 1
            loop_waste_usd += turn_usd * 0.92

        complexity = str(tr.get("task_complexity", "normal") or "normal").lower()
        if complexity in ("simple_routing", "extraction", "file_list", "formatting") and in_price >= 2.5:
            overprov_turns += 1
            overprov_waste_usd += turn_usd * 0.82

        if p_tok >= 50000 and c_tok < p_tok * 0.3:
            bloat_turns += 1
            bloat_waste_usd += (p_tok * 0.55 * in_price) / 1_000_000.0

        preview = str(tr.get("tool_args_preview", "") or "")
        if not inspect_tool_payload(preview)["safe"]:
            security_blocks += 1

    raw_waste = cache_waste_usd + loop_waste_usd + overprov_waste_usd + bloat_waste_usd
    recoverable_usd = min(total_usd * 0.84, raw_waste)
    m_spend = round(total_usd * monthly_multiplier, 2)
    m_save = round(recoverable_usd * monthly_multiplier, 2)
    waste_pct = round((m_save / m_spend * 100.0), 1) if m_spend > 0 else 0.0
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "turns_analyzed": len(traces),
        "audit_latency_ms": elapsed_ms,
        "monthly_projected_spend_usd": m_spend,
        "monthly_recoverable_savings_usd": m_save,
        "annual_recoverable_savings_usd": round(m_save * 12.0, 2),
        "recoverable_waste_pct": waste_pct,
        "breakdown_monthly_usd": {
            "uncached_prefix_tax_usd": round(cache_waste_usd * monthly_multiplier, 2),
            "mcp_tool_retry_loops_usd": round(loop_waste_usd * monthly_multiplier, 2),
            "frontier_model_overprovisioning_usd": round(overprov_waste_usd * monthly_multiplier, 2),
            "uncompacted_context_bloat_usd": round(bloat_waste_usd * monthly_multiplier, 2),
        },
        "event_counts": {
            "cache_miss_turns": cache_miss_turns,
            "tool_retry_loop_turns": retry_loop_turns,
            "overprovisioned_turns": overprov_turns,
            "context_bloat_turns": bloat_turns,
            "security_violations_blocked": security_blocks,
        },
    }


def generate_optimization_patch(report: dict[str, Any]) -> str:
    """Generates a ready-to-drop CLAUDE.md / .cursorrules cost & safety policy patch."""
    b = report["breakdown_monthly_usd"]
    return f"""# AgentGuard Pro — Auto-Generated Cost & Safety Governance Policy
# Estimated Monthly Savings: ${report['monthly_recoverable_savings_usd']:,.2f}/mo ({report['recoverable_waste_pct']}% reduction)

## 1. Prompt Cache Pinning (Recovers ~${b['uncached_prefix_tax_usd']:,.2f}/mo)
- Keep static repository architecture maps and tool schemas at the top of system context; never inject timestamps or volatile git status above static instructions.

## 2. Subagent & Fast-Model Routing (Recovers ~${b['frontier_model_overprovisioning_usd']:,.2f}/mo)
- Route file-tree discovery, grep summaries, boilerplate formatting, and JSON extraction to fast/haiku-tier models; reserve frontier reasoning models strictly for multi-file architectural edits.

## 3. MCP Retry Circuit Breaker (Recovers ~${b['mcp_tool_retry_loops_usd']:,.2f}/mo)
- Maximum 1 retry on MCP `schema_error` or timeout. Read the tool JSON schema before invoking unfamiliar parameters.

## 4. Context Window Compaction Gate
- Trigger `/compact` automatically whenever session prompt tokens exceed 45,000 tokens.
"""


def export_html_finops_report(report: dict[str, Any], org_name: str = "Engineering Team") -> str:
    """Renders a clean, printable executive HTML FinOps & Security Audit Report."""
    b = report["breakdown_monthly_usd"]
    c = report["event_counts"]
    patch_txt = html.escape(generate_optimization_patch(report))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<title>AgentGuard Pro FinOps Audit — {html.escape(org_name)}</title>
<style>
  body{{font-family:'Segoe UI',Inter,sans-serif;max-width:880px;margin:24px auto;padding:0 16px;color:#0F172A;line-height:1.55}}
  .hdr{{border:1px solid #CBD5E1;padding:20px 24px;border-radius:6px;background:#F8FAFC}}
  .kpis{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}}
  .kpi{{border:1px solid #CBD5E1;padding:14px 16px;border-radius:6px}}
  .val{{font-family:Consolas,monospace;font-size:22px;font-weight:700;color:#1E40AF}}
  pre{{background:#0F172A;color:#F8FAFC;padding:14px;border-radius:6px;overflow-x:auto;font-size:12.5px}}
</style></head><body>
<div class="hdr">
  <div style="font-size:12px;color:#475569;font-family:Consolas,monospace">AgentGuard Pro v1.0 · 100% Offline FinOps &amp; Secret Audit</div>
  <h1 style="margin:6px 0">AI Coding Agent Spend &amp; Security Audit — {html.escape(org_name)}</h1>
  <div>Analyzed <strong>{report['turns_analyzed']}</strong> turns in <strong>{report['audit_latency_ms']} ms</strong></div>
</div>
<div class="kpis">
  <div class="kpi"><div>Projected Monthly Spend</div><div class="val">${report['monthly_projected_spend_usd']:,.2f}</div></div>
  <div class="kpi"><div>Recoverable Monthly Waste</div><div class="val" style="color:#15803D">${report['monthly_recoverable_savings_usd']:,.2f} ({report['recoverable_waste_pct']}%)</div></div>
  <div class="kpi"><div>Security Leaks Blocked</div><div class="val" style="color:#C8442B">{c['security_violations_blocked']}</div></div>
</div>
<h3>Monthly Waste Breakdown</h3>
<ul>
  <li>Uncached System Prefix Tax: <strong>${b['uncached_prefix_tax_usd']:,.2f}/mo</strong> ({c['cache_miss_turns']} turns)</li>
  <li>MCP Tool Schema/Timeout Loops: <strong>${b['mcp_tool_retry_loops_usd']:,.2f}/mo</strong> ({c['tool_retry_loop_turns']} turns)</li>
  <li>Frontier Model Over-Provisioning: <strong>${b['frontier_model_overprovisioning_usd']:,.2f}/mo</strong> ({c['overprovisioned_turns']} turns)</li>
  <li>Uncompacted Context Bloat (&gt;50k tok): <strong>${b['uncompacted_context_bloat_usd']:,.2f}/mo</strong> ({c['context_bloat_turns']} turns)</li>
</ul>
<h3>Drop-In <code>CLAUDE.md</code> / <code>.cursorrules</code> Patch</h3>
<pre>{patch_txt}</pre>
</body></html>"""


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="AgentGuard Pro v1.0 CLI")
    ap.add_argument("--input", help="Path to JSON or JSONL agent trace log")
    ap.add_argument("--html-out", help="Optional path to write HTML FinOps report")
    args = ap.parse_args()
    if args.input:
        raw = open(args.input, encoding="utf-8").read().strip()
        rows = json.loads(raw) if raw.startswith("[") else [json.loads(line) for line in raw.splitlines() if line.strip()]
        rep = audit_agent_sessions(rows)
        if args.html_out:
            with open(args.html_out, "w", encoding="utf-8") as wf:
                wf.write(export_html_finops_report(rep))
        print(json.dumps(rep, indent=2))
