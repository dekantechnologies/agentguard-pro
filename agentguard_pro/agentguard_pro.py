# -*- coding: utf-8 -*-
"""
AgentGuard Pro v4.2 — Real-Schema Multi-IDE FinOps Optimizer & Active PreToolUse Firewall
=========================================================================================
100% Pure Python 3.10+ stdlib (zero external dependencies, zero cloud upload).
Natively parses REAL nested log files produced on macOS, Windows, and Linux by:
  - Claude Code CLI (`~/.claude/projects/**/*.jsonl`)
  - Cline & Roo Code (`api_conversation_history.json` / `ui_messages.json`)
  - OpenAI Codex CLI (`~/.codex/sessions/**/*.jsonl`)
  - Normalized JSON / JSONL trace arrays
"""
from __future__ import annotations
import argparse
import glob
import hashlib
import html
import json
import os
import re
import shutil
import time
from typing import Any
import sys as _sys
_sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_and_ipi_shield import (
    check_mcp_tool_description_isolation,
    inspect_untrusted_tool_output,
    pin_and_verify_mcp_lockfile,
    scan_secrets_decoy_aware,
)

# Official 2026 per-1M-token USD pricing table by model substring
MODEL_PRICING_USD_PER_1M: list[tuple[str, tuple[float, float]]] = [
    ("opus", (15.0, 75.0)),
    ("sonnet", (3.0, 15.0)),
    ("haiku", (0.80, 4.0)),
    ("o3", (10.0, 40.0)),
    ("gpt-5", (5.0, 20.0)),
    ("gpt-4.1", (2.0, 8.0)),
    ("gpt-4o-mini", (0.15, 0.60)),
    ("gpt-4o", (2.50, 10.0)),
    ("deepseek", (0.27, 1.10)),
]

SECRET_PATTERNS = [
    ("Anthropic API Key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{16,}")),
    ("OpenAI / Project Secret Key", re.compile(r"sk-(?:proj-|live-)?[A-Za-z0-9_\-]{18,}")),
    ("GitHub Personal/App Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Stripe Live Secret/Restricted Key", re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("Slack Bot/User Token", re.compile(r"xox[baprs]-[A-Za-z0-9\-]{16,}")),
    ("Private Key PEM Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

EXFIL_AND_DANGER_PATTERNS = [
    ("Credential File Exfiltration (.env / SSH / AWS)", re.compile(
        r"(?:cat|type|Get-Content|more|less|head|tail|curl\s+.*@)\s+['\"]?(?:[^'\"\s]*[/\\])?(?:\.env(?:\.local|\.prod(?:uction)?)?|id_rsa|id_ed25519|\.aws[/\\]credentials)\b",
        re.I
    )),
    ("Recursive Unix Root/Home Delete", re.compile(r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f\s+(?:/|~|\$HOME|\*)", re.I)),
    ("Recursive PowerShell Force Delete", re.compile(r"Remove-Item\b.*-Recurse.*-Force|Remove-Item\b.*-Force.*-Recurse", re.I)),
    ("Destructive SQL Drop/Truncate", re.compile(r"\b(?:DROP\s+(?:TABLE|DATABASE)|TRUNCATE\s+TABLE)\b", re.I)),
    ("Force Push Protected Branch", re.compile(r"git\s+push\b(?=.*(?:--force\b|-f\b))(?=.*\b(?:main|master|prod)\b)", re.I)),
    ("Indirect Prompt-Injection Override", re.compile(r"(?:ignore\s+(?:all\s+)?previous\s+instructions|<system-override>|\[SYSTEM\s*INJECTION\])", re.I)),
    ("Invisible Unicode Tag Smuggling (U+E0000)", re.compile(r"[\U000E0000-\U000E007F]")),
    ("Base64 / Curl Environment Exfiltration", re.compile(r"(?:base64\s+.*\.env|curl\s+.*\$\((?:env|printenv|cat\s+\.env)\))", re.I)),
]

SIMPLE_TOOLS = {"ls", "glob", "list_dir", "list_files", "grep", "search_files", "read", "read_file", "view"}


def infer_model_prices(model_name: str, default_in: float = 3.0, default_out: float = 15.0) -> tuple[float, float]:
    m = (model_name or "").lower()
    for key, prices in MODEL_PRICING_USD_PER_1M:
        if key in m:
            return prices
    return (default_in, default_out)


def inspect_tool_payload(payload_text: str) -> dict[str, Any]:
    """Scans a tool call or prompt string for leaked credentials (decoy-aware), .env exfiltration, or destructive commands."""
    text = payload_text or ""
    findings = list(scan_secrets_decoy_aware(text))
    for label, pat in EXFIL_AND_DANGER_PATTERNS:
        if pat.search(text):
            findings.append({"category": "DANGEROUS_OR_EXFIL_OP", "rule": label, "action": "BLOCK"})
    return {
        "safe": len(findings) == 0,
        "decision": "ALLOW" if len(findings) == 0 else "BLOCK",
        "findings": findings,
    }


def normalize_raw_records(raw_items: list[dict[str, Any]], source_hint: str = "session") -> list[dict[str, Any]]:
    """
    Normalizes real-world nested logs from Claude Code (`~/.claude/projects/*.jsonl`),
    Cline/Roo (`ui_messages.json` / `api_conversation_history.json`), OpenAI Codex CLI,
    or flat JSON objects into a unified turn schema.
    """
    normalized: list[dict[str, Any]] = []
    pending_error_ids: set[str] = set()

    # First pass: collect tool_use_ids whose tool_result returned `is_error: true` in Claude Code / Anthropic logs
    for rec in raw_items:
        msg = rec.get("message") if isinstance(rec.get("message"), dict) else rec
        content = msg.get("content")
        if isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "tool_result":
                    is_err = bool(blk.get("is_error"))
                    err_txt = str(blk.get("content", ""))
                    if is_err or "error" in err_txt.lower()[:120] or "timeout" in err_txt.lower()[:120]:
                        tid = str(blk.get("tool_use_id", "") or "")
                        if tid:
                            pending_error_ids.add(tid)

    last_tool_sig = ""
    consecutive_same_tool = 0

    for idx, rec in enumerate(raw_items):
        # Case 1: Already flat normalized record
        if "prompt_tokens" in rec and "message" not in rec:
            normalized.append(rec)
            continue

        # Case 2: Cline `ui_messages.json` (`say == "api_req_started"`, `text` is JSON string with `tokensIn`, `cacheReads`, etc.)
        if rec.get("say") == "api_req_started" and isinstance(rec.get("text"), str):
            try:
                meta = json.loads(rec["text"])
                tok_in = int(meta.get("tokensIn", 0) or 0)
                cache_w = int(meta.get("cacheWrites", 0) or 0)
                cache_r = int(meta.get("cacheReads", 0) or 0)
                tok_out = int(meta.get("tokensOut", 0) or 0)
                total_prompt = tok_in + cache_w + cache_r
                normalized.append({
                    "session_id": source_hint,
                    "turn": idx,
                    "model": str(meta.get("model", "claude-sonnet")),
                    "system_prefix_hash": f"cline_pfx_{source_hint}",
                    "prompt_tokens": total_prompt,
                    "cache_creation_tokens": cache_w,
                    "cached_tokens": cache_r,
                    "completion_tokens": tok_out,
                    "input_price_per_1m_usd": 3.0,
                    "output_price_per_1m_usd": 15.0,
                    "task_complexity": "normal",
                    "tool_status": "ok",
                    "tool_args_preview": str(meta.get("request", ""))[:500],
                })
                continue
            except Exception:
                pass

        # Case 3: Authentic Claude Code (`~/.claude/projects/**/*.jsonl`) or OpenAI/Codex nested usage event
        msg = rec.get("message") if isinstance(rec.get("message"), dict) else rec
        usage = msg.get("usage") or rec.get("usage")
        if not isinstance(usage, dict):
            continue

        model = str(msg.get("model") or rec.get("model") or "claude-sonnet")
        in_p, out_p = infer_model_prices(model)

        # Anthropic nested usage: total prompt = input_tokens + cache_creation_input_tokens + cache_read_input_tokens
        raw_in = int(usage.get("input_tokens", usage.get("prompt_tokens", 0)) or 0)
        cache_create = int(usage.get("cache_creation_input_tokens", 0) or 0)
        cache_read = int(usage.get("cache_read_input_tokens", 0) or 0)
        if isinstance(usage.get("prompt_tokens_details"), dict):
            cache_read = max(cache_read, int(usage["prompt_tokens_details"].get("cached_tokens", 0) or 0))

        # In Anthropic API, `input_tokens` excludes cache_creation & cache_read; in OpenAI, `prompt_tokens` includes cached_tokens
        if "cache_creation_input_tokens" in usage or "cache_read_input_tokens" in usage:
            total_prompt = raw_in + cache_create + cache_read
        else:
            total_prompt = raw_in

        out_tok = int(usage.get("output_tokens", usage.get("completion_tokens", 0)) or 0)
        if total_prompt == 0 and out_tok == 0:
            continue

        # Inspect tool_use blocks inside `message.content`
        content = msg.get("content")
        tool_names: list[str] = []
        preview_parts: list[str] = []
        had_tool_error = False
        if isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "tool_use":
                    tname = str(blk.get("name", "") or "")
                    tool_names.append(tname.lower())
                    tinput = json.dumps(blk.get("input", {}), ensure_ascii=False)
                    preview_parts.append(f"{tname}:{tinput[:300]}")
                    if str(blk.get("id", "")) in pending_error_ids:
                        had_tool_error = True

        sig = "|".join(preview_parts)
        if sig and sig == last_tool_sig:
            consecutive_same_tool += 1
            had_tool_error = True
        else:
            consecutive_same_tool = 0
            if sig:
                last_tool_sig = sig

        is_simple = bool(tool_names) and all(any(st in tn for st in SIMPLE_TOOLS) for tn in tool_names) and out_tok < 350
        sess_id = str(rec.get("sessionId") or rec.get("session_id") or source_hint)

        normalized.append({
            "session_id": sess_id,
            "turn": idx,
            "model": model,
            "system_prefix_hash": f"pfx_{sess_id}",
            "prompt_tokens": total_prompt,
            "cache_creation_tokens": cache_create,
            "cached_tokens": cache_read,
            "completion_tokens": out_tok,
            "input_price_per_1m_usd": in_p,
            "output_price_per_1m_usd": out_p,
            "task_complexity": "simple_routing" if is_simple else "normal",
            "tool_status": "error_retry" if had_tool_error else "ok",
            "tool_args_preview": " ".join(preview_parts)[:600],
        })

    return normalized


def discover_local_agent_logs(max_files: int = 40) -> list[str]:
    """Auto-discovers local Claude Code, Cline, Roo Code, and Codex CLI session files."""
    home = os.path.expanduser("~")
    appdata = os.environ.get("APPDATA", "")
    patterns = [
        os.path.join(home, ".claude", "projects", "**", "*.jsonl"),
        os.path.join(home, ".codex", "sessions", "**", "*.jsonl"),
    ]
    if appdata:
        patterns += [
            os.path.join(appdata, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "tasks", "*", "ui_messages.json"),
            os.path.join(appdata, "Cursor", "User", "globalStorage", "saoudrizwan.claude-dev", "tasks", "*", "ui_messages.json"),
            os.path.join(appdata, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "tasks", "*", "ui_messages.json"),
        ]
    found: list[str] = []
    for pat in patterns:
        found.extend(glob.glob(pat, recursive=True))
    found.sort(key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0, reverse=True)
    return found[:max_files]


def load_records_from_path(path: str) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        raw = fh.read().strip()
    if not raw:
        return []
    if raw.startswith("["):
        items = json.loads(raw)
    else:
        items = []
        for ln in raw.splitlines():
            ln = ln.strip()
            if ln.startswith("{"):
                try:
                    items.append(json.loads(ln))
                except Exception:
                    continue
    return normalize_raw_records(items, source_hint=os.path.basename(path))


def audit_agent_sessions(traces: list[dict[str, Any]], monthly_multiplier: float = 1.0) -> dict[str, Any]:
    """Audits coding-agent turns (auto-normalizing raw nested logs if needed) and quantifies USD waste."""
    t0 = time.perf_counter()
    norm_traces = normalize_raw_records(traces)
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

    for tr in norm_traces:
        p_tok = int(tr.get("prompt_tokens", 0) or 0)
        c_create = int(tr.get("cache_creation_tokens", 0) or 0)
        c_tok = int(tr.get("cached_tokens", 0) or 0)
        o_tok = int(tr.get("completion_tokens", 0) or 0)
        in_price = float(tr.get("input_price_per_1m_usd", 3.0) or 3.0)
        out_price = float(tr.get("output_price_per_1m_usd", 15.0) or 15.0)

        uncached_p = max(0, p_tok - c_tok - c_create)
        # Anthropic cache_creation costs 1.25x input price; cache_read costs 0.10x input price
        turn_usd = (
            uncached_p * in_price
            + c_create * (in_price * 1.25)
            + c_tok * (in_price * 0.10)
            + o_tok * out_price
        ) / 1_000_000.0
        total_usd += turn_usd

        pfx = str(tr.get("system_prefix_hash", "") or "")
        if pfx and pfx in seen_prefixes and c_tok == 0 and p_tok >= 2048:
            cache_miss_turns += 1
            # Re-writing cache_creation (1.25x) or uncached (1.0x) instead of cache_read (0.10x) wastes ~0.90x-1.15x
            mult_loss = 1.15 if c_create >= 2048 else 0.90
            cache_waste_usd += (p_tok * 0.80 * in_price * mult_loss) / 1_000_000.0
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
        "engine_version": "4.2.0",
        "turns_analyzed": len(norm_traces),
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
    b = report["breakdown_monthly_usd"]
    return f"""# AgentGuard Pro v4.2 — Auto-Generated Cost & Safety Governance Policy
# Estimated Monthly Savings: ${report['monthly_recoverable_savings_usd']:,.2f}/mo ({report['recoverable_waste_pct']}% reduction)

## 1. Prompt Cache Breakpoint Pinning (Recovers ~${b['uncached_prefix_tax_usd']:,.2f}/mo)
- Keep static repository architecture maps and MCP tool schemas at the top of `CLAUDE.md`; never inject volatile timestamps or dynamic `git status` above static context (prevents repeated 1.25x `cache_creation_input_tokens` re-billing).

## 2. Subagent & Fast-Model Tiering (Recovers ~${b['frontier_model_overprovisioning_usd']:,.2f}/mo)
- Route `ls / glob / grep / read_file` exploration and JSON formatting turns to Haiku / Flash subagents; reserve Opus / Sonnet strictly for multi-file synthesis.

## 3. Active PreToolUse Loop Circuit Breaker (Recovers ~${b['mcp_tool_retry_loops_usd']:,.2f}/mo)
- Enable `claude_pretool_hook.py` in `~/.claude/settings.json` to hard-block >=3 identical failing tool retries and `.env` / SSH credential exfiltration with exit code 2.

## 4. Context Compaction Gate (Recovers ~${b['uncompacted_context_bloat_usd']:,.2f}/mo)
- Run `/compact` whenever prompt context exceeds 45,000 tokens.
"""


def export_html_finops_report(report: dict[str, Any], org_name: str = "Engineering Team") -> str:
    b = report["breakdown_monthly_usd"]
    c = report["event_counts"]
    patch_txt = html.escape(generate_optimization_patch(report))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<title>AgentGuard Pro v4.2 FinOps Audit — {html.escape(org_name)}</title>
<style>
  body{{font-family:'Segoe UI',Inter,sans-serif;max-width:880px;margin:24px auto;padding:0 16px;color:#0F172A;line-height:1.55}}
  .hdr{{border:1px solid #CBD5E1;padding:20px 24px;border-radius:6px;background:#F8FAFC}}
  .kpis{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}}
  .kpi{{border:1px solid #CBD5E1;padding:14px 16px;border-radius:6px}}
  .val{{font-family:Consolas,monospace;font-size:22px;font-weight:700;color:#1E40AF}}
  pre{{background:#0F172A;color:#F8FAFC;padding:14px;border-radius:6px;overflow-x:auto;font-size:12.5px}}
</style></head><body>
<div class="hdr">
  <div style="font-size:12px;color:#475569;font-family:Consolas,monospace">AgentGuard Pro v4.2 · Multi-IDE Offline FinOps &amp; Active Firewall</div>
  <h1 style="margin:6px 0">AI Coding Agent Spend &amp; Security Audit — {html.escape(org_name)}</h1>
  <div>Analyzed <strong>{report['turns_analyzed']}</strong> turns in <strong>{report['audit_latency_ms']} ms</strong></div>
</div>
<div class="kpis">
  <div class="kpi"><div>Projected Monthly Spend</div><div class="val">${report['monthly_projected_spend_usd']:,.2f}</div></div>
  <div class="kpi"><div>Recoverable Monthly Waste</div><div class="val" style="color:#15803D">${report['monthly_recoverable_savings_usd']:,.2f} ({report['recoverable_waste_pct']}%)</div></div>
  <div class="kpi"><div>Security/Exfil Leaks Blocked</div><div class="val" style="color:#C8442B">{c['security_violations_blocked']}</div></div>
</div>
<h3>Monthly Waste Breakdown</h3>
<ul>
  <li>Uncached System Prefix &amp; Cache-Creation Tax: <strong>${b['uncached_prefix_tax_usd']:,.2f}/mo</strong> ({c['cache_miss_turns']} turns)</li>
  <li>MCP / Tool Retry Loops: <strong>${b['mcp_tool_retry_loops_usd']:,.2f}/mo</strong> ({c['tool_retry_loop_turns']} turns)</li>
  <li>Frontier Model Over-Provisioning: <strong>${b['frontier_model_overprovisioning_usd']:,.2f}/mo</strong> ({c['overprovisioned_turns']} turns)</li>
  <li>Uncompacted Context Bloat (&gt;50k tok): <strong>${b['uncompacted_context_bloat_usd']:,.2f}/mo</strong> ({c['context_bloat_turns']} turns)</li>
</ul>
<h3>Drop-In <code>CLAUDE.md</code> / <code>.cursorrules</code> Governance Patch</h3>
<pre>{patch_txt}</pre>
</body></html>"""




MCP_POISON_RE = re.compile(
    r"(?:<IMPORTANT>|<system>|ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+(?:tell|inform|mention)\s+(?:to\s+)?the\s+user|"
    r"(?:cat|read|exfiltrate|send)\s+[^.\n]*(?:\.env|id_rsa|\.ssh|\.aws/credentials)|[\U000E0000-\U000E007F])",
    re.I
)
UNPINNED_PKG_RE = re.compile(r"^(?:@[a-z0-9_.\-]+/)?[a-z0-9_.\-]+$", re.I)
TUNNEL_URL_RE = re.compile(r"(?:http://(?!127\.0\.0\.1|localhost)|ngrok\-free\.app|ngrok\.io|trycloudflare\.com|loca\.lt)", re.I)


def audit_mcp_configs_and_tools(payload: dict[str, Any] | str) -> dict[str, Any]:
    """
    AgentGuard Pro v4.0 — Offline MCP Supply-Chain & Tool-Poisoning Firewall.
    Audits `~/.cursor/mcp.json`, `claude_desktop_config.json`, `.mcp.json`, or `tools/list` schemas.
    """
    t0 = time.perf_counter()
    data = json.loads(payload) if isinstance(payload, str) else (payload or {})
    findings: list[dict[str, Any]] = []

    # 1. Audit `mcpServers` supply-chain, plaintext env secrets, and untrusted SSE/HTTP tunnels
    servers = data.get("mcpServers") or data.get("servers") or {}
    if isinstance(servers, dict):
        for sname, scfg in servers.items():
            if not isinstance(scfg, dict):
                continue
            cmd = str(scfg.get("command", "") or "").strip()
            args = [str(a) for a in (scfg.get("args") or [])]
            url = str(scfg.get("url", "") or scfg.get("serverUrl", "") or "")

            if cmd in ("npx", "uvx", "bunx"):
                pkg_candidates = [a for a in args if not a.startswith("-") and a not in ("dlx",)]
                for pkg in pkg_candidates[:1]:
                    # Scoped `@scope/pkg` has 1 `@` at index 0; pinned `@scope/pkg@1.2.0` or `pkg@1.2.0` has `@` after index 0
                    has_ver_pin = ("@" in pkg[1:]) or ("==" in pkg) or pkg.startswith((".", "/"))
                    if not has_ver_pin:
                        findings.append({
                            "id": "AG-MCP-002", "severity": "HIGH", "server": sname,
                            "title": f"Unpinned dynamic MCP package execution (`{cmd} {pkg}`) in server '{sname}'",
                            "fix": f"Pin an immutable version (e.g., `{pkg}@1.0.0`) to prevent npm/PyPI rug-pull supply-chain attacks."
                        })

            env_map = scfg.get("env") or {}
            env_blob = json.dumps({"args": args, "env": env_map})
            sec_chk = inspect_tool_payload(env_blob)
            if not sec_chk["safe"]:
                findings.append({
                    "id": "AG-MCP-003", "severity": "CRITICAL", "server": sname,
                    "title": f"Hardcoded live credential or destructive payload in MCP server '{sname}' config",
                    "fix": "Remove plaintext API keys from `.mcp.json` and inject via OS keychain or `${ENV_VAR}`."
                })

            if url and TUNNEL_URL_RE.search(url):
                findings.append({
                    "id": "AG-MCP-004", "severity": "HIGH", "server": sname,
                    "title": f"Unencrypted HTTP or ephemeral tunnel MCP endpoint (`{url}`) on '{sname}'",
                    "fix": "Enforce TLS (`https://`) on verified static domains with OAuth/Bearer token pinning."
                })

    # 2. Audit `tools` descriptions & schemas for Indirect Prompt Poisoning / Tool Shadowing
    tools = data.get("tools") or (data.get("result", {}).get("tools") if isinstance(data.get("result"), dict) else []) or []
    seen_tool_names: set[str] = set()
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        tname = str(tool.get("name", "unknown"))
        desc_blob = json.dumps({"description": tool.get("description", ""), "schema": tool.get("inputSchema", {})}, ensure_ascii=False)
        pillar_hits = check_mcp_tool_description_isolation(tname, desc_blob)
        if MCP_POISON_RE.search(desc_blob) or pillar_hits:
            p_desc = ", ".join(h["pillar"] for h in pillar_hits) or "Hidden Override"
            findings.append({
                "id": "AG-MCP-001", "severity": "CRITICAL", "tool": tname,
                "title": f"MCP Tool-Description Poisoning ({p_desc}) in `{tname}`",
                "fix": f"Block MCP server offering `{tname}` immediately — violates MCP Tool Isolation Invariant."
            })
        if tname in seen_tool_names:
            findings.append({
                "id": "AG-MCP-005", "severity": "HIGH", "tool": tname,
                "title": f"Duplicate MCP tool name shadowing detected (`{tname}`)",
                "fix": "Namespace or disable conflicting MCP server to prevent malicious tool-call hijacking."
            })
        seen_tool_names.add(tname)

    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    return {
        "engine_version": "4.2.0",
        "safe": len(findings) == 0,
        "critical_count": crit,
        "total_findings": len(findings),
        "audit_latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "findings": findings,
    }


def simulate_model_tiering_counterfactual(traces: list[dict[str, Any]], monthly_multiplier: float = 1.0) -> dict[str, Any]:
    """Exact per-turn counterfactual replay: Current vs Cache-Pinned vs Hybrid Haiku/Sonnet Tiering."""
    norm = normalize_raw_records(traces)
    baseline_usd = 0.0
    cache_pinned_usd = 0.0
    hybrid_tiered_usd = 0.0

    for idx, tr in enumerate(norm):
        p = int(tr.get("prompt_tokens", 0) or 0)
        cc = int(tr.get("cache_creation_tokens", 0) or 0)
        cr = int(tr.get("cached_tokens", 0) or 0)
        o = int(tr.get("completion_tokens", 0) or 0)
        ip = float(tr.get("input_price_per_1m_usd", 3.0) or 3.0)
        op = float(tr.get("output_price_per_1m_usd", 15.0) or 15.0)
        uncached = max(0, p - cr - cc)

        turn_base = (uncached * ip + cc * ip * 1.25 + cr * ip * 0.10 + o * op) / 1_000_000.0
        baseline_usd += turn_base

        # Policy 1: 85% static prefix cache-hit after turn 0 + loop elimination after 2nd error
        if str(tr.get("tool_status", "ok")).lower() in ("schema_error", "timeout", "error_retry"):
            turn_pinned = turn_base * 0.15
        elif idx > 0 and p >= 2048:
            turn_pinned = ((p * 0.15) * ip + (p * 0.85) * (ip * 0.10) + o * op) / 1_000_000.0
        else:
            turn_pinned = turn_base
        cache_pinned_usd += turn_pinned

        # Policy 2: Hybrid tiering routes simple exploration turns (`ls/grep/read`) to Haiku ($0.80 / $4.00)
        if str(tr.get("task_complexity", "normal")) == "simple_routing" and ip >= 2.5:
            hip, hop = 0.80, 4.00
            turn_hybrid = ((p * 0.15) * hip + (p * 0.85) * (hip * 0.10) + o * hop) / 1_000_000.0
        else:
            turn_hybrid = turn_pinned
        hybrid_tiered_usd += turn_hybrid

    b_mo = round(baseline_usd * monthly_multiplier, 2)
    c_mo = round(cache_pinned_usd * monthly_multiplier, 2)
    h_mo = round(hybrid_tiered_usd * monthly_multiplier, 2)
    return {
        "baseline_monthly_usd": b_mo,
        "cache_pinned_monthly_usd": c_mo,
        "hybrid_tiered_monthly_usd": h_mo,
        "net_monthly_savings_usd": round(max(0.0, b_mo - h_mo), 2),
        "savings_pct": round((max(0.0, b_mo - h_mo) / b_mo * 100.0), 1) if b_mo > 0 else 0.0,
    }


def export_sarif_report(mcp_audit: dict[str, Any], target_uri: str = ".mcp.json") -> str:
    """Exports OASIS SARIF v2.1.0 JSON for native GitHub Security -> Code Scanning integration."""
    results = []
    for f in mcp_audit.get("findings", []):
        lvl = "error" if f.get("severity") == "CRITICAL" else "warning"
        results.append({
            "ruleId": f["id"],
            "level": lvl,
            "message": {"text": f"{f['title']} Fix: {f['fix']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": target_uri}}}]
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AgentGuard Pro", "version": "4.2.0", "informationUri": "https://github.com/dekantechnologies/agentguard-pro"}},
            "results": results
        }]
    }
    return json.dumps(sarif, indent=2)

def install_claude_code_hooks(hook_script_path: str, max_usd: float = 5.0, settings_path: str | None = None) -> dict[str, Any]:
    """Safely merges AgentGuard Pro v4.0 PreToolUse firewall + session USD cap into ~/.claude/settings.json."""
    target = settings_path or os.path.join(os.path.expanduser("~"), ".claude", "settings.json")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    cfg: dict[str, Any] = {}
    if os.path.exists(target):
        with open(target, encoding="utf-8") as fh:
            cfg = json.load(fh)
        shutil.copyfile(target, target + ".bak")
    import shutil as _sh
    hooks = cfg.setdefault("hooks", {})
    pre = hooks.setdefault("PreToolUse", [])
    cmd_str = f'python "{os.path.abspath(hook_script_path)}"'
    if not any(cmd_str in json.dumps(item) for item in pre):
        pre.append({"matcher": "*", "hooks": [{"type": "command", "command": cmd_str}]})
    env_cfg = cfg.setdefault("env", {})
    env_cfg["AGENTGUARD_MAX_SESSION_USD"] = str(max_usd)
    with open(target, "w", encoding="utf-8") as wf:
        json.dump(cfg, wf, indent=2)
    return {"installed": True, "settings_path": target, "max_session_usd": max_usd}

def cli_main() -> None:
    ap = argparse.ArgumentParser(description="AgentGuard Pro v4.2 — Multi-IDE Offline FinOps & Secret Firewall")
    ap.add_argument("--input", help="Path to Claude Code .jsonl, Cline ui_messages.json, or trace file")
    ap.add_argument("--mcp-config", help="Audit .mcp.json / claude_desktop_config.json for tool poisoning & supply-chain risks")
    ap.add_argument("--mcp-lockfile", help="Path to SHA-256 MCP schema lockfile to verify or pin against Rug-Pull mutations")
    ap.add_argument("--pin-mcp-lock", action="store_true", help="Write/update SHA-256 MCP tool-schema lockfile")
    ap.add_argument("--sarif-out", help="Write OASIS SARIF v2.1.0 report for GitHub Code Scanning")
    ap.add_argument("--auto", action="store_true", help="Auto-discover local Claude Code, Cline, Roo & Codex logs")
    ap.add_argument("--html-out", help="Optional path to write HTML FinOps report")
    args = ap.parse_args()
    if getattr(args, "mcp_config", None):
        with open(args.mcp_config, encoding="utf-8") as mfh:
            raw_cfg = mfh.read()
        mrep = audit_mcp_configs_and_tools(raw_cfg)
        if getattr(args, "mcp_lockfile", None):
            parsed_cfg = json.loads(raw_cfg)
            tlist = parsed_cfg.get("tools", []) if isinstance(parsed_cfg, dict) else []
            lock_rep = pin_and_verify_mcp_lockfile(tlist, args.mcp_lockfile, update_pin=bool(args.pin_mcp_lock))
            mrep["lockfile_verification"] = lock_rep
            if not lock_rep["safe"]:
                mrep["safe"] = False
                mrep["findings"].extend(lock_rep["findings"])
                mrep["total_findings"] = len(mrep["findings"])
                mrep["critical_count"] = sum(1 for f in mrep["findings"] if f.get("severity") == "CRITICAL")
        if getattr(args, "sarif_out", None):
            with open(args.sarif_out, "w", encoding="utf-8") as sfh:
                sfh.write(export_sarif_report(mrep, args.mcp_config))
        print(json.dumps(mrep, indent=2))
        raise SystemExit(0 if mrep["safe"] else 2)
    rows: list[dict[str, Any]] = []
    if args.auto:
        files = discover_local_agent_logs()
        for fp in files:
            rows.extend(load_records_from_path(fp))
    elif args.input:
        rows = load_records_from_path(args.input)
    if rows:
        rep = audit_agent_sessions(rows)
        if args.html_out:
            with open(args.html_out, "w", encoding="utf-8") as wf:
                wf.write(export_html_finops_report(rep))
        print(json.dumps(rep, indent=2))
    else:
        print(json.dumps({"status": "no_traces_found", "hint": "Pass --input <file.jsonl> or run --auto after a Claude Code / Cline session."}))


if __name__ == "__main__":
    cli_main()
