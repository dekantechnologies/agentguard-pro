# -*- coding: utf-8 -*-
"""AgentGuard Pro v3.0 — Standard JSON-RPC 2.0 MCP Server (stdio)"""
from __future__ import annotations
import json
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agentguard_pro import (
    audit_agent_sessions,
    audit_mcp_configs_and_tools,
    generate_optimization_patch,
    inspect_tool_payload,
    simulate_model_tiering_counterfactual,
)

TOOLS = [
    {
        "name": "audit_coding_agent_cost",
        "description": "Audits Claude Code, Cursor, Cline & Codex JSONL/JSON logs to quantify monthly USD waste, counterfactual tiering savings & CLAUDE.md patch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "traces": {"type": "array", "items": {"type": "object"}},
                "monthly_multiplier": {"type": "number"}
            },
            "required": ["traces"]
        }
    },
    {
        "name": "check_tool_call_safety",
        "description": "PreToolUse active firewall scanning shell commands/prompts for API keys, .env/SSH exfiltration, destructive commands & invisible Unicode injection.",
        "inputSchema": {
            "type": "object",
            "properties": {"payload_text": {"type": "string"}},
            "required": ["payload_text"]
        }
    },
    {
        "name": "audit_mcp_supply_chain_and_poisoning",
        "description": "Scans mcp.json / claude_desktop_config.json or tools/list schemas for MCP tool-description prompt poisoning, unpinned npx -y packages & hardcoded secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {"mcp_payload": {"type": "object"}},
            "required": ["mcp_payload"]
        }
    }
]


def handle_rpc(req: dict) -> dict | None:
    method = req.get("method")
    rid = req.get("id")
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0", "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "agentguard-pro-mcp", "version": "3.0.0"}
            }
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params", {})
        name = params.get("name")
        args = params.get("arguments", {})
        if name == "audit_coding_agent_cost":
            traces = args.get("traces", [])
            mult = float(args.get("monthly_multiplier", 100.0))
            rep = audit_agent_sessions(traces, mult)
            rep["counterfactual_replay"] = simulate_model_tiering_counterfactual(traces, mult)
            rep["recommended_patch"] = generate_optimization_patch(rep)
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(rep)}]}}
        if name == "check_tool_call_safety":
            res = inspect_tool_payload(str(args.get("payload_text", "")))
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(res)}]}}
        if name == "audit_mcp_supply_chain_and_poisoning":
            res = audit_mcp_configs_and_tools(args.get("mcp_payload", {}))
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(res)}]}}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def _read_rpc_message() -> dict | None:
    line = sys.stdin.readline()
    if not line:
        return None
    stripped = line.strip()
    if not stripped:
        return {}
    if stripped.lower().startswith("content-length:"):
        length = int(stripped.split(":", 1)[1].strip())
        while True:
            hdr = sys.stdin.readline()
            if not hdr or hdr in ("\r\n", "\n"):
                break
        body = sys.stdin.read(length)
        return json.loads(body) if body else None
    return json.loads(stripped)


def mcp_main() -> None:
    while True:
        msg = _read_rpc_message()
        if msg is None:
            break
        if not msg:
            continue
        resp = handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    mcp_main()
