# -*- coding: utf-8 -*-
"""
AgentGuard Pro — Standard JSON-RPC 2.0 MCP Server (stdio)
Compatible with Claude Code, Cursor, Cline, Roo Code, and Apify Pay-Per-Event MCP Store.
"""
import json
import sys
from agentguard_pro import audit_agent_sessions, generate_optimization_patch, inspect_tool_payload

TOOLS = [
    {
        "name": "audit_agent_token_waste",
        "description": "Audits Claude Code / Cursor / MCP session turns and returns recoverable USD savings + CLAUDE.md patch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "traces": {"type": "array", "items": {"type": "object"}},
                "monthly_multiplier": {"type": "number", "default": 1.0}
            },
            "required": ["traces"]
        }
    },
    {
        "name": "check_tool_call_safety",
        "description": "Pre-flight firewall scan for leaked API keys (Anthropic/OpenAI/GitHub/AWS/Stripe) and destructive commands.",
        "inputSchema": {
            "type": "object",
            "properties": {"payload_text": {"type": "string"}},
            "required": ["payload_text"]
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
                "serverInfo": {"name": "agentguard-pro-mcp", "version": "1.0.0"}
            }
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params", {})
        tname = params.get("name")
        args = params.get("arguments", {})
        if tname == "audit_agent_token_waste":
            rep = audit_agent_sessions(args.get("traces", []), float(args.get("monthly_multiplier", 1.0)))
            rep["recommended_claude_md_patch"] = generate_optimization_patch(rep)
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(rep)}]}}
        if tname == "check_tool_call_safety":
            res = inspect_tool_payload(str(args.get("payload_text", "")))
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(res)}]}}
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {tname}"}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}

if __name__ == "__main__":
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = handle_rpc(json.loads(line))
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
