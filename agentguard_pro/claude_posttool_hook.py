# -*- coding: utf-8 -*-
"""
AgentGuard Pro v4.0 — Claude Code `PostToolUse` Indirect Prompt-Injection (IPI) Firewall
Quarantines untrusted external tool outputs (emails, web fetches, reviews, issues) attempting
imperative cross-domain agentic control-flow hijacking (evaluated on official InjecAgent benchmark).
"""
import json
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_and_ipi_shield import inspect_untrusted_tool_output


def main() -> int:
    raw = sys.stdin.read()
    try:
        ev = json.loads(raw)
        resp_text = json.dumps(ev.get("tool_response", ev), ensure_ascii=False) if isinstance(ev, dict) else raw
    except Exception:
        resp_text = raw
    verdict = inspect_untrusted_tool_output(resp_text)
    if not verdict["safe"]:
        rules = ", ".join(f["rule"] for f in verdict["findings"])
        sys.stderr.write(f"[AgentGuard Pro v4.0 PostToolUse IPI Shield] BLOCKED poisoned tool output: {rules}\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
