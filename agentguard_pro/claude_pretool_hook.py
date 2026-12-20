# -*- coding: utf-8 -*-
"""
Drop-in Claude Code `PreToolUse` Hook (`~/.claude/settings.json`).
Reads tool invocation JSON from stdin; exits with code 2 (blocking execution in Claude Code)
if any API secret leak or destructive shell/SQL command is detected.
"""
import json
import sys
from agentguard_pro import inspect_tool_payload

def main() -> int:
    raw = sys.stdin.read()
    res = inspect_tool_payload(raw)
    if not res["safe"]:
        rules = ", ".join(f["rule"] for f in res["findings"])
        sys.stderr.write(f"[AgentGuard Pro Firewall] BLOCKED tool call: {rules}\n")
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
