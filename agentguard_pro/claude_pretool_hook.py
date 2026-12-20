# -*- coding: utf-8 -*-
"""
AgentGuard Pro v1.1 — Stateful Claude Code `PreToolUse` Active Firewall & Loop Circuit Breaker
==============================================================================================
Solves what passive monitors (`ccusage`, `Claude-Code-Usage-Monitor`) and post-commit scanners
(`gitleaks`) CANNOT do:
  1. Blocks leaked API secrets (Anthropic, OpenAI, GitHub, AWS, Stripe, Slack, PEM) BEFORE execution.
  2. Blocks `.env` / `.ssh/id_rsa` / `.aws/credentials` exfiltration & destructive Unix/PowerShell commands.
  3. Stateful Runaway-Loop Circuit Breaker: tracks rolling tool+input hashes per `session_id` and
     hard-blocks (`exit code 2`) when an unattended agent repeats the exact same tool call >= MAX_IDENTICAL_CALLS
     times in a row (stopping overnight $50+ infinite retry loops immediately!).
"""
from __future__ import annotations
import hashlib
import json
import os
import sys
import tempfile
from agentguard_pro import inspect_tool_payload

MAX_IDENTICAL_CALLS = int(os.environ.get("AGENTGUARD_MAX_LOOP", "3"))
STATE_FILE = os.environ.get(
    "AGENTGUARD_STATE_FILE",
    os.path.join(tempfile.gettempdir(), "agentguard_pretool_loop_state.json")
)


def check_loop_breaker(raw_text: str) -> tuple[bool, int]:
    """Returns (is_loop_blocked, repeat_count) if parsed JSON is an identical repeated tool call."""
    try:
        ev = json.loads(raw_text)
        if not isinstance(ev, dict) or "tool_name" not in ev:
            return (False, 1)
        sid = str(ev.get("session_id", "default_session"))
        sig_src = json.dumps({"tool": ev.get("tool_name"), "input": ev.get("tool_input")}, sort_keys=True)
        sig = hashlib.sha256(sig_src.encode("utf-8")).hexdigest()[:16]
    except Exception:
        return (False, 1)

    state: dict = {}
    if os.path.exists(STATE_FILE):
        try:
            state = json.load(open(STATE_FILE, encoding="utf-8"))
        except Exception:
            state = {}

    prev = state.get(sid, {"sig": "", "count": 0})
    if prev.get("sig") == sig:
        cnt = int(prev.get("count", 0)) + 1
    else:
        cnt = 1
    state[sid] = {"sig": sig, "count": cnt}

    try:
        with open(STATE_FILE, "w", encoding="utf-8") as wf:
            json.dump(state, wf)
    except Exception:
        pass

    return (cnt >= MAX_IDENTICAL_CALLS, cnt)


def main() -> int:
    raw = sys.stdin.read()
    safety = inspect_tool_payload(raw)
    if not safety["safe"]:
        rules = ", ".join(f["rule"] for f in safety["findings"])
        sys.stderr.write(f"[AgentGuard Pro v1.1 Firewall] BLOCKED unsafe tool call: {rules}\n")
        return 2

    loop_blocked, cnt = check_loop_breaker(raw)
    if loop_blocked:
        sys.stderr.write(
            f"[AgentGuard Pro v1.1 Circuit Breaker] BLOCKED runaway retry loop "
            f"(identical tool call repeated {cnt}x >= limit {MAX_IDENTICAL_CALLS}). Instruct agent to change approach.\n"
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
