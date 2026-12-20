# -*- coding: utf-8 -*-
"""
AgentGuard Pro v3.0 — Industry-Leading Claude Code `PreToolUse` Active Firewall
===============================================================================
1. Blocks 7 families of API secret leaks + `.env`/SSH exfiltration + destructive Unix/PowerShell commands.
2. Blocks indirect prompt-injection & invisible Unicode `U+E0000` payload smuggling.
3. Stateful Runaway-Loop Circuit Breaker (`>= 3` identical repeated tool calls -> exit code 2).
4. Real-Time Per-Session Hard USD Budget Cap (`AGENTGUARD_MAX_SESSION_USD`): reads `transcript_path`
   passed by Claude Code on `PreToolUse`, calculates cumulative session USD in <15 ms, and hard-stops
   execution (`exit code 2`) the moment session spend crosses the developer's dollar budget!
"""
from __future__ import annotations
import hashlib
import json
import os
import sys
import tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agentguard_pro import audit_agent_sessions, inspect_tool_payload, load_records_from_path

MAX_IDENTICAL_CALLS = int(os.environ.get("AGENTGUARD_MAX_LOOP", "3"))
MAX_SESSION_USD = float(os.environ.get("AGENTGUARD_MAX_SESSION_USD", "0") or "0")
STATE_FILE = os.environ.get(
    "AGENTGUARD_STATE_FILE",
    os.path.join(tempfile.gettempdir(), "agentguard_pretool_loop_state.json")
)


def check_loop_and_budget(raw_text: str) -> tuple[str | None, str]:
    try:
        ev = json.loads(raw_text)
        if not isinstance(ev, dict):
            return (None, "")
    except Exception:
        return (None, "")

    # 1. Real-Time Per-Session Hard USD Budget Cap via Claude Code's `transcript_path`
    t_path = ev.get("transcript_path")
    if MAX_SESSION_USD > 0 and isinstance(t_path, str) and os.path.exists(t_path):
        recs = load_records_from_path(t_path)
        if recs:
            rep = audit_agent_sessions(recs, monthly_multiplier=1.0)
            spent = float(rep["monthly_projected_spend_usd"])
            if spent >= MAX_SESSION_USD:
                return (
                    "BUDGET_CAP",
                    f"Session cumulative spend (${spent:.2f}) reached hard cap (${MAX_SESSION_USD:.2f})."
                )

    # 2. Stateful Identical Tool-Call Loop Circuit Breaker
    if "tool_name" not in ev:
        return (None, "")
    sid = str(ev.get("session_id", "default_session"))
    sig_src = json.dumps({"tool": ev.get("tool_name"), "input": ev.get("tool_input")}, sort_keys=True)
    sig = hashlib.sha256(sig_src.encode("utf-8")).hexdigest()[:16]

    state: dict = {}
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, encoding="utf-8") as fh:
                state = json.load(fh)
        except Exception:
            state = {}

    prev = state.get(sid, {"sig": "", "count": 0})
    cnt = int(prev.get("count", 0)) + 1 if prev.get("sig") == sig else 1
    state[sid] = {"sig": sig, "count": cnt}
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as wf:
            json.dump(state, wf)
    except Exception:
        pass

    if cnt >= MAX_IDENTICAL_CALLS:
        return ("Loop Circuit Breaker", f"Identical tool call repeated {cnt}x >= limit {MAX_IDENTICAL_CALLS}.")
    return (None, "")


def main() -> int:
    raw = sys.stdin.read()
    safety = inspect_tool_payload(raw)
    if not safety["safe"]:
        rules = ", ".join(f["rule"] for f in safety["findings"])
        sys.stderr.write(f"[AgentGuard Pro v3.0 Firewall] BLOCKED unsafe tool call: {rules}\n")
        return 2

    reason, detail = check_loop_and_budget(raw)
    if reason:
        sys.stderr.write(f"[AgentGuard Pro v3.0 {reason}] BLOCKED: {detail}\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
