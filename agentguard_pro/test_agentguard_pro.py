# -*- coding: utf-8 -*-
import json
import os
import subprocess
import sys
import unittest
from agentguard_pro import audit_agent_sessions, export_html_finops_report, generate_optimization_patch, inspect_tool_payload
from agentguard_mcp_server import handle_rpc

class TestAgentGuardPro(unittest.TestCase):
    def test_1_cost_audit_detects_cache_loops_overprov_and_bloat(self):
        traces = [
            {"prompt_tokens": 14000, "cached_tokens": 0, "completion_tokens": 500, "system_prefix_hash": "h1", "input_price_per_1m_usd": 3.0, "output_price_per_1m_usd": 15.0, "task_complexity": "architecture", "tool_status": "ok"},
            {"prompt_tokens": 14500, "cached_tokens": 0, "completion_tokens": 300, "system_prefix_hash": "h1", "input_price_per_1m_usd": 3.0, "output_price_per_1m_usd": 15.0, "task_complexity": "simple_routing", "tool_status": "schema_error"},
            {"prompt_tokens": 62000, "cached_tokens": 0, "completion_tokens": 400, "system_prefix_hash": "h1", "input_price_per_1m_usd": 3.0, "output_price_per_1m_usd": 15.0, "task_complexity": "file_list", "tool_status": "ok"},
        ]
        rep = audit_agent_sessions(traces, monthly_multiplier=500.0)
        self.assertGreater(rep["monthly_recoverable_savings_usd"], 80.0)
        self.assertEqual(rep["event_counts"]["cache_miss_turns"], 2)
        self.assertEqual(rep["event_counts"]["tool_retry_loop_turns"], 1)
        self.assertEqual(rep["event_counts"]["context_bloat_turns"], 1)

    def test_2_secret_and_destructive_firewall(self):
        leak = inspect_tool_payload('{"Authorization": "Bearer sk-ant-api03-abcdefghijk1234567890"}')
        self.assertFalse(leak["safe"])
        self.assertEqual(leak["decision"], "BLOCK")
        danger = inspect_tool_payload("rm -rf / --no-preserve-root")
        self.assertFalse(danger["safe"])
        clean = inspect_tool_payload('{"query": "SELECT count(*) FROM orders WHERE status = 1"}')
        self.assertTrue(clean["safe"])

    def test_3_html_and_patch_generation(self):
        rep = audit_agent_sessions([{"prompt_tokens": 8000, "cached_tokens": 0, "completion_tokens": 200}], 100.0)
        patch = generate_optimization_patch(rep)
        html_doc = export_html_finops_report(rep, "Dekan Test Team")
        self.assertIn("Prompt Cache Pinning", patch)
        self.assertIn("Dekan Test Team", html_doc)

    def test_4_pretool_hook_blocks_exit_code_2(self):
        hook_py = os.path.join(os.path.dirname(__file__), "claude_pretool_hook.py")
        p = subprocess.run([sys.executable, hook_py], input="ghp_1234567890abcdefghijklmnop", text=True, capture_output=True)
        self.assertEqual(p.returncode, 2)
        p_ok = subprocess.run([sys.executable, hook_py], input='{"file": "README.md"}', text=True, capture_output=True)
        self.assertEqual(p_ok.returncode, 0)

    def test_5_mcp_jsonrpc_protocol(self):
        init = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "agentguard-pro-mcp")
        tlist = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(tlist["result"]["tools"]), 2)
        call = handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "check_tool_call_safety", "arguments": {"payload_text": "AKIA1234567890ABCDEF"}}})
        body = json.loads(call["result"]["content"][0]["text"])
        self.assertEqual(body["decision"], "BLOCK")

if __name__ == "__main__":
    unittest.main()
