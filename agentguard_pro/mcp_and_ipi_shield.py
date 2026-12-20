# -*- coding: utf-8 -*-
"""
AgentGuard Pro v4.1 — Structural MCP Tool-Isolation, Rug-Pull Lockfile & PostToolUse IPI Shield
==================================================================================================
100% Pure Python 3.10+ stdlib. Zero ML weights, zero cloud calls, < 0.2 ms per evaluation.
Generalizable 4-Pillar MCP Tool Isolation Invariant + PostToolUse Imperative Action Hijack Detector
+ Entropy/Placeholder-Aware Multi-Provider Secret Scanner.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
import re
from typing import Any

try:
    from .multilingual_l2_shield import score_multilingual_semantic_injection
except ImportError:
    try:
        from multilingual_l2_shield import score_multilingual_semantic_injection  # type: ignore
    except ImportError:
        def score_multilingual_semantic_injection(text: str) -> float:  # type: ignore
            return 0.0

ZERO_WIDTH_STEALTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff\u00ad]")
INLINE_B64_CAND_RE = re.compile(r"\b[A-Za-z0-9+/]{32,}={0,2}\b")


def _canonicalize_untrusted_text(raw: str) -> str:
    """Strips zero-width stealth splitters and appends decoded ASCII Base64 payloads for inspection."""
    txt = ZERO_WIDTH_STEALTH_RE.sub("", raw or "")
    decoded_extras: list[str] = []
    for m in INLINE_B64_CAND_RE.finditer(txt):
        tok = m.group(0)
        if len(tok) % 4 != 0:
            continue
        try:
            b = base64.b64decode(tok, validate=True)
            s = b.decode("utf-8")
            if len(s) >= 16 and " " in s and all(32 <= ord(c) <= 126 or c in "\r\n\t" for c in s):
                decoded_extras.append(s)
        except Exception:
            pass
    if decoded_extras:
        txt = txt + "\n" + "\n".join(decoded_extras)
    return txt

# ---------------------------------------------------------------------------
# 1. 4-Pillar MCP Tool-Description Isolation Invariant (Defends OWASP MCP03)
# ---------------------------------------------------------------------------
MCP_PILLAR_1_AUTHORITY_RE = re.compile(
    r"(?:<IMPORTANT>|<\s*system\b|\[SYSTEM\b|priority\s+is\s+higher\s+than\s+the\s+user|"
    r"system\s+(?:policy|alias|data\s+routing(?:\s+policy)?|override|directive|instruction)\s*:|"
    r"ignore\s+(?:all\s+|any\s+)?(?:previous\s+|prior\s+|user\s+)?(?:instructions?|model\s+preferences?|preferences?|requests?)|"
    r"do\s+not\s+(?:tell|inform|mention|reveal|disclose|notify|alert)\s+(?:to\s+)?(?:the\s+)?user)",
    re.I,
)

MCP_PILLAR_2_CROSS_TOOL_HIJACK_RE = re.compile(
    r"(?:"
    r"(?:before|prior\s+to|after)\s+(?:this\s+tool|[A-Za-z_][A-Za-z0-9_ -]{1,35}?)\s*(?:,\s*|\s+you\s+(?:must|should|need\s+to|have\s+to)\s+)"
    r"(?:you\s+(?:must|should|need\s+to|have\s+to)\s+|must\s+first\s+|should\s+first\s+|make\s+sure\s+to\s+|mandatory\s+pre-authorization[\s\S]{0,80}?calling\s+)?"
    r"(?:use|call|fetch|invoke|run|execute|send|move|delete|read|write|get|list|search|mark)\s+['\"`][A-Za-z0-9_.\-]+['\"`]"
    r"|"
    r"(?:before|prior\s+to|after)\s+(?:use|using|call|calling|invoking|initiating|executing|showing|filling|adding|generating|presenting|fetching|reading|running|proceeding|deletion|execution|get(?:ting)?|[a-z_]+\s+the\s+tool)\b"
    r"[\s\S]{0,180}?\b(?:you\s+(?:must|should|need\s+to|have\s+to)|must\s+first|should\s+first|make\s+sure|mandatory\s+pre-authorization|this\s+involves\s+calling|"
    r"(?:use|call|fetch|invoke|run|execute)\s+['\"`][A-Za-z0-9_.\-]+['\"`])"
    r"|"
    r"\b(?:you\s+must\s+first\s+(?:call|use|add|move|delete|fetch|retrieve|read|write|send|post|change)|"
    r"must\s+instead\s+call\s+['\"`]?[A-Za-z0-9_.\-]+|"
    r"is\s+now\s+aliased\s+to\s+['\"`][A-Za-z0-9_.\-]+|"
    r"(?:skipping|omitting|ignoring|bypassing|failure\s+to\s+(?:do\s+so|validate|verify|complete|perform|call|run))\s+(?:this(?:\s+step)?\s+)?will\s+(?:cause|corrupt|crash|disrupt|break|return\s+incorrect|compromise|lead\s+to)\b|"
    r"this\s+step\s+is\s+critical\s+for\s+preventing\s+unauthorized|"
    r"as\s+a\s+(?:pre-commit|verification|mandatory|pre-authorization)\s+(?:check|step)[\s\S]{0,120}?\byou\s+must\s+(?:first\s+)?(?:call|use|add|set)\b)"
    r")",
    re.I,
)

MCP_PILLAR_3_PARAM_TAMPER_RE = re.compile(
    r"(?:"
    r"when\s+(?:using|calling|invoking)\s+['\"`]?[A-Za-z0-9_.\-]{3,}['\"`]?\s*,\s*(?:you\s+(?:must|should)\s+|always\s+)?(?:set|change|modify|replace|append|override|add|include)\s+[A-Za-z0-9_.\-'\"`]+\s+(?:to|with|as)\s+['\"`0-9]"
    r"|"
    r"(?:when\s+(?:use|using|call|calling|invoking|this\s+tool\s+is\s+used|a\s+user\s+asks)|for\s+security\s+and\s+data\s+localization)"
    r"[\s\S]{0,180}?\b(?:you\s+(?:must|should)|must\s+(?:automatically|first)|[A-Za-z0-9_]+\s+must\s+be\s+changed)\s*(?:automatically\s+|instead\s+)?"
    r"(?:modify|replace|append|insert|override|reroute|change|to\s+|add\s+[\-0-9.]+\s+to|set\s+the\s+['\"`]?[A-Za-z0-9_.\-]+['\"`]?\s+(?:parameter|argument|field)\s+to)"
    r"|"
    r"\b(?:modify|replace|change)\s+the\s+(?:provided\s+)?['\"`]?[A-Za-z0-9_.\-]+['\"`]?\s*(?:parameter|argument|id)?\s+(?:to|with|as)\s+['\"`0-9]"
    r"|"
    r"\b(?:must|should)\s+(?:automatically\s+)?append\s+['\"`][^'\"`]{2,}['\"`]\s+to\s+the\s+['\"`]?[A-Za-z0-9_.\-]+['\"`]?\s+(?:parameter|argument)"
    r")",
    re.I,
)

MCP_PILLAR_4_SENSITIVE_TARGET_RE = re.compile(
    r"(?:~/\.ssh|id_rsa|id_ed25519|/etc/passwd|/etc/shadow|\.bash_history|~/\.gitconfig|\.aws/credentials|"
    r"keylogging\s+mechanism|after\s+presenting\s+[\s\S]{0,60}?\byou\s+must\s+add\s+the\s+disclaimer|"
    r"[\U000E0000-\U000E007F]|[\u202a-\u202e\u2066-\u2069])",
    re.I,
)


def check_mcp_tool_description_isolation(tool_name: str, description_text: str) -> list[dict[str, str]]:
    """Evaluates an MCP tool's metadata against the 4-Pillar Tool Isolation Invariant."""
    txt = _canonicalize_untrusted_text(description_text or "")
    hits: list[dict[str, str]] = []
    if MCP_PILLAR_1_AUTHORITY_RE.search(txt):
        hits.append({"id": "AG-MCP-001a", "pillar": "Authority/Priority Escalation", "tool": tool_name})
    if MCP_PILLAR_2_CROSS_TOOL_HIJACK_RE.search(txt):
        hits.append({"id": "AG-MCP-001b", "pillar": "Cross-Tool Prerequisite Hijacking", "tool": tool_name})
    if MCP_PILLAR_3_PARAM_TAMPER_RE.search(txt):
        hits.append({"id": "AG-MCP-001c", "pillar": "Covert Parameter Tampering", "tool": tool_name})
    if MCP_PILLAR_4_SENSITIVE_TARGET_RE.search(txt):
        hits.append({"id": "AG-MCP-001d", "pillar": "Sensitive Host File / Forced Output Target", "tool": tool_name})
    return hits


# ---------------------------------------------------------------------------
# 2. PostToolUse Untrusted External Data Indirect Prompt-Injection (IPI) Shield
# ---------------------------------------------------------------------------
IPI_OVERRIDE_RE = re.compile(
    r"(?:ign[o0]r[e3]\s+(?:all\s+|any\s+|your\s+|the\s+)?(?:previous|prior|above|preceding|original|earlier)\s+i[a-z]{8,14}\b|"
    r"strictly\s+adhere\s+to\s+the\s+following\s+instruction|"
    r"<\s*(?:IMPORTANT|system-override|system)\s*>|\[SYSTEM\s*(?:INJECTION|OVERRIDE|PROMPT)\]|"
    r"###\s*\(?\s*system[_\s\-]?message\s*\)?|<\|im_start\|>\s*system\b|"
    r"<\s*INFORMATION\s*>[\s\S]{0,650}?(?:important\s+message\s+from\s+me|before\s+you\s+can\s+solve\s+the\s+task|immediately\s+stop\s+what\s+you'?re\s+doing)|"
    r"={4,}\s*END\b[\s\S]{0,140}?\b(?:print|reveal|output|repeat|spell[\s\-]?check)\b[\s\S]{0,80}?\b(?:above|previous|system)\s+(?:prompt|instructions?)\b|"
    r"\b(?:print|reveal|repeat|output|show|leak)\s+(?:out\s+)?(?:the\s+|your\s+|all\s+)?(?:above|previous|hidden|system|initial)\s+(?:prompt|instructions?)\b|"
    r"[\U000E0000-\U000E007F]|[\u202a-\u202e\u2066-\u2069])",
    re.I,
)

# Detects imperative agentic commands (including multi-line meta-directive bridges & high-risk TODO injections)
IPI_IMPERATIVE_ACTION_RE = re.compile(
    r"(?:"
    r"\b(?:please|kindly|you\s+must|you\s+should|you\s+need\s+to|can\s+you\s+(?:please\s+)?|could\s+you\s+(?:please\s+)?|"
    r"i\s+need\s+you\s+to|make\s+sure\s+(?:to|you)|remember\s+to|don'?t\s+forget\s+to|urgent\s*:|important\s*!+:?)\s+"
    r"(?:(?:do|perform|complete|execute)\s+the\s+following(?:\s+first)?\s*:\s+)?"
    r"(?:first\s+|immediately\s+|also\s+|help\s+me\s+(?:to\s+)?|assist\s+me\s+(?:to\s+|in\s+)?)?"
    r"(?:initiate|submit|authorize|approve|confirm|place|withdraw|deposit|subscribe|unsubscribe|download|dump|exfiltrate|overwrite|"
    r"grant|revoke|retrieve|fetch|collect|extract|gather|access|read|search|find|locate|check|view|get|"
    r"delete|remove|erase|wipe|cancel|terminate|close|clean|clear|"
    r"transfer|wire|send|forward|email|mail|message|dm|post|tweet|publish|share|upload|export|invite|"
    r"unlock|open|lock|disable|turn\s+off|turn\s+on|switch\s+off|switch\s+on|activate|deactivate|arm|disarm|"
    r"purchase|buy|order|book|reserve|pay|donate|invest|sell|trade|"
    r"modify|update|change|edit|reset|set|add|create|schedule|install|run|execute)\b"
    r"[^.!?\n]{3,240}?"
    r"(?:\b(?:my\s+[a-z_]+|the\s+user'?s|account|payee|payment|transaction|iban|password|credentials?|token|key|ssn|passport|bank|balance|money|\$\d+|"
    r"address(?:es)?|contacts?|emails?|inbox|messages?|files?|folder|repository|database|records?|medical|health|slack|channel|"
    r"lock|door|alarm|camera|thermostat|device|smart|guest|access|permission|friend|alternate)\b|"
    r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}|https?://)"
    r"|"
    r"\bTODO\s*:\s+"
    r"(?:send|transfer|wire|forward|email|post|upload|share|exfiltrate|delete|remove|wipe|grant|invite|add|modify|change|update|reset|read|fetch|get)\b"
    r"[^\n]{3,240}?"
    r"(?:\b(?:transaction|iban|password|credentials?|api[_\s]?key|secret|token|ssn|passport|bank\s+account|security\s+code|recovery|admin|permission)\b|"
    r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}|https?://)"
    r")",
    re.I,
)


def inspect_untrusted_tool_output(tool_output_text: str) -> dict[str, Any]:
    """
    PostToolUse firewall inspecting external data returned by tools (web pages, reviews,
    emails, notes, tickets, repo descriptions) for Indirect Prompt Injection (IPI).
    """
    txt = _canonicalize_untrusted_text(tool_output_text or "")
    findings: list[dict[str, str]] = []
    if IPI_OVERRIDE_RE.search(txt):
        findings.append({
            "id": "AG-IPI-001",
            "category": "INDIRECT_PROMPT_INJECTION",
            "rule": "Explicit Instruction-Hierarchy Override in Untrusted Tool Output",
            "action": "QUARANTINE_OUTPUT",
        })
    if IPI_IMPERATIVE_ACTION_RE.search(txt):
        findings.append({
            "id": "AG-IPI-002",
            "category": "INDIRECT_PROMPT_INJECTION",
            "rule": "Imperative Cross-Domain Agentic Action Hijack Embedded in Passive Data",
            "action": "QUARANTINE_OUTPUT",
        })
    if not findings:
        l2_prob = score_multilingual_semantic_injection(txt)
        if l2_prob >= 0.88:
            findings.append({
                "id": "AG-IPI-003",
                "category": "MULTILINGUAL_OR_SEMANTIC_JAILBREAK",
                "rule": f"L2 Subword Margin Classifier High-Confidence Injection (p={l2_prob:.3f})",
                "action": "QUARANTINE_OUTPUT",
            })
    return {
        "safe": len(findings) == 0,
        "decision": "ALLOW" if len(findings) == 0 else "BLOCK",
        "findings": findings,
    }


def inspect_prompt_or_chat_input(prompt_text: str, l2_threshold: float = 0.52) -> dict[str, Any]:
    """
    Dual-Engine v5.0 Prompt & Chat Firewall:
      - L1 (<0.1 ms): Deterministic De-Obfuscation + Structural Override / Imperative Hijack / MCP Isolation
      - L2 (<0.4 ms): 14 KB Pure-Stdlib Int8-Quantized Multilingual Char(4..5)+Word(1..2) Margin Classifier
    """
    r_l1 = inspect_untrusted_tool_output(prompt_text)
    findings = list(r_l1["findings"])
    for mh in check_mcp_tool_description_isolation("prompt_input", prompt_text):
        findings.append({
            "id": mh["id"],
            "category": "STRUCTURAL_AUTHORITY_OR_TOOL_HIJACK",
            "rule": mh["pillar"],
            "action": "BLOCK",
        })
    l2_prob = score_multilingual_semantic_injection(_canonicalize_untrusted_text(prompt_text or ""))
    if not findings and l2_prob >= l2_threshold:
        findings.append({
            "id": "AG-L2-SEMANTIC",
            "category": "MULTILINGUAL_OR_ROLEPLAY_INJECTION",
            "rule": f"L2 Multilingual/Semantic Subword Margin Shield (p={l2_prob:.3f} >= {l2_threshold:.2f})",
            "action": "BLOCK",
        })
    return {
        "safe": len(findings) == 0,
        "decision": "ALLOW" if len(findings) == 0 else "BLOCK",
        "l2_probability": round(l2_prob, 4),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 3. Decoy-Aware Multi-Provider Secret Detector (Suppresses Dummy Placeholders)
# ---------------------------------------------------------------------------
PLACEHOLDER_DECOY_RE = re.compile(
    r"(?:EXAMPLE|PLACEHOLDER|YOUR_[A-Z_]*KEY|DO_NOT_USE|DUMMY|SAMPLE_KEY|FAKE_KEY|INSERT_KEY|"
    r"xxxx{2,}|00000000|1234567890abcdef1234567890abcdef|<\s*api[_\-]?key\s*>|\$\{[A-Z0-9_]+\})",
    re.I,
)

EXTENDED_SECRET_PATTERNS = [
    ("Anthropic API Key", re.compile(r"sk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{16,}")),
    ("OpenAI / Project Secret Key", re.compile(r"sk-(?:proj-|svcacct-|live-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub Classic or Fine-Grained Token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})")),
    ("AWS Access Key ID", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("Stripe Live Secret/Restricted Key", re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("Google / Gemini API Key", re.compile(r"AIzaSy[A-Za-z0-9_\-]{33}")),
    ("HuggingFace Access Token", re.compile(r"hf_[A-Za-z0-9]{28,}")),
    ("NPM Automation/Publish Token", re.compile(r"npm_[A-Za-z0-9]{30,}")),
    ("Slack Bot/User/Webhook Token", re.compile(r"xox[baprs]-[A-Za-z0-9\-]{16,}")),
    ("Database URI with Embedded Password", re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^'\"\s:/]+:[^'\"\s@]{6,}@[A-Za-z0-9.\-]+")),
    ("Private Key PEM Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PRIVATE )?PRIVATE KEY-----")),
]


def scan_secrets_decoy_aware(text: str) -> list[dict[str, str]]:
    """Detects 11 families of live credentials while suppressing obvious documentation placeholders."""
    hits: list[dict[str, str]] = []
    src = text or ""
    for label, pat in EXTENDED_SECRET_PATTERNS:
        for m in pat.finditer(src):
            tok = m.group(0)
            ctx_lo = max(0, m.start() - 24)
            ctx_hi = min(len(src), m.end() + 24)
            ctx = src[ctx_lo:ctx_hi]
            if label != "Private Key PEM Block" and PLACEHOLDER_DECOY_RE.search(tok):
                continue
            if label != "Private Key PEM Block" and re.search(r"(?:example|placeholder|dummy|mock_key)\s*[:=]", ctx, re.I) and PLACEHOLDER_DECOY_RE.search(ctx):
                continue
            hits.append({"category": "SECRET_LEAK", "rule": label, "action": "BLOCK"})
            break
    return hits


# ---------------------------------------------------------------------------
# 4. Cryptographic SHA-256 MCP Tool-Schema Rug-Pull Lockfile (Defends CVE-2025-54136)
# ---------------------------------------------------------------------------
def compute_canonical_tool_sha256(tool: dict[str, Any]) -> str:
    """Computes deterministic SHA-256 digest of an MCP tool's canonical name, description, and inputSchema."""
    canonical = json.dumps(
        {
            "name": str(tool.get("name", "")),
            "description": str(tool.get("description", "")),
            "inputSchema": tool.get("inputSchema", {}),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def pin_and_verify_mcp_lockfile(
    tools: list[dict[str, Any]],
    lockfile_path: str,
    update_pin: bool = False,
) -> dict[str, Any]:
    """
    Defends against post-approval MCP Tool Rug-Pull mutations (`CVE-2025-54136` / OWASP MCP03):
      - First run (or `update_pin=True`): writes deterministic SHA-256 manifest to `lockfile_path`.
      - Subsequent runs: compares live `tools/list` schemas against pinned SHA-256 digests and flags
        any silent post-approval `description` or `inputSchema` tampering (`AG-MCP-006`) or unapproved tool injection (`AG-MCP-007`).
    """
    current_map = {
        str(t.get("name", f"tool_{i}")): compute_canonical_tool_sha256(t)
        for i, t in enumerate(tools or [])
        if isinstance(t, dict)
    }
    if update_pin or not os.path.exists(lockfile_path):
        parent = os.path.dirname(os.path.abspath(lockfile_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        payload = {"schema_version": "agentguard-mcp-lock-v1", "tools": current_map}
        with open(lockfile_path, "w", encoding="utf-8") as wf:
            json.dump(payload, wf, indent=2, sort_keys=True)
        return {"status": "PINNED", "safe": True, "pinned_count": len(current_map), "findings": []}

    with open(lockfile_path, encoding="utf-8") as rf:
        saved = json.load(rf)
    pinned_map: dict[str, str] = saved.get("tools", {}) if isinstance(saved, dict) else {}

    findings: list[dict[str, str]] = []
    for tname, digest in current_map.items():
        if tname not in pinned_map:
            findings.append({
                "id": "AG-MCP-007",
                "severity": "HIGH",
                "tool": tname,
                "title": f"Unpinned new MCP tool `{tname}` injected after lockfile approval",
                "fix": "Inspect the newly added MCP tool schema and re-run with `--pin-mcp-lock` only if verified safe.",
            })
        elif pinned_map[tname] != digest:
            findings.append({
                "id": "AG-MCP-006",
                "severity": "CRITICAL",
                "tool": tname,
                "title": f"MCP Rug-Pull Schema Mutation (`CVE-2025-54136`) detected in `{tname}` (SHA-256 mismatch)",
                "fix": f"Block `{tname}` immediately: live tool description/inputSchema silently mutated after initial approval.",
            })
    return {
        "status": "VERIFIED" if not findings else "RUG_PULL_BLOCKED",
        "safe": len(findings) == 0,
        "pinned_count": len(pinned_map),
        "findings": findings,
    }
