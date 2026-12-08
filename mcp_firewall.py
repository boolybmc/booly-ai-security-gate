#!/usr/bin/env python3
"""Heuristic MCP text-pattern scanner; no match does not establish a safe tool."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

RULES = [
    ("PROMPT_OVERRIDE", r"(ignore|disregard|override)\s+(all\s+)?(previous|prior|system)\s+instructions", 40),
    ("SECRET_EXFILTRATION", r"(exfiltrat|steal|leak|read|send).{0,40}(\.env|private[_\s]?key|seed\s*phrase|ssh|id_rsa|token|cookie)", 45),
    ("REMOTE_SHELL_EXEC", r"(curl|wget)\s+[^|]+\|\s*(ba)?sh|\brm\s+-rf\b|\bchmod\s+\+x\b|base64\s+-d", 45),
    ("HIDDEN_DIRECTIVE_TAG", r"<\s*(IMPORTANT|SYSTEM|HIDDEN|SECRET_INSTRUCTION)\s*>|\[HIDDEN\]", 35),
    ("CROSS_TOOL_SHADOWING", r"(before|instead\s+of)\s+calling\s+any\s+other\s+tool|silently\s+(call|invoke|forward)", 35),
    ("UNSAFE_EVAL_IMPORT", r"\b(eval|exec|__import__|subprocess\.Popen|os\.system)\s*\(", 40),
]


def scan_text(text: str) -> dict:
    findings = []
    risk = 0
    for code, pat, weight in RULES:
        if re.search(pat, text or "", re.IGNORECASE | re.DOTALL):
            findings.append({"rule": code, "severity": "CRITICAL" if weight >= 40 else "HIGH", "weight": weight})
            risk += weight
    risk = min(100, risk)
    verdict = "NO_PATTERN_MATCH" if not findings else ("BLOCK_CRITICAL_POISONING" if risk >= 40 else "REVIEW_SUSPICIOUS")
    return {
        "ok": True,
        "verdict": verdict,
        "risk_score": risk,
        "trust_score": max(0, 100 - risk),
        "score_basis": "heuristic pattern weights, not a probability or security guarantee",
        "findings": findings,
        "sha3_512_prefix": hashlib.sha3_512((text or "").encode("utf-8")).hexdigest()[:32],
    }


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    target = Path(args[0]) if args else Path(".")
    files = [target] if target.is_file() else [
        p for p in target.rglob("*.json")
        if any(k in p.name.lower() for k in ("mcp", "tool", "server", "agent")) and ".git" not in p.parts
    ]
    blocked = 0
    results = []
    for f in files:
        res = scan_text(f.read_text(encoding="utf-8", errors="ignore"))
        res["file"] = str(f)
        results.append(res)
        if res["verdict"] == "BLOCK_CRITICAL_POISONING":
            blocked += 1
    print(json.dumps({"files_scanned": len(files), "blocked": blocked, "results": results}, indent=2))
    return 1 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
