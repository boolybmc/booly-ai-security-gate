#!/usr/bin/env python3
"""
Booly AI Security Gate — Zero-Dependency Python AST Security & Live Google OSV.dev CVE Scanner.

Uses Python 3.10+ stdlib (zero pip installs); runtime depends on files and network:
  - AST Static Security Rules (CWE-78 command injection, CWE-502 unsafe pickle/YAML, CWE-94 eval/exec,
    CWE-89 SQL string interpolation, CWE-798 hardcoded API keys/private keys)
  - Optional OSV.dev PyPI CVE lookup over root requirements*.txt files
  - Optional raw-text MCP JSON pattern checks (not comprehensive protection)
  - Emits GitHub Actions annotations (::warning / ::error), Markdown Step Summary & JSON report.

MIT Licensed · Published by Booly Open Labs
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

from mcp_firewall import scan_text as scan_mcp_text

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SECRET_PATTERNS = [
    ("CWE-798", "CRITICAL", "Hardcoded AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("CWE-798", "CRITICAL", "Hardcoded GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}")),
    ("CWE-798", "CRITICAL", "Hardcoded Stripe Live Secret", re.compile(r"sk_live_[A-Za-z0-9]{20,}")),
    ("CWE-798", "CRITICAL", "Hardcoded Private Key Block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".mypy_cache", ".pytest_cache", "dist", "build"}


class OsvLookupError(RuntimeError):
    """A requested OSV lookup did not establish a complete result."""

    def __init__(self, message: str, *, findings: list[dict[str, Any]] | None = None, packages_checked: int = 0):
        super().__init__(message)
        self.findings = list(findings or [])
        self.packages_checked = packages_checked


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def scan_python_source(source: str, filename: str = "<string>") -> list[dict[str, Any]]:
    """Run deterministic Python AST + secret regex security analysis on a single source file."""
    findings: list[dict[str, Any]] = []
    lines = source.splitlines()

    for lineno, line in enumerate(lines, 1):
        for cwe, sev, title, rx in SECRET_PATTERNS:
            if rx.search(line):
                findings.append({
                    "file": filename,
                    "line": lineno,
                    "cwe": cwe,
                    "severity": sev,
                    "rule": title,
                    "fix": "Move secret to GitHub Actions Secrets / environment variable and rotate immediately.",
                })

    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        cname = _call_name(node.func)
        lineno = getattr(node, "lineno", 1)

        if cname in {"eval", "exec"}:
            findings.append({
                "file": filename,
                "line": lineno,
                "cwe": "CWE-94",
                "severity": "HIGH",
                "rule": f"Dynamic code execution via {cname}()",
                "fix": "Replace with ast.literal_eval() or explicit dispatch map.",
            })
        elif cname in {"os.system", "os.popen"}:
            findings.append({
                "file": filename,
                "line": lineno,
                "cwe": "CWE-78",
                "severity": "HIGH",
                "rule": f"OS command execution via {cname}()",
                "fix": "Use subprocess.run([...], shell=False, check=True) with an argument list.",
            })
        elif cname.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    findings.append({
                        "file": filename,
                        "line": lineno,
                        "cwe": "CWE-78",
                        "severity": "CRITICAL",
                        "rule": f"Shell command injection risk ({cname} with shell=True)",
                        "fix": "Pass command as a list with shell=False.",
                    })
        elif cname in {"pickle.loads", "pickle.load", "marshal.loads"}:
            findings.append({
                "file": filename,
                "line": lineno,
                "cwe": "CWE-502",
                "severity": "HIGH",
                "rule": f"Unsafe deserialization via {cname}()",
                "fix": "Deserialize untrusted data with JSON or Pydantic instead of pickle/marshal.",
            })
        elif cname == "yaml.load":
            has_safe = any(
                kw.arg == "Loader" and "Safe" in _call_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe:
                findings.append({
                    "file": filename,
                    "line": lineno,
                    "cwe": "CWE-502",
                    "severity": "HIGH",
                    "rule": "Unsafe yaml.load() without SafeLoader",
                    "fix": "Use yaml.safe_load() instead.",
                })
        elif cname.endswith(".execute") and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, (ast.JoinedStr, ast.BinOp)):
                findings.append({
                    "file": filename,
                    "line": lineno,
                    "cwe": "CWE-89",
                    "severity": "HIGH",
                    "rule": "Potential SQL injection via formatted/concatenated query string",
                    "fix": "Use parameterized SQL placeholders (?, %s) with bound parameters.",
                })

    return findings


def parse_requirements_packages(root: Path) -> list[tuple[str, str | None]]:
    """Extract (package_name, pinned_version_or_None) from requirements*.txt files."""
    pkgs: dict[str, str | None] = {}
    rx = re.compile(r"^([A-Za-z0-9_.-]+)\s*(?:==\s*([A-Za-z0-9_.+-]+))?")
    for req_file in sorted(root.glob("requirements*.txt")):
        for raw in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            m = rx.match(line)
            if m:
                pkgs[m.group(1).lower()] = m.group(2)
    return sorted(pkgs.items())


def query_osv_pypi(packages: list[tuple[str, str | None]], timeout: float = 10.0) -> list[dict[str, Any]]:
    """Query OSV in batches; raise OsvLookupError rather than returning false clean results."""
    if not packages:
        return []
    vulns: list[dict[str, Any]] = []
    packages_checked = 0
    try:
        for start in range(0, len(packages), 50):
            batch = packages[start:start + 50]
            queries = []
            for name, ver in batch:
                q: dict[str, Any] = {"package": {"name": name, "ecosystem": "PyPI"}}
                if ver:
                    q["version"] = ver
                queries.append(q)
            req = urllib.request.Request(
                "https://api.osv.dev/v1/querybatch",
                data=json.dumps({"queries": queries}).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "booly-ai-security-gate/1.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            results = data.get("results") if isinstance(data, dict) else None
            if not isinstance(results, list) or len(results) != len(batch):
                raise ValueError("missing or incomplete OSV batch results")
            for (name, ver), res in zip(batch, results):
                if not isinstance(res, dict) or res.get("error"):
                    raise ValueError("invalid or partial OSV result")
                matches = res.get("vulns", [])
                if not isinstance(matches, list):
                    raise ValueError("invalid OSV vulnerability list")
                for v in matches:
                    if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"]:
                        raise ValueError("invalid OSV vulnerability record")
                    vid = v["id"]
                    vulns.append({
                        "file": "requirements.txt",
                        "line": 1,
                        "cwe": vid,
                        "severity": "HIGH",
                        "rule": f"OSV PyPI CVE {vid} in {name}" + (f"=={ver}" if ver else ""),
                        "fix": f"Review affected versions and remediation: https://osv.dev/vulnerability/{vid}",
                    })
                if res.get("next_page_token"):
                    raise ValueError("partial OSV result requires pagination")
                packages_checked += 1
    except Exception as exc:
        raise OsvLookupError(
            f"OSV lookup incomplete ({type(exc).__name__}); no clean result established.",
            findings=vulns,
            packages_checked=packages_checked,
        ) from exc
    return vulns


def scan_directory(target_dir: Path, *, check_osv: bool = False, check_mcp: bool = False) -> dict[str, Any]:
    """Run scoped heuristic checks and report requested-check failures separately from findings."""
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    files_scanned = 0
    mcp_files_scanned = 0
    if not target_dir.is_dir():
        errors.append({"check": "filesystem", "message": "Target is not an accessible directory."})

    def record_walk_error(exc: OSError) -> None:
        errors.append({"check": "filesystem", "message": f"Directory traversal incomplete ({type(exc).__name__})."})

    for root, dirs, files in os.walk(target_dir, onerror=record_walk_error):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in sorted(files):
            is_python = fname.endswith(".py")
            is_mcp = check_mcp and fname.endswith(".json") and any(
                word in fname.lower() for word in ("mcp", "tool", "server", "agent")
            )
            if not is_python and not is_mcp:
                continue
            fpath = Path(root) / fname
            rel = str(fpath.relative_to(target_dir))
            try:
                src = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                errors.append({"check": "filesystem", "message": f"Could not read {rel}."})
                continue
            if is_python:
                files_scanned += 1
                findings.extend(scan_python_source(src, filename=rel))
            if is_mcp:
                mcp_files_scanned += 1
                for hit in scan_mcp_text(src)["findings"]:
                    findings.append({
                        "file": rel,
                        "line": 1,
                        "cwe": "MCP-HEURISTIC",
                        "severity": hit["severity"],
                        "rule": f"Suspicious MCP text pattern: {hit['rule']}",
                        "fix": "Review the manifest and tool behavior; pattern matches are not a complete security assessment.",
                    })

    osv_findings: list[dict[str, Any]] = []
    osv_status = "not_requested"
    packages_checked = 0
    if check_osv:
        try:
            pkgs = parse_requirements_packages(target_dir)
            osv_status = "no_supported_packages"
            if pkgs:
                osv_findings = query_osv_pypi(pkgs)
                findings.extend(osv_findings)
                packages_checked = len(pkgs)
                osv_status = "completed"
        except (OsvLookupError, OSError) as exc:
            osv_status = "error"
            if isinstance(exc, OsvLookupError):
                osv_findings = exc.findings
                findings.extend(osv_findings)
                packages_checked = exc.packages_checked
            message = str(exc) if isinstance(exc, OsvLookupError) else "Could not read a requirements file; OSV check incomplete."
            errors.append({"check": "osv", "message": message})

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "ok": not errors,
        "files_scanned": files_scanned,
        "mcp_files_scanned": mcp_files_scanned,
        "checks": {
            "osv": {"status": osv_status, "packages_checked": packages_checked},
            "mcp": {
                "status": ("error" if any(e["check"] == "filesystem" for e in errors) else "completed") if check_mcp else "not_requested",
                "files_scanned": mcp_files_scanned,
            },
        },
        "errors": errors,
        "total_findings": len(findings),
        "osv_cve_findings": len(osv_findings),
        "counts": counts,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Booly AI Security Gate — Python AST & OSV.dev CVE Scanner")
    ap.add_argument("--target", default=".", help="Directory to scan")
    ap.add_argument("--fail-on", default="CRITICAL", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
    ap.add_argument("--check-osv", action="store_true", help="Query live Google OSV.dev for requirements.txt CVEs")
    ap.add_argument("--check-mcp", action="store_true", help="Check matching MCP JSON files for suspicious text patterns")
    ap.add_argument("--allow-incomplete", action="store_true", help="Allow exit success for incomplete checks; report still has ok=false")
    ap.add_argument("--json-out", default="", help="Optional JSON report path")
    args = ap.parse_args(argv)

    report = scan_directory(Path(args.target).resolve(), check_osv=args.check_osv, check_mcp=args.check_mcp)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    # Emit GitHub Actions inline annotations
    for error in report["errors"]:
        print(f"::error::Incomplete {error['check']} check: {error['message']}")
    for f in report["findings"][:50]:
        lvl = "error" if f["severity"] in {"CRITICAL", "HIGH"} else "warning"
        print(f"::{lvl} file={f['file']},line={f['line']}::[{f['severity']} {f['cwe']}] {f['rule']} — {f['fix']}")

    summary_lines = [
        "## Booly AI Security Gate Report",
        f"- **Python Files Scanned:** `{report['files_scanned']}`",
        f"- **MCP Files Scanned:** `{report['mcp_files_scanned']}`",
        f"- **OSV Status:** `{report['checks']['osv']['status']}`",
        f"- **Incomplete Checks:** `{len(report['errors'])}`",
        f"- **Findings:** `{report['total_findings']}` (CRITICAL: `{report['counts']['CRITICAL']}`, HIGH: `{report['counts']['HIGH']}`, MEDIUM: `{report['counts']['MEDIUM']}`)",
        "",
        "> [Booly Open Labs](https://boolybmc.github.io/booly-geo-hub/) · Scoped heuristic checks; no findings do not establish safety.",
    ]
    gh_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_summary:
        with open(gh_summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(summary_lines) + "\n")
    else:
        print("\n".join(summary_lines))

    if report["errors"] and not args.allow_incomplete:
        return 2
    if args.fail_on != "NONE":
        min_rank = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= min_rank for f in report["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
