# 🛡️ Booly AI Security Gate (`v2.0`) — MCP Tool-Poisoning Firewall, Python AST & OSV.dev CVE GitHub Action

Drop a **sub-second, zero-dependency** security & MCP firewall gate into any GitHub Actions CI pipeline — **zero `pip install`, zero API keys, 100% Python 3.10+ stdlib**.

[![Try Live MCP Firewall Free](https://img.shields.io/badge/Try_MCP_Firewall_Live-FREE_DEMO-10b981?style=for-the-badge)](https://booly-os-gateway-production.up.railway.app/store#live-playground)
[![Hosted API #15](https://img.shields.io/badge/x402_API_%2315-%240.02_Base_USDC-38bdf8?style=for-the-badge)](https://www.x402scan.com/server/58f09bf8-2b79-4009-b216-f9b3ad6691af)

## What It Catches Automatically on Every Pull Request
- **NEW (`v2.0`) MCP Tool-Poisoning & Rug-Pull Firewall (`mcp_firewall.py`)**: Scans MCP server manifests (`mcp.json`, `server.json`, tool schemas) for hidden `<IMPORTANT>` prompt overrides, `.env`/`id_rsa` exfiltration, remote shell pipes, and cross-tool shadowing.
- **Command Injection (`CWE-78`)**: `subprocess.*(..., shell=True)`, `os.system()`, `os.popen()`
- **Unsafe Deserialization (`CWE-502`)**: `pickle.loads()`, `marshal.loads()`, `yaml.load()` without `SafeLoader`
- **Dynamic Code Execution (`CWE-94`)**: `eval()`, `exec()`
- **SQL Injection (`CWE-89`)**: formatted/concatenated `.execute(f"SELECT ...")` strings
- **Hardcoded Secrets (`CWE-798`)**: AWS keys, GitHub tokens, Stripe live keys, PEM private keys
- **Live PyPI Supply-Chain CVEs (`OSV.dev`)**: Checks `requirements*.txt` against Google's live `OSV.dev` database

## Quickstart (GitHub Actions)
```yaml
name: Booly AI Security & MCP Gate
on: [push, pull_request]
jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: boolybmc/booly-ai-security-gate@v2
        with:
          target-dir: "."
          fail-on: "CRITICAL"
          check-osv: "true"
```

## Live PQC-Attested Cloud API & Hosted `/mcp`
Need runtime MCP tool verification inside autonomous agents with Post-Quantum (`SHA3-512` + `BLAKE2b`) receipts?
- **Free Live Playground & API Keys (Base/Solana USDC + Card):** [https://booly-os-gateway-production.up.railway.app/store](https://booly-os-gateway-production.up.railway.app/store)
- **Pay-Per-Call Endpoint (`$0.02` Base USDC via x402 v2):** `GET https://booly-os-gateway-production.up.railway.app/x402/v1/mcp-firewall`
- **Hosted Streamable HTTP `/mcp` (19 Tools):** `https://booly-os-gateway-production.up.railway.app/mcp` (`booly_mcp_firewall`, `booly_ai_cve_audit`, `booly_security_audit`)

Built by **Blayne McVeen · Booly Open Labs**.
