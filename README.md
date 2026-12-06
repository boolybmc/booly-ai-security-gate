# Booly AI Security Gate — Zero-Dependency Python AST & OSV.dev CVE GitHub Action

Drop a **sub-second, zero-dependency** Python security gate into any GitHub Actions CI pipeline — **zero `pip install`, zero API keys, 100% Python 3.10+ stdlib**.

## What It Catches Automatically on Every Pull Request
- **Command Injection (`CWE-78`)**: `subprocess.*(..., shell=True)`, `os.system()`, `os.popen()`
- **Unsafe Deserialization (`CWE-502`)**: `pickle.loads()`, `marshal.loads()`, `yaml.load()` without `SafeLoader`
- **Dynamic Code Execution (`CWE-94`)**: `eval()`, `exec()`
- **SQL Injection (`CWE-89`)**: formatted/concatenated `.execute(f"SELECT ...")` strings
- **Hardcoded Secrets (`CWE-798`)**: AWS access keys, GitHub tokens, Stripe live keys, PEM private keys
- **Live PyPI Supply-Chain CVEs (`OSV.dev`)**: automatically checks `requirements*.txt` against Google's live `OSV.dev` database

## Quick Start (3 Lines in `.github/workflows/security.yml`)

```yaml
name: Security Gate
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: boolybmc/booly-ai-security-gate@v1
        with:
          fail-on: HIGH
          check-osv: "true"
```

## Run Locally
```bash
python3 scanner.py --target . --fail-on HIGH --check-osv
```

## Deep Intelligence API & Hosted MCP (For Autonomous Coding Agents)
Need real-time OSV.dev AI/ML vulnerability feeds (`692+` CVEs across LangChain, vLLM, PyTorch, LiteLLM, Gradio, MLflow) or PQC-signed verification receipts inside Claude/Cursor/OpenClaw?
- **Hosted Streamable HTTP MCP (Zero Accounts / Zero Keys):** `https://booly-os-private-gateway.onrender.com/mcp`
- **Live x402 Base USDC APIs (`x402scan`):** https://www.x402scan.com/server/66d5ad95-c2b2-4f43-9909-16e5c446ce4f
- **Open Public Tools & Live CVE Dashboard:** https://boolybmc.github.io/booly-geo-hub/

MIT License · **Booly Open Labs**
