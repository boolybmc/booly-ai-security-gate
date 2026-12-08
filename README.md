# Booly AI Security Gate — Python AST, MCP patterns, and OSV lookups

A lightweight Python 3.10+ security check using only the standard library. It reports selected Python AST patterns, possible hardcoded secrets, suspicious text patterns in matching MCP JSON files, and optional PyPI advisory matches from OSV. No pip installs or API keys are required. Runtime depends on repository size and network availability.

This is a heuristic review aid. A completed scan with no findings means these checks found no matches in their supported inputs; it does not establish that a repository or MCP tool is safe.

## Supported checks

- **Python AST patterns:** `subprocess.*(..., shell=True)`, `os.system`, `os.popen`, unsafe pickle/marshal/YAML calls, `eval`/`exec`, and formatted or concatenated `.execute()` arguments.
- **Possible secrets in Python source:** selected AWS key, GitHub token, Stripe live key, and private-key header patterns.
- **MCP text patterns:** six regular-expression rules for instruction overrides, possible secret exfiltration, shell commands, hidden directive tags, cross-tool instructions, and dynamic execution. The Action enables this check by default. It scans raw text in recursively discovered `.json` files whose names contain `mcp`, `tool`, `server`, or `agent` (case-insensitive name matching).
- **OSV PyPI lookups:** package names and simple `==` pins extracted from root-level `requirements*.txt` files. Inputs are queried in batches of 50. Returned advisory IDs are reported without the previous five-finding cap.

The directory scan skips `.git`, `.venv`, `venv`, `__pycache__`, `node_modules`, `.mypy_cache`, `.pytest_cache`, `dist`, and `build`.

## GitHub Actions

Pin the Action to the full commit SHA you have reviewed. This change does not move the existing `v2` tag; do not assume an older tag contains these fixes.

```yaml
name: Booly AI Security Gate
on: [push, pull_request]
jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      # Replace the placeholder with the reviewed full commit SHA.
      - uses: boolybmc/booly-ai-security-gate@REVIEWED_COMMIT_SHA
        with:
          target-dir: "."
          fail-on: "CRITICAL"
          check-osv: "true"
          check-mcp: "true"
          allow-incomplete: "false"
```

| Input | Default | Meaning |
| --- | --- | --- |
| `target-dir` | `.` | Directory to scan. |
| `fail-on` | `CRITICAL` | Minimum finding severity that fails the job; `NONE` disables failure from findings. |
| `check-osv` | `true` | Request OSV lookups for supported requirements files. |
| `check-mcp` | `true` | Scan matching MCP JSON files for suspicious text patterns. |
| `allow-incomplete` | `false` | Explicitly allow incomplete checks to avoid exit code 2; errors remain in output and JSON, and finding severity still applies. |

## CLI and reports

```bash
python3 scanner.py --target . --check-osv --check-mcp --fail-on HIGH --json-out report.json
python3 -m unittest discover -s tests -v
```

The CLI requires `--check-osv` and `--check-mcp` to enable those optional checks; the composite Action passes them from its inputs. It emits GitHub annotations, a step summary, and optional JSON. JSON `ok` describes whether requested checks completed without recorded errors, not whether findings are absent or the target is safe. `checks.osv.status` distinguishes `not_requested`, `no_supported_packages`, `completed`, and `error`. Package/file counts describe the observed scope.

Exit codes:

- **0:** no findings at or above the selected threshold and no recorded incomplete checks, unless `--allow-incomplete` was explicitly selected.
- **1:** findings at or above the selected threshold.
- **2:** a requested check was incomplete, even with `--fail-on NONE`. This takes precedence over findings unless `--allow-incomplete` is selected.

OSV timeouts, HTTP errors, invalid JSON, missing batch results, malformed vulnerability records, and paginated responses are errors, not clean scans. Pagination is detected but not followed; the scan is incomplete until remaining results can be reviewed. If a later batch or page is incomplete, confirmed findings already obtained remain in the report and still enforce the severity threshold, including with `--allow-incomplete`. `packages_checked` counts package queries whose returned results were complete. OSV errors leave JSON `ok: false`, `checks.osv.status: "error"`, and an `errors` entry, including when incomplete checks are explicitly allowed. Unreadable supported requirements files are also errors.

## Scope and limitations

- AST rules inspect recognizable syntax; they do not perform dataflow/taint analysis or prove exploitability. Aliases and dynamic behavior can evade them. Files that Python cannot parse receive only the source-text secret checks.
- MCP checks inspect text patterns, not live tool execution, trust boundaries, schema changes over time, or all forms of prompt injection. They can miss threats and flag benign examples. No persistent baseline or rug-pull detection is implemented.
- Standalone `mcp_firewall.py` returns `NO_PATTERN_MATCH` when no pattern matches. Its retained `risk_score` and `trust_score` fields are arithmetic pattern weights, not calibrated probabilities or a security certification. Its hash prefix is a content fingerprint, not a digital signature or proof of who produced the result.
- Requirements parsing is intentionally limited: no lockfile or `pyproject.toml` resolution, recursive `-r` includes, transitive dependency discovery, or full requirements syntax/environment evaluation. For unpinned entries, OSV receives a package name without an installed version; a match does not prove that the deployed version is affected. Duplicate names are collapsed by the existing parser.
- OSV's batch response supplies advisory IDs rather than full severity records. The scanner currently assigns these findings `HIGH` as a gate policy; this is not a verified CVSS score. The default `CRITICAL` threshold therefore reports OSV findings without failing the job for them. Choose `HIGH` if such matches should fail CI.
- The report is limited to the supported files found. `no_supported_packages`, zero files, and no matches are scope statements, not complete dependency or repository clearance. Unreadable scanned files and traversal errors are reported separately. The annotation stream is limited to 50 findings; the JSON contains all findings returned by the completed checks.
- These checks do not replace broader security review, runtime controls, or dependency-resolution tooling. No sub-second network lookup guarantee is made.

## Hosted service

The [Booly Open Labs storefront](https://booly-os-gateway-production.up.railway.app/store) and [hosted MCP endpoint](https://booly-os-gateway-production.up.railway.app/mcp) are separate deployments. This repository and its tests do not establish their payment readiness, availability, pricing, tool count, or security properties.

Built by **Blayne McVeen · Booly Open Labs**. MIT licensed.
