# harchctl

**The Harch Security command center** — one CLI that wires every Harch
engine into a single workflow with one unified report format.

## What it does

`harchctl analyze` runs every engine over a codebase and merges the
results into one deduplicated, severity-ranked report:

- **whitebox** — static audit: taint flows (command injection, SQLi,
  path traversal from user input), weak crypto, secrets, semgrep bridge
- **iac** — Terraform / Kubernetes / Dockerfile misconfigurations
  (open security groups, privileged containers, root users, embedded secrets)
- **secrets** — high-signal credential sweep (AWS keys, GitHub tokens,
  private keys, API keys) with placeholder filtering
- **sca** — dependency vulnerability scan against **live OSV.dev data**
  (requirements.txt / pyproject.toml exact pins): CVE + GHSA ids,
  CVSS scores via the pentest engine, and the exact fixed version to
  upgrade to. One finding per CVE (GHSA/PYSEC duplicates merged).

Plus single-purpose commands:

| Command | Purpose | Engine |
|---|---|---|
| `harchctl cvss <vector>` | CVSS v3.1 calculator | pentest |
| `harchctl scope <target> <scope.yml>` | engagement scope gate | pentest |
| `harchctl guard <diff>` | PR guard: hidden channels + risky patterns | evals |
| `harchctl triage <cve.json>` | CVE triage | vuln-research |
| `harchctl bench --suite cvss_calc` | run HarchSecBench | evals |
| `harchctl index <summary.json>` | Leviathan Harch Index (16 domains × 6 tiers) | evals |

## Install

```bash
# inside the harch monorepo (siblings pentest/, whitebox/, evals/, ... )
pip install -e ./harchctl
```

## Use

```bash
harchctl analyze . --out report.md          # full analysis, markdown report
harchctl analyze . --out report.json        # machine-readable
harchctl analyze . --include-tests          # don't suppress test fixtures
harchctl analyze . --engines secrets,iac    # subset of engines
```

Findings inside test/demo paths are tagged `test-fixture` and suppressed
by default (they are usually planted samples that verify the detectors).
`auto_verify` marks likely false positives (e.g. PyTorch `model.eval()`
flagged as "Dynamic eval") with a visible status line.

## GitHub Action (PR guard)

This repo doubles as a reusable action. In any org repository:

```yaml
- uses: HarchSecurity/harchctl/.github/workflows/pr-guard.yml@main
```

or compose it yourself:

```yaml
- uses: HarchSecurity/harchctl@main
  with:
    fail-on-findings: 'true'
```

The action installs harchctl, diffs the PR against its base, and runs
`harchctl guard` — hidden-channel payloads and risky patterns fail the
check. `action.yml` documents the inputs.

A scheduled `self-scan.yml` also runs the engines against this repo
every Monday and uploads the report as an artifact.

## Exit codes

`analyze` returns 0 even with findings — the report is the deliverable.
`guard` returns 2 when the diff is rejected (use in CI).

## Unified finding schema

Every engine normalizes to: `source, path, line, title, cwe, severity,
cvss, explanation, fix, tags` — so results from every Harch engine land
in one table and one JSON.
