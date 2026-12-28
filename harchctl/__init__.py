"""harchctl — the unified Harch Security command center.

One CLI that wires every Harch engine into a single workflow:

  analyze   full security analysis of a codebase (whitebox engine +
            pentest-repo IaC/secret/container checks, deduplicated,
            CVSS-scored, one report)
  audit     whitebox static audit only (fast lane)
  scan      fast secret/IaC/container sweep only
  cvss      CVSS v3.1 calculator (pentest engine)
  scope     engagement scope check (pentest engine)
  bench     run HarchSecBench (evals engine)
  guard     guard a diff/PR (pr-guard model + hidden-channel checks)
  triage    triage an NVD/CVE record (vuln-research engine)
  report    merge multiple reports into one unified findings file

All findings share one schema (source, path, line, title, cwe, severity,
cvss, explanation, fix) so results from every engine land in one table.
"""
from . import engines, report

__version__ = "0.2.0"
__all__ = ["engines", "report"]
