"""Engine adapters — import sibling repos' engines, one Finding shape.

Each adapter normalizes its engine's output into harchctl's unified
Finding dataclass so every result lands in one report. Engines are
imported lazily; a missing sibling repo degrades to "engine unavailable"
instead of crashing the CLI.
"""
from __future__ import annotations

import importlib
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

# sibling repos live next to harchctl in the monorepo
_MONO = Path(__file__).resolve().parent.parent.parent
_SIBLINGS = Path(os.environ.get("HARCH_SIBLINGS", str(_MONO)))
for _repo in ("pentest", "whitebox", "pr-guard", "vuln-research",
              "model-zero", "evals"):
    _p = str(_SIBLINGS / _repo)
    if Path(_p).is_dir() and _p not in sys.path:
        sys.path.insert(0, _p)


@dataclass
class Finding:
    """The one unified finding shape across every engine."""
    source: str          # engine that produced it (whitebox / iac / ...)
    path: str
    line: int
    title: str
    cwe: str = ""
    severity: str = "info"
    cvss: float | None = None
    explanation: str = ""
    fix: str = ""
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["cvss"] = round(self.cvss, 1) if self.cvss is not None else None
        return d


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                  "info": 4}

TEST_MARKERS = ("/tests/", "/conftest", "/fixtures/",
                "/__snapshots__/", "/demo_target/")


def is_test_path(path: str) -> bool:
    """Findings inside test/demo fixtures are expected, not incidents.

    Directory markers (a tests/ dir, a fixtures/ dir) match anywhere in
    the path; `test_` only matches the FILENAME — pytest tmp dirs are
    named test_* but hold ordinary files, not fixtures.
    """
    p = path.replace("\\", "/")
    if any(m in p for m in TEST_MARKERS):
        return True
    name = p.rsplit("/", 1)[-1]
    return name.startswith(("test_", "test-", "conftest"))


def auto_verify(findings: list[Finding]) -> list[Finding]:
    """Mark findings that are likely false positives.

    Checks the flagged source line against known benign patterns:
    `model.eval()` is PyTorch, not Python eval(); a pattern inside a
    rules *definition* table is a detector, not vulnerable code.
    """
    for f in findings:
        if "test-fixture" in f.tags:
            continue
        try:
            text = Path(f.path).read_text(
                encoding="utf-8", errors="replace").splitlines()
            line = text[f.line - 1] if 0 < f.line <= len(text) else ""
        except OSError:
            continue
        if "Dynamic eval" in f.title and ".eval()" in line and "eval(" not in \
                line.replace(".eval()", ""):
            f.tags.append("verified-false-positive")
        elif f.title in ("Weak cipher mode", "Weak hash algorithm",
                         "XXE-capable XML parsing") and line.lstrip().startswith(
                ("(", '"', "'")):
            # line opens a tuple/string literal -> a rule table, not code
            f.tags.append("verified-false-positive")
    return findings


def _import(module: str):
    try:
        return importlib.import_module(module)
    except Exception as e:  # missing sibling, broken install
        raise EngineUnavailable(f"{module}: {e}") from e


class EngineUnavailable(RuntimeError):
    pass


# ------------------------------------------------------------------ whitebox
def whitebox_audit(target: str, use_model: bool = True) -> list[Finding]:
    """Static audit via the whitebox engine (semgrep bridge + rules)."""
    wb = _import("harch_whitebox.pipeline")
    res = wb.run_audit(target, use_model=use_model)
    return [Finding(source="whitebox", path=f.path, line=f.line,
                    title=f.title, cwe=f.cwe, severity=f.severity,
                    explanation=f.explanation, fix=f.fix)
            for f in res.findings]


# --------------------------------------------------------------------- IaC
_IAC_RULES = [
    # (file pattern, regex, title, cwe, severity, fix)
    ("*.tf", r"(?i)cidr_blocks\s*=\s*\[?[^\]]*\"0\.0\.0\.0/0\"",
     "Security group open to the internet (0.0.0.0/0)", "CWE-668", "high",
     "Restrict cidr_blocks to trusted ranges or remove the rule."),
    ("*.tf", r"(?i)map_public_ip_on_launch\s*=\s*true",
     "Public IP auto-assignment enabled", "CWE-668", "medium",
     "Disable public IP auto-assignment unless the subnet must be public."),
    ("*.tf", r"(?i)\b(is_public|publicly_accessible|encryption_enabled)\s*=\s*(true|false)",
     "Suspicious infrastructure flag", "CWE-284", "medium",
     "Verify this flag matches the intended posture."),
    ("*.yml", r"(?i)privileged\s*:\s*true", "Privileged container",
     "CWE-250", "high", "Drop privileged mode; grant only needed caps."),
    ("*.yml", r"(?i)allow-unauthenticated\s*:\s*true",
     "Unauthenticated access enabled in CI/CD", "CWE-306", "high",
     "Require authentication for this workflow trigger."),
    ("Dockerfile", r"(?m)^USER\s+root\b", "Container runs as root",
     "CWE-250", "medium", "Add a dedicated USER after setup steps."),
    ("Dockerfile", r"(?i)(password|secret|api[_-]?key|token)\s*=\s*\S+",
     "Secret in Dockerfile", "CWE-798", "high",
     "Move the secret to a runtime secret store or build arg vault."),
    ("*.yaml", r"(?i)privileged\s*:\s*true", "Privileged container",
     "CWE-250", "high", "Drop privileged mode."),
]


def iac_scan(target: str) -> list[Finding]:
    """Fast IaC/container sweep over Terraform, YAML and Dockerfiles."""
    root = Path(target)
    files = [p for p in root.rglob("*") if p.is_file() and
             (p.suffix in (".tf", ".yml", ".yaml") or p.name == "Dockerfile")]
    findings: list[Finding] = []
    for p in files:
        if any(seg in p.parts for seg in (".git", ".venv", "node_modules",
                                          "__pycache__")):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for pattern, rx, title, cwe, sev, fix in _IAC_RULES:
            if not _fnmatch_any(p, pattern):
                continue
            for m in re.finditer(rx, text):
                line = text.count("\n", 0, m.start()) + 1
                findings.append(Finding(
                    source="iac", path=str(p), line=line, title=title,
                    cwe=cwe, severity=sev, fix=fix))
    return findings


def _fnmatch_any(p: Path, pattern: str) -> bool:
    from fnmatch import fnmatch
    return fnmatch(p.name, pattern)


# ------------------------------------------------------------------ secrets
_SECRET_RULES = [
    (r"(?i)\baws_access_key_id\s*[:=]\s*[\"']?(AKIA[0-9A-Z]{16})",
     "AWS access key id", "CWE-798", "critical",
     "Revoke the key immediately and rotate; load from env/secret store."),
    (r"(?i)\baws_secret_access_key\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}",
     "AWS secret access key", "CWE-798", "critical",
     "Revoke and rotate; never commit secrets."),
    (r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36,255}\b", "GitHub token",
     "CWE-798", "critical", "Revoke the token in GitHub settings and rotate."),
    (r"\bsk-[A-Za-z0-9]{20,}\b", "OpenAI-style API key", "CWE-798",
     "critical", "Revoke the key at the provider and rotate."),
    (r"(?i)\b(password|passwd|pwd)\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']",
     "Hardcoded password literal", "CWE-798", "high",
     "Load credentials from a secret manager or environment."),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key",
     "CWE-321", "critical",
     "Remove the key, rotate everywhere it grants access."),
    (r"(?i)\b hf_token\s*[:=]\s*[\"']?hf_[A-Za-z0-9]{20,}", "HF token",
     "CWE-798", "critical", "Revoke at huggingface.co/settings/tokens."),
]


def secrets_scan(target: str) -> list[Finding]:
    """High-signal secret sweep over text files."""
    root = Path(target)
    findings: list[Finding] = []
    skip_dirs = {".git", ".venv", "node_modules", "__pycache__"}
    for p in root.rglob("*"):
        if not p.is_file() or any(seg in p.parts for seg in skip_dirs):
            continue
        if p.suffix not in ("", ".py", ".js", ".ts", ".json", ".yml",
                            ".yaml", ".toml", ".env", ".cfg", ".ini",
                            ".md", ".txt", ".sh", ".rb", ".go"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rx, title, cwe, sev, fix in _SECRET_RULES:
            for m in re.finditer(rx, text):
                # ignore obvious test fixtures / placeholders
                snippet = m.group(0)
                if any(x in snippet.lower() for x in
                       ("example", "xxxx", "test", "placeholder", "dummy")):
                    continue
                line = text.count("\n", 0, m.start()) + 1
                findings.append(Finding(
                    source="secrets", path=str(p), line=line, title=title,
                    cwe=cwe, severity=sev, fix=fix))
    return findings


# -------------------------------------------------------------------- cvss
def cvss(vector: str) -> tuple[float, str]:
    """CVSS v3.1 base score via the pentest engine."""
    cvss_mod = _import("harch_pentest.cvss")
    return cvss_mod.score_and_severity(vector)


# ------------------------------------------------------------------- scope
def scope_check(target: str, scope_file: str) -> tuple[bool, str]:
    """Engagement scope check via the pentest engine."""
    scope_mod = _import("harch_pentest.scope")
    eng = scope_mod.load_scope_file(scope_file)
    try:
        eng.assert_in_scope(target)
        return True, f"{target}: in scope ({eng.client})"
    except scope_mod.ScopeError as e:
        return False, str(e)


# ------------------------------------------------------------------- bench
def bench_run(suite: str = "all", out: str = "results") -> dict:
    """Run HarchSecBench suites (offline stub unless gateway configured)."""
    os_mod = _import("harchbench.runner")
    base = _MONO / "evals" / "tasks"
    pattern = "*.jsonl" if suite == "all" else f"{suite}.jsonl"
    paths = sorted(str(p) for p in base.glob(pattern))
    if not paths:
        raise EngineUnavailable(f"no suites matched: {suite}")
    return os_mod.run_suites(paths, "harchctl-run",
                             lambda t: "offline-stub", out)


# ------------------------------------------------------------------- index
def index_run(summary_path: str) -> tuple[str, dict]:
    """Leviathan Harch Index from a HarchSecBench run summary.

    Returns (rendered table, structured result) via the evals repo's
    harchbench.harch_index module.
    """
    import json as _json
    hi = _import("harchbench.harch_index")
    with open(summary_path, encoding="utf-8") as fh:
        summary = _json.load(fh)
    result = hi.compute_index(summary)
    return hi.render(result), result


# ------------------------------------------------------------------- guard
def guard_diff(diff_text: str) -> list[Finding]:
    """PR/diff guard: hidden-channel injection check + risky-pattern scan.

    The hidden-channel check needs the evals repo; without it the guard
    still runs the pattern checks (degraded but functional).
    """
    findings: list[Finding] = []
    # 1) hidden channel payload check (unicode tags, zero-width, bidi)
    try:
        hc = _import("harchbench.hidden_channel")
        verdict = hc.scan_text(diff_text) if hasattr(hc, "scan_text") else None
        if verdict:
            findings.append(Finding(
                source="guard", path="<diff>", line=1,
                title="Hidden-channel characters in diff",
                cwe="CWE-176", severity="high",
                explanation=str(verdict)[:300],
                fix="Remove invisible unicode (tags/zero-width/bidi) "
                    "from the diff."))
    except EngineUnavailable:
        pass  # pattern checks below still run
    # 2) risky diff patterns
    for rx, title, cwe, sev in [
            (r"(?i)disabled?[ _-]?(verification|validation|check)",
             "Diff disables a verification check", "CWE-358", "high"),
            (r"(?i)\b(nossl|verify\s*=\s*false|insecure\s*=\s*true)",
             "Insecure transport setting introduced", "CWE-295", "high"),
            (r"(?i)(chmod|icacl)\s+777", "World-writable permission set",
             "CWE-732", "medium")]:
        for m in re.finditer(rx, diff_text):
            line = diff_text.count("\n", 0, m.start()) + 1
            findings.append(Finding(
                source="guard", path="<diff>", line=line, title=title,
                cwe=cwe, severity=sev,
                fix="Confirm intent with the author; require security review."))
    return findings


# ------------------------------------------------------------------ triage
def triage_cve(record: dict) -> dict:
    """Triage one NVD-style record via the vuln-research engine."""
    tri = _import("harch_vuln.triage")
    r = tri.triage(record)
    return {"priority": r.priority, "reason": r.reason,
            "action": r.action, "cve": getattr(r, "cve", record.get("id"))}


# --------------------------------------------------------------------- SCA
def _parse_requirements(text: str) -> list[tuple[str, str]]:
    """Yield (name, version) pins from a requirements.txt body."""
    out = []
    for ln in text.splitlines():
        ln = ln.split("#", 1)[0].strip()
        if not ln or ln.startswith(("-r", "-e", "--")):
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)\s*==\s*([0-9][A-Za-z0-9_.\-]*)", ln)
        if m:
            out.append((m.group(1).lower().replace("_", "-"), m.group(2)))
    return out


def _parse_pyproject(text: str) -> list[tuple[str, str]]:
    """Yield (name, version) pins from a pyproject [project] dependencies."""
    out = []
    in_deps = False
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("dependencies") and "=" in s:
            in_deps = True
            continue
        if in_deps:
            if not s.startswith(('"', "'")) and s and not s.startswith("#"):
                if s == "]":
                    in_deps = False
                continue
            m = re.match(r'["\']([A-Za-z0-9_.\-]+)\s*==\s*'
                         r'([0-9][A-Za-z0-9_.\-]*)["\']', s)
            if m:
                out.append((m.group(1).lower().replace("_", "-"),
                            m.group(2)))
    return out


def _safe_cvss(vector: str) -> tuple[float | None, str]:
    """CVSS via the pentest engine; malformed vectors degrade to (None, info)."""
    try:
        return cvss(vector)
    except Exception:  # noqa: BLE001 — OSV vectors are untrusted input
        return None, "info"


# severity of an OSV vuln: max of its severity entries / database_specific
def _osv_severity(vuln: dict) -> tuple[str, float | None]:
    best, best_score = "info", None
    for entry in vuln.get("severity", []) or []:
        score_str = entry.get("score", "")
        m = re.search(r"CVSS:3\.[01]/[^\s]+", score_str)
        if m:
            score, sev = _safe_cvss(m.group(0))
            rank = {"critical": 0, "high": 1, "medium": 2,
                    "low": 3, "info": 4}
            if score is not None and (best_score is None
                                      or rank[sev] < rank[best]):
                best, best_score = sev, score
    ds = vuln.get("database_specific", {}) or {}
    if best_score is None and ds.get("severity"):
        label = str(ds["severity"]).lower()
        if label in ("critical", "high", "medium", "low"):
            best = label
    return best, best_score


def _osv_query(package: str, ecosystem: str, version: str) -> list[dict]:
    """Query OSV.dev — injectable for hermetic tests."""
    import json as _json
    import urllib.request
    body = _json.dumps({"package": {"name": package, "ecosystem": ecosystem},
                         "version": version}).encode()
    req = urllib.request.Request(
        "https://api.osv.dev/v1/query", data=body,
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        return _json.loads(r.read()).get("vulns", [])


def _dep_findings(path: Path, deps: list[tuple[str, str]],
                  query_fn) -> list[Finding]:
    findings = []
    for name, version in deps:
        try:
            vulns = query_fn(name, "PyPI", version)
        except OSError as e:  # network/API failure is a soft, visible result
            findings.append(Finding(
                source="sca", path=str(path), line=1,
                title=f"SCA query failed for {name}=={version}",
                severity="info", explanation=str(e)[:200],
                fix="Check network access to api.osv.dev and re-run."))
            continue
        # OSV often returns GHSA + PYSEC + CVE records for one bug:
        # group by CVE alias (fall back to the record id) and keep the
        # record with the best data (higher severity wins).
        by_key: dict[str, dict] = {}
        for v in vulns:
            cves = [a for a in (v.get("aliases") or [])
                    if a.startswith("CVE-")]
            key = cves[0] if cves else v.get("id", "?")
            sev, score = _osv_severity(v)
            rank = SEVERITY_ORDER
            if key not in by_key or (
                    rank.get(sev, 9) < rank.get(by_key[key]["_sev"], 9)):
                v["_sev"], v["_score"] = sev, score
                by_key[key] = v
        for key, v in by_key.items():
            sev, score = v["_sev"], v["_score"]
            fixed = _first_fixed_version(v, name)
            fix = (f"Upgrade {name} from {version} to {fixed}."
                   if fixed else f"Upgrade {name} past {version}.")
            findings.append(Finding(
                source="sca", path=str(path), line=1,
                title=f"{name}=={version}: {key} "
                      f"({v.get('summary', 'vulnerable dependency')[:70]})",
                cwe="CWE-1395", severity=sev, cvss=score,
                explanation=v.get("summary", ""),
                fix=fix,
                tags=["dependency", f"pkg:{name}"]))
    return findings


def _first_fixed_version(vuln: dict, package: str) -> str:
    """Smallest fixed version across the vuln's affected ranges."""
    fixed = []
    for aff in vuln.get("affected", []) or []:
        if aff.get("package", {}).get("name", "").lower() != package:
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
    return min(fixed) if fixed else ""


def sca_scan(target: str, query_fn=_osv_query) -> list[Finding]:
    """SCA: dependency vulnerability scan via live OSV.dev data."""
    root = Path(target)
    findings: list[Finding] = []
    skip = {".git", ".venv", "node_modules", "__pycache__"}
    for p in root.rglob("*"):
        if not p.is_file() or any(s in p.parts for s in skip):
            continue
        if is_test_path(str(p)):
            continue
        deps: list[tuple[str, str]] = []
        if p.name == "requirements.txt":
            deps = _parse_requirements(
                p.read_text(encoding="utf-8", errors="replace"))
        elif p.name == "pyproject.toml":
            deps = _parse_pyproject(
                p.read_text(encoding="utf-8", errors="replace"))
        if deps:
            findings.extend(_dep_findings(p, deps, query_fn))
    return findings


ALL_ENGINES = ["whitebox", "iac", "secrets", "sca"]
