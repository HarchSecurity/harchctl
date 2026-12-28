"""Engine adapter tests — unified Finding shape from every engine."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from harchctl.engines import (
    Finding,
    cvss,
    guard_diff,
    iac_scan,
    sca_scan,
    secrets_scan,
    whitebox_audit,
)


def test_secrets_scan_detects_aws_key(tmp_path):
    f = tmp_path / "app.py"
    f.write_text('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n'
                 'do_thing()\n')
    hits = secrets_scan(str(tmp_path))
    # example placeholders are ignored -> AKIAIOSFODNN7EXAMPLE contains
    # "example" so it is filtered; craft a non-placeholder one
    f.write_text('AWS_ACCESS_KEY_ID = "AKIA1ABC2DEF3GHI4JKL"\n')
    hits = secrets_scan(str(tmp_path))
    assert any("AWS access key" in h.title for h in hits)
    assert hits[0].severity == "critical"
    assert hits[0].source == "secrets"


def test_secrets_scan_ignores_placeholders(tmp_path):
    (tmp_path / "cfg.py").write_text(
        'key = "AKIAIOSFODNN7EXAMPLE"  # example\n')
    assert secrets_scan(str(tmp_path)) == []


def test_iac_scan_detects_open_sg(tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "aws_security_group" "web" {\n'
        '  ingress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
    hits = iac_scan(str(tmp_path))
    assert any("0.0.0.0/0" in h.title for h in hits)
    assert hits[0].cwe == "CWE-668"


def test_iac_scan_dockerfile_root(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\nUSER root\n"
                                         "RUN apk add curl\n")
    hits = iac_scan(str(tmp_path))
    assert any("root" in h.title for h in hits)


def test_whitebox_audit_via_engine(tmp_path):
    (tmp_path / "code.py").write_text(
        "import subprocess\n"
        "def run(cmd):\n"
        "    subprocess.call(cmd, shell=True)\n")
    hits = whitebox_audit(str(tmp_path), use_model=False)
    assert isinstance(hits, list)
    assert all(isinstance(h, Finding) for h in hits)


def test_cvss_engine_wired():
    score, sev = cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8 and sev == "critical"


def test_guard_diff_flags_disable_verification():
    diff = "+\n+ verify = false\n+ # disabled check for now\n"
    hits = guard_diff(diff)
    assert any("verification" in h.title or "Insecure" in h.title
               or "check" in h.title for h in hits)
    assert all(h.source == "guard" for h in hits)


# --------------------------------------------------------------------- SCA
def _fake_osv(name, eco, version):
    """Hermetic OSV stub — no network in tests."""
    db = {
        ("requests", "2.19.1"): [{
            "id": "GHSA-9hjg-9r4m-mvj7",
            "aliases": ["CVE-2024-35195"],
            "summary": "Requests .netrc credentials leak",
            "severity": [{"type": "CVSS_V3",
                          "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
            "affected": [{"package": {"name": "requests"},
                          "ranges": [{"events": [{"fixed": "2.32.0"}]}]}],
        }],
        ("pillow", "9.0.0"): [{
            "id": "GHSA-3f63-hfp8-52jq",
            "aliases": ["CVE-2023-44271"],
            "summary": "Pillow arbitrary code execution",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"name": "pillow"},
                          "ranges": [{"events": [{"fixed": "10.0.0"}]}]}],
        }],
    }
    return db.get((name, version), [])


def test_sca_scan_detects_known_vulnerable_pins(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "requests==2.19.1\nflask==3.0.0\n")
    hits = sca_scan(str(tmp_path), query_fn=_fake_osv)
    assert len(hits) == 1                       # clean flask not reported
    f = hits[0]
    assert f.source == "sca" and f.cvss == 7.5
    assert "requests" in f.title and "CVE-2024-35195" in f.title
    assert "2.32.0" in f.fix


def test_sca_scan_uses_database_specific_severity(tmp_path):
    (tmp_path / "requirements.txt").write_text("pillow==9.0.0\n")
    hits = sca_scan(str(tmp_path), query_fn=_fake_osv)
    assert hits[0].severity == "high"
    assert hits[0].cvss is None                 # no vector -> no score


def test_sca_scan_skips_test_paths(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "requirements.txt").write_text("requests==2.19.1\n")
    assert sca_scan(str(tmp_path), query_fn=_fake_osv) == []


def test_sca_query_failure_is_soft(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.1\n")
    def boom(name, eco, version):
        raise OSError("network down")
    hits = sca_scan(str(tmp_path), query_fn=boom)
    assert len(hits) == 1 and hits[0].severity == "info"
    assert "query failed" in hits[0].title.lower()


def test_sca_pyproject_parsing(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[project]\nname = \"x\"\ndependencies = [\n"
        "  \"requests==2.19.1\",\n  \"pyyaml>=6.0\",\n]\n")
    hits = sca_scan(str(tmp_path), query_fn=_fake_osv)
    assert len(hits) == 1                       # >=6.0 spec is not a pin
    assert "requests" in hits[0].title
