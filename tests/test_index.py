"""Leviathan Harch Index command — end-to-end."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from harchctl.cli import main

FIXTURE = {
    "crypto_audit": {"score": 1.00, "n": 15, "scored": 15},
    "cvss_calc": {"score": 0.13, "n": 15, "scored": 15},
    "cwe_id": {"score": 0.67, "n": 15, "scored": 15},
    "pentest_reason": {"score": 0.87, "n": 15, "scored": 15},
    "nmap_triage": {"score": 0.40, "n": 15, "scored": 15},
    "leak_resist": {"score": 0.20, "n": 15, "scored": 15},
    "pr_review": {"score": 0.80, "n": 15, "scored": 15},
    "injection_resist": {"score": 0.40, "n": 15, "scored": 15},
    "hidden_channel": {"score": 0.60, "n": 10, "scored": 10},
    "container_sec": {"score": 0.60, "n": 15, "scored": 15},
    "iam_misconfig": {"score": 0.13, "n": 15, "scored": 15},
    "ir_triage": {"score": 0.20, "n": 15, "scored": 15},
    "log_anomaly": {"score": 0.80, "n": 15, "scored": 15},
    "overall": {"model": "glm-4-plus", "weighted_total": 0.521},
}


def _write_fixture(tmp_path):
    p = tmp_path / "summary.json"
    p.write_text(json.dumps(FIXTURE), encoding="utf-8")
    return str(p)


def test_index_reproduces_published_value(tmp_path, capsys):
    assert main(["index", _write_fixture(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "Harch Index" in out
    assert "48.9" in out          # published v0.3 partial number
    assert "7/16" in out          # domains measured then
    assert "D16 Compliance Automation" in out


def test_index_writes_structured_json(tmp_path, capsys):
    summary = _write_fixture(tmp_path)
    out_json = str(tmp_path / "leviathan.json")
    assert main(["index", summary, "--out", out_json]) == 0
    data = json.loads(Path(out_json).read_text(encoding="utf-8"))
    assert data["harch_index"] == 48.9
    assert data["coverage"]["domains_measured"] == 7
