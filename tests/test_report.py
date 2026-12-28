"""Unified report rendering tests."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from harchctl.engines import Finding
from harchctl.report import dedupe, rank, render_json, render_markdown, write_report


def _mk(sev="high", line=3, title="X", source="whitebox"):
    return Finding(source=source, path=f"src/{line}.py", line=line,
                   title=title, severity=sev)


def test_dedupe_same_location_different_engines():
    a = _mk(title="SQL injection")
    b = _mk(title="SQL injection", source="iac")
    assert len(dedupe([a, b])) == 1


def test_rank_severity_first():
    fs = [_mk(sev="low"), _mk(sev="critical"), _mk(sev="medium")]
    r = rank(fs)
    assert [f.severity for f in r] == ["critical", "medium", "low"]


def test_render_markdown_contains_all_findings():
    md = render_markdown([_mk(), _mk(sev="critical", line=9)],
                         "src", ["whitebox", "iac"])
    assert "CRITICAL" in md and "HIGH" in md
    assert "src/3.py:3" in md and "src/9.py:9" in md


def test_render_json_is_valid_and_counts():
    js = render_json([_mk(), _mk(sev="low")], "src", ["whitebox"])
    import json
    d = json.loads(js)
    assert d["total"] == 2
    assert d["by_severity"] == {"high": 1, "low": 1}


def test_write_report_json_and_md(tmp_path):
    p1 = write_report([_mk()], "t", ["whitebox"],
                      str(tmp_path / "r.json"))
    p2 = write_report([_mk()], "t", ["whitebox"],
                      str(tmp_path / "r.md"))
    assert Path(p1).exists() and Path(p2).exists()
    assert "# Harch Security" in Path(p2).read_text()
