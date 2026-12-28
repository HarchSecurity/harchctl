"""CLI end-to-end tests."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from harchctl.cli import main


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit as e:
        assert e.code == 0


def test_cli_cvss(capsys):
    assert main(["cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]) == 0
    out = capsys.readouterr().out
    assert "9.8" in out and "critical" in out


def test_cli_analyze_end_to_end(tmp_path, capsys):
    (tmp_path / "app.py").write_text(
        'import os\nAWS_SECRET_ACCESS_KEY = "'
        'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n'
        'os.system("ls " + user_input)\n')
    rc = main(["analyze", str(tmp_path), "--out", str(tmp_path / "r.md")])
    assert rc == 0
    out = capsys.readouterr().out
    assert "raw findings" in out
    assert (tmp_path / "r.md").exists()
    md = (tmp_path / "r.md").read_text()
    assert "# Harch Security" in md
