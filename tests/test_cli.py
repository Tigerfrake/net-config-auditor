import json
from pathlib import Path

from netaudit.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
INSECURE = str(SAMPLES / "R1-insecure.cfg")
HARDENED = str(SAMPLES / "R2-hardened.cfg")


def test_folder_audit_reports_both_devices_and_fails(capsys):
    code = main([str(SAMPLES)])
    out = capsys.readouterr().out
    assert "R1-insecure" in out and "R2-hardened" in out
    assert code == 1  # insecure sample has HIGH findings


def test_hardened_only_exits_zero(capsys):
    assert main([HARDENED]) == 0
    assert "score 100/100" in capsys.readouterr().out


def test_fail_on_none_always_zero(capsys):
    assert main([INSECURE, "--fail-on", "none"]) == 0


def test_json_output_is_valid(capsys):
    main([str(SAMPLES), "-f", "json", "--fail-on", "none"])
    doc = json.loads(capsys.readouterr().out)
    assert [d["device"] for d in doc["devices"]] == ["R1-insecure", "R2-hardened"]
    assert doc["devices"][0]["score"] == 0
    assert doc["devices"][1]["findings"] == []


def test_min_severity_filters_display(capsys):
    main([INSECURE, "--min-severity", "high", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert "[HIGH]" in out
    assert "[LOW]" not in out and "[INFO]" not in out


def test_markdown_has_summary_table(capsys):
    main([str(SAMPLES), "-f", "md", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert "| Device | Score |" in out
    assert "### [HIGH] NET-001" in out


def test_out_file_written(tmp_path, capsys):
    target = tmp_path / "report.md"
    main([INSECURE, "-f", "md", "-o", str(target), "--fail-on", "none"])
    assert target.exists() and "NET-001" in target.read_text()


def test_no_configs_exits_two(tmp_path, capsys):
    assert main([str(tmp_path)]) == 2


def test_bad_severity_exits_two(capsys):
    assert main([INSECURE, "--min-severity", "banana"]) == 2


def test_reports_never_leak_secrets(capsys):
    for fmt in ("text", "md", "json"):
        main([INSECURE, "-f", fmt, "--fail-on", "none"])
        out = capsys.readouterr().out
        for secret in ("cisco123", "admin123", "FAKEHASH"):
            assert secret not in out