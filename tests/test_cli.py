import io
import sys

from log_redactor_regex.cli import main


def test_example_log_is_redacted_line_by_line(examples, tmp_path, capsys):
    out = tmp_path / "out.log"
    assert main([str(examples / "app.log"), "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == (examples / "app.redacted.log").read_text(encoding="utf-8")
    assert "redacted 8:" in capsys.readouterr().err


def test_reads_standard_input(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("ip 10.0.0.1\n"))
    assert main([]) == 0
    captured = capsys.readouterr()
    assert captured.out == "ip [IP]\n"


def test_quiet_and_only(examples, tmp_path, capsys):
    out = tmp_path / "o.log"
    assert main([str(examples / "app.log"), "--out", str(out), "--only", "email", "--quiet"]) == 0
    assert capsys.readouterr().err == ""
    assert "[EMAIL]" in out.read_text(encoding="utf-8") and "[IP]" not in out.read_text(encoding="utf-8")


def test_missing_file_exits_two(tmp_path, capsys):
    assert main([str(tmp_path / "missing.log")]) == 2
    assert "cannot read input" in capsys.readouterr().err


def test_unwritable_output_exits_two_with_a_message(examples, tmp_path, capsys):
    assert main([str(examples / "app.log"), "--out", str(tmp_path / "missing" / "out.log")]) == 2
    err = capsys.readouterr().err
    assert "cannot write output" in err and "Traceback" not in err
