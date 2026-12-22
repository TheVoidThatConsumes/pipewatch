"""PW-17: TTY-aware colour, --fail-on severity control, exit-code separation."""
import json

import pipewatch
from conftest import run_cli, write_workflow


def test_no_ansi_when_stdout_is_piped(repo):
    res = run_cli("static", str(repo))
    assert res.returncode == 1
    assert "[MEDIUM]" in res.stdout
    assert "\x1b[" not in res.stdout


def test_use_color_respects_no_color_and_tty(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert pipewatch._use_color() is False
    monkeypatch.delenv("NO_COLOR")

    class _Tty:
        def isatty(self):
            return True

    monkeypatch.setattr(pipewatch.sys, "stdout", _Tty())
    assert pipewatch._use_color() is True


def test_no_ansi_without_tty(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert pipewatch._use_color() is False  # pytest captures stdout


def test_json_stdout_stays_pure_even_with_stderr_error(repo):
    res = run_cli("scan", "--json", str(repo))  # no baseline
    assert res.returncode == 1
    json.loads(res.stdout)  # pure JSON
    assert "error" in res.stderr


def test_error_exit_is_2_findings_exit_is_1(repo):
    assert run_cli("scan", "--json", str(repo)).returncode == 1  # coverage gap finding
    assert run_cli("scan", "--json", "--baseline=zzz", str(repo)).returncode == 2


def test_fail_on_high_ignores_medium(repo):
    res = run_cli("static", "--json", "--fail-on", "high", str(repo))
    assert res.returncode == 0
    report = json.loads(res.stdout)
    assert report["summary"]["MEDIUM"] >= 1
    assert report["summary"]["HIGH"] == 0


def test_fail_on_high_still_fails_on_high(repo):
    write_workflow(repo, "w.yml",
                   "on: push\npermissions: {contents: write}\njobs: {}\n")
    res = run_cli("static", "--json", "--fail-on", "high", str(repo))
    assert res.returncode == 1
    assert json.loads(res.stdout)["summary"]["HIGH"] >= 1


def test_default_fails_on_medium(repo):
    assert run_cli("static", "--json", str(repo)).returncode == 1


def test_fail_on_none_always_zero(repo):
    assert run_cli("static", "--fail-on", "none", str(repo)).returncode == 0


def test_invalid_fail_on_value_is_usage_error(repo):
    assert run_cli("static", "--fail-on", "bogus", str(repo)).returncode == 2


def test_version_flag():
    res = run_cli("--version")
    assert res.returncode == 0
    assert pipewatch.__version__ in res.stdout
