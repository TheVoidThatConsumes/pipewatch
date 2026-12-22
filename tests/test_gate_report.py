"""Unit tests for the CI gate (scripts/gate_report.py)."""
import json
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import gate_report  # noqa: E402


def _f(sev, cat, loc=".github/workflows/a.yml::j::step[0]", fid="PW-X-001"):
    return {"id": fid, "severity": sev, "category": cat, "title": "t", "location": loc}


def test_non_drift_high_blocks():
    report = {"findings": [_f("HIGH", "permission-misconfig")]}
    assert gate_report.blocking_findings(report, changed=set()) == report["findings"]


def test_non_drift_critical_blocks_even_in_changed_file():
    report = {"findings": [_f("CRITICAL", "script-injection")]}
    assert len(gate_report.blocking_findings(report, changed={".github/workflows/a.yml"})) == 1


def test_drift_in_changed_file_is_not_blocking():
    report = {"findings": [_f("HIGH", "workflow-step-tampering")]}
    assert gate_report.blocking_findings(report, changed={".github/workflows/a.yml"}) == []


def test_drift_in_untouched_file_blocks():
    report = {"findings": [_f("HIGH", "workflow-step-tampering",
                              loc=".github/workflows/other.yml::j::step[0]")]}
    assert len(gate_report.blocking_findings(report, changed={".github/workflows/a.yml"})) == 1


def test_drift_without_changed_file_info_is_not_blocking():
    report = {"findings": [_f("HIGH", "pipeline-file-change")]}
    assert gate_report.blocking_findings(report, changed=None) == []


def test_medium_non_drift_does_not_block():
    report = {"findings": [_f("MEDIUM", "mutable-pin")]}
    assert gate_report.blocking_findings(report, changed=set()) == []


def test_non_scored_finding_always_blocks():
    report = {"findings": [{"id": "PW-GAP-001", "severity": "INFO",
                            "category": "coverage-gap", "non_scored": True,
                            "title": "not analyzed", "location": "x"}]}
    blocking = gate_report.blocking_findings(report, changed=set())
    assert len(blocking) == 1
    assert blocking[0]["non_scored"] is True


def test_non_scored_finding_blocks_despite_drift_category():
    report = {"findings": [{"id": "PW-GAP-002", "severity": "INFO",
                            "category": "workflow-step-tampering", "non_scored": True,
                            "title": "not analyzed", "location": ".github/workflows/a.yml"}]}
    assert len(gate_report.blocking_findings(report, changed={".github/workflows/a.yml"})) == 1


def test_summary_non_scored_count_blocks_when_findings_lack_the_flag():
    report = {"findings": [], "summary": {"non_scored_count": 1}}
    blocking = gate_report.blocking_findings(report, changed=None)
    assert len(blocking) == 1
    assert blocking[0]["non_scored"] is True


def test_malformed_report_file(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    assert gate_report.main(["gate_report.py", str(bad)]) == 2
    assert gate_report.main(["gate_report.py"]) == 2


def test_cli_blocks_and_passes(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_BASE_REF", raising=False)
    monkeypatch.delenv("GITHUB_BEFORE", raising=False)
    blocked = tmp_path / "blocked.json"
    blocked.write_text(json.dumps({"findings": [_f("HIGH", "invalid-pin")]}))
    assert gate_report.main(["gate_report.py", str(blocked)]) == 1
    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps({"findings": [_f("MEDIUM", "mutable-pin")]}))
    assert gate_report.main(["gate_report.py", str(clean)]) == 0
