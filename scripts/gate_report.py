#!/usr/bin/env python3
"""Gate a pipewatch JSON report.

Blocks on:
- any HIGH/CRITICAL finding outside the baseline-drift categories, and
- baseline-drift findings (workflow-step-tampering, pipeline-file-change)
  in files this change does not touch (unexpected drift).

Drift in files the change touches is review material, not a gate failure:
an intentional pipeline edit always changes step fingerprints until the
signed baseline is regenerated after merge. Changed files come from git
(PR base ref or push before-SHA) when available; without that information
only the first rule applies.

Usage: gate_report.py REPORT.json
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

DRIFT_CATEGORIES = {"workflow-step-tampering", "pipeline-file-change"}
BLOCKING_SEVERITIES = {"HIGH", "CRITICAL"}


def changed_files(base_ref: str | None = None, before: str | None = None) -> set[str] | None:
    """Files changed by this PR/push, or None when git can't tell us."""
    cmds = []
    if base_ref:
        cmds.append(["git", "diff", "--name-only", f"origin/{base_ref}...HEAD"])
    if before and set(before) != {"0"}:
        cmds.append(["git", "diff", "--name-only", f"{before}..HEAD"])
    for cmd in cmds:
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            return {line for line in r.stdout.splitlines() if line}
    return None


def blocking_findings(report: dict, changed: set[str] | None) -> list[dict]:
    """Findings that must fail the gate.

    Non-scored findings always block (fail closed, matching gossamer-suite's
    gate convention): they mean something was not evaluated, not that it was
    clean. Beyond that: any non-drift HIGH/CRITICAL, and drift in a file this
    change does not touch.
    """
    out = []
    for f in report.get("findings", []):
        if not isinstance(f, dict):
            continue
        if f.get("non_scored") is True:
            out.append(f)
            continue
        severity = f.get("severity")
        category = f.get("category")
        location = str(f.get("location", ""))
        if severity in BLOCKING_SEVERITIES and category not in DRIFT_CATEGORIES:
            out.append(f)
        elif category in DRIFT_CATEGORIES and changed is not None:
            paths = {p.strip() for p in location.split(",") if p.strip()}
            if not any(p.split("::", 1)[0] in changed for p in paths):
                out.append(f)
    summary = report.get("summary")
    if (isinstance(summary, dict) and summary.get("non_scored_count")
            and not any(f.get("non_scored") is True for f in out)):
        # Summary says non-scored findings exist but none carried the flag:
        # fail closed rather than trust the discrepancy.
        out.append({"id": "PW-SUMMARY-NONSCORED", "severity": "INFO",
                    "category": "coverage-gap", "non_scored": True,
                    "title": "summary reports non-scored findings",
                    "location": ""})
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: gate_report.py REPORT.json", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, json.JSONDecodeError) as e:
        print(f"error: cannot read report: {e}", file=sys.stderr)
        return 2
    if not isinstance(report, dict):
        print("error: report is not a JSON object", file=sys.stderr)
        return 2
    changed = changed_files(os.environ.get("GITHUB_BASE_REF"), os.environ.get("GITHUB_BEFORE"))
    blocking = blocking_findings(report, changed)
    for f in blocking:
        print(f"{f.get('severity')} {f.get('id')} {f.get('category')} {f.get('title')}",
              file=sys.stderr)
    print(f"blocking findings: {len(blocking)} "
          f"(changed-files filter: {'on' if changed is not None else 'off'})")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
