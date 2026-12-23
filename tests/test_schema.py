"""PW-03: envelope conforms to the shared suite schema and every emitted
category is a registered taxonomy slug."""
import json
import os
import re
from pathlib import Path

import pytest

import pipewatch
from conftest import REPO_ROOT, head, run_cli, write_workflow

SUITE_SCHEMA_DIR = REPO_ROOT / "tests" / "suite_schema"
# GOSSAMER_SCHEMA_DIR lets a multi-repo checkout (or an installed suite) be
# the contract source instead of the vendored copy; the vendored copy stays
# as the hermetic default for CI. Refresh it with
# `gossamer export-schema --dest tests/suite_schema`.
SCHEMA_DIR = Path(os.environ.get("GOSSAMER_SCHEMA_DIR", SUITE_SCHEMA_DIR))
LIVE_SCHEMA_DIR = Path(os.environ.get(
    "GOSSAMER_SCHEMA_DIR", REPO_ROOT.parent / "gossamer-suite" / "schema"))
ENVELOPE = SCHEMA_DIR / "finding-envelope.schema.json"
CATEGORIES = SCHEMA_DIR / "categories.json"

# The categories pipewatch can emit. Checked against the vendored taxonomy
# (which is always present) and the suite-schema drift test below.
PIPEWATCH_CATEGORIES = {
    "pull-request-target", "script-injection", "permission-misconfig",
    "mutable-pin", "invalid-pin", "workflow-chain", "runner-drift",
    "pipeline-file-change", "workflow-step-tampering", "self-hosted-runner",
    "coverage-gap", "artifact-integrity", "slopsquatting",
    "known-vulnerability", "dependency-stale", "secret-exposure",
}


def _validate(report: dict) -> None:
    import jsonschema
    schema = json.loads(ENVELOPE.read_text())
    jsonschema.Draft202012Validator(schema).validate(report)


def _registered_categories() -> set[str]:
    return {c["slug"] for c in json.loads(CATEGORIES.read_text())["categories"]}


@pytest.mark.skipif(
    not (LIVE_SCHEMA_DIR / "finding-envelope.schema.json").exists(),
    reason="gossamer-suite checkout not available")
def test_vendored_schema_matches_suite_checkout():
    for name in ("finding-envelope.schema.json", "categories.json"):
        assert (SUITE_SCHEMA_DIR / name).read_bytes() == (LIVE_SCHEMA_DIR / name).read_bytes(), (
            f"{name} drifted from gossamer-suite; refresh tests/suite_schema/")


def _rich_repo(repo):
    write_workflow(repo, "unsafe.yml", """\
name: unsafe
on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    runs-on: self-hosted
    env:
      TITLE: ${{ github.event.pull_request.title }}
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "$TITLE"
      - uses: docker://alpine:3.19
""")
    write_workflow(repo, "chain-source.yml", """\
name: chain-source
on: pull_request
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo
""")
    write_workflow(repo, "chain-sink.yml", """\
name: chain-sink
on:
  workflow_run:
    workflows: [chain-source]
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo
""")


def test_workflow_run_chain_uses_registered_slug(repo):
    _rich_repo(repo)
    findings = pipewatch.static_analysis(repo)
    cats = {f["category"] for f in findings}
    assert "workflow-chain" in cats
    assert "workflow_run_chain" not in cats


def test_every_category_pipewatch_can_emit_is_registered():
    registered = _registered_categories()
    assert PIPEWATCH_CATEGORIES <= registered
    for slug in PIPEWATCH_CATEGORIES:
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", slug), slug


def test_real_static_envelope_is_schema_valid(repo):
    _rich_repo(repo)
    res = run_cli("static", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)  # stdout stays pure JSON
    _validate(report)
    assert report["summary"]["total"] == len(report["findings"])
    for f in report["findings"]:
        assert f["category"] in _registered_categories()
        assert re.fullmatch(r"^[A-Z]{2,3}-[A-Z0-9]+-[0-9]{3,}$", f["id"])


def test_real_audit_envelope_is_schema_valid(repo):
    _rich_repo(repo)
    sha = head(repo)
    (repo / ".pipewatch_baseline").write_text(sha + "\n")
    res = run_cli("audit", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    _validate(report)
    assert report["baseline_commit"] == sha
    for f in report["findings"]:
        assert f["category"] in _registered_categories()


def test_coverage_gap_envelope_is_schema_valid(repo):
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    _validate(report)
    assert report["summary"]["non_scored_count"] == 1


def test_synthetic_all_categories_envelope(repo):
    findings = [
        pipewatch._finding(f"PW-XXX-{i:03d}", "INFO", cat, f"t {cat}", "d", "loc")
        for i, cat in enumerate(sorted(PIPEWATCH_CATEGORIES), 1)
    ]
    report = pipewatch.build_report(findings, repo, None)
    registered = _registered_categories()
    assert {f["category"] for f in report["findings"]} <= registered
    _validate(report)


def test_artifact_integrity_finding_is_registered_and_schema_valid(repo):
    write_workflow(repo, "artifact.yml", """\
name: artifact
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/upload-artifact@v4
        with:
          name: out
          path: .
          include-hidden-files: true
""")
    res = run_cli("static", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    _validate(report)
    art = [f for f in report["findings"] if f["id"].startswith("PW-ART-")]
    assert len(art) == 1
    assert art[0]["category"] == "artifact-integrity"
    assert art[0]["category"] in _registered_categories()
    assert art[0]["severity"] == "HIGH"


def test_secret_exposure_finding_is_registered_and_schema_valid(repo):
    write_workflow(repo, "secrets.yml", """\
name: secrets
on: push
jobs:
  call:
    uses: octo/shared/.github/workflows/deploy.yml@v1
    secrets: inherit
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo '${{ fromJSON(secrets.CONFIG) }}'
""")
    res = run_cli("static", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    _validate(report)
    sec = [f for f in report["findings"] if f["id"].startswith("PW-SEC-")]
    assert len(sec) == 2
    assert {f["category"] for f in sec} == {"secret-exposure"}
    assert "secret-exposure" in _registered_categories()
    assert {f["severity"] for f in sec} == {"HIGH"}


def test_cache_poisoning_finding_is_registered_and_schema_valid(repo):
    write_workflow(repo, "pr-target.yml", """\
name: pr-target
on: pull_request_target
jobs:
  warm:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache/save@v4
        with: {path: ~/.npm, key: deps-linux-x64}
""")
    write_workflow(repo, "release.yml", """\
name: release
on:
  push:
    tags: ["v*"]
jobs:
  publish:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/cache/restore@v4
        with: {path: ~/.npm, key: deps-linux-x64}
""")
    res = run_cli("static", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    _validate(report)
    cache = [f for f in report["findings"] if f["id"].startswith("PW-CACHE-")]
    assert len(cache) == 1
    assert cache[0]["category"] == "artifact-integrity"
    assert cache[0]["category"] in _registered_categories()
    assert cache[0]["severity"] == "HIGH"
    assert "pr-target.yml" in cache[0]["title"]
    assert "release.yml" in cache[0]["title"]


def test_unsound_condition_finding_is_registered_and_schema_valid(repo):
    write_workflow(repo, "cond.yml", """\
name: cond
on: pull_request_target
permissions:
  contents: write
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - name: deploy
        if: contains(github.head_ref, 'release')
        run: echo ${{ secrets.TOKEN }}
""")
    res = run_cli("static", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    _validate(report)
    cond = [f for f in report["findings"] if f["id"].startswith("PW-COND-")]
    assert len(cond) == 1
    assert cond[0]["category"] == "script-injection"
    assert cond[0]["category"] in _registered_categories()
    assert cond[0]["severity"] == "HIGH"
    assert "github.head_ref" in cond[0]["evidence"]


def test_workflow_command_injection_is_registered_and_schema_valid(repo):
    write_workflow(repo, "wcmd.yml", """\
name: wcmd
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "X=${{ github.event.issue.title }}" >> $GITHUB_ENV
""")
    res = run_cli("static", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    _validate(report)
    wcmd = [f for f in report["findings"] if f["id"].startswith("PW-WCMD-")]
    assert len(wcmd) == 1
    assert wcmd[0]["category"] == "script-injection"
    assert wcmd[0]["category"] in _registered_categories()
    assert wcmd[0]["severity"] == "HIGH"
    assert "github.event.issue.title" in wcmd[0]["evidence"]


def test_shell_hygiene_finding_is_registered_and_schema_valid(repo):
    write_workflow(repo, "shell.yml", """\
name: shell
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://example.invalid/x.sh | bash
""")
    res = run_cli("static", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    _validate(report)
    sh = [f for f in report["findings"] if f["id"].startswith("PW-SH-")]
    assert len(sh) == 1
    assert sh[0]["category"] == "script-injection"
    assert sh[0]["category"] in _registered_categories()
    assert sh[0]["severity"] == "HIGH"
    assert "curl | bash" in sh[0]["evidence"]
