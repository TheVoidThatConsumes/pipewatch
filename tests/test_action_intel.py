"""PW-I2: action reputation checks -- typosquat, advisories, archived."""
import json
import os
import shutil
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

import pipewatch
import pipewatch_verify
from conftest import REPO_ROOT, git, run_cli, write_workflow

SCHEMA_DIR = REPO_ROOT / "tests" / "suite_schema"


def _workflow(*uses_lines: str) -> str:
    steps = "\n".join(f"      - uses: {ref}" for ref in uses_lines)
    return ("on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
            f"    steps:\n{steps}\n")


def _intel(repo):
    return pipewatch.audit_action_intel(repo)


def _category(intel, slug):
    return [f for f in intel.findings if f["category"] == slug]


# ── typosquatting ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("ref,target", [
    ("actons/checkout@v4", "actions/checkout"),
    ("actions/checkoutt@v4", "actions/checkout"),
    ("action/checkout@v4", "actions/checkout"),
    ("actions/check-out@v4", "actions/checkout"),
    ("actons/cache@v4", "actions/cache"),
])
def test_typosquat_detected(repo, ref, target):
    write_workflow(repo, "typo.yml", _workflow(ref))
    hits = _category(_intel(repo), "slopsquatting")
    assert len(hits) == 1
    assert hits[0]["severity"] == "HIGH"
    assert hits[0]["id"].startswith("PW-ACT-")
    assert target in hits[0]["description"]
    assert target in hits[0]["evidence"]


@pytest.mark.parametrize("ref", [
    "actions/checkout@v4",          # the popular action itself
    "Actions/Checkout@v4",         # action refs are case-insensitive
    "actions/cache/save@v4",        # subdirectory of a popular action
    "my-org/deploy@v1",            # unrelated action
])
def test_typosquat_negatives(repo, ref):
    write_workflow(repo, "ok.yml", _workflow(ref))
    assert _category(_intel(repo), "slopsquatting") == []


# ── known-vulnerable versions ───────────────────────────────────────────────

@pytest.mark.parametrize("ref,hit", [
    ("tj-actions/changed-files@v45", True),
    ("tj-actions/changed-files@v1", True),
    ("tj-actions/changed-files@v46", True),     # partial major intersects 46.0.0
    ("tj-actions/changed-files@v46.0.1", False),
    ("tj-actions/changed-files@v47", False),
    ("dawidd6/action-download-artifact@v5", True),
    ("dawidd6/action-download-artifact@v6", False),
    ("reviewdog/action-setup@v1", True),
    ("reviewdog/action-setup@v1.2.0", False),
])
def test_known_vulnerable_version(repo, ref, hit):
    write_workflow(repo, "vuln.yml", _workflow(ref))
    hits = _category(_intel(repo), "known-vulnerability")
    assert bool(hits) is hit, ref
    if hit:
        assert hits[0]["severity"] in ("HIGH", "CRITICAL")


def test_known_vulnerable_compromised_sha(repo):
    sha = "f0d342d24037bb11d26b9bd8496e0808ba32e9ec"
    write_workflow(repo, "vuln.yml", _workflow(f"reviewdog/action-setup@{sha}"))
    hits = _category(_intel(repo), "known-vulnerability")
    assert len(hits) == 1
    assert "CVE-2025-30154" in hits[0]["description"]


# ── archived actions (offline) ──────────────────────────────────────────────

def test_archived_offline_hit(repo):
    write_workflow(repo, "arch.yml", _workflow("actions/create-release@v1"))
    hits = _category(_intel(repo), "dependency-stale")
    assert len(hits) == 1
    assert hits[0]["severity"] == "MEDIUM"
    assert "actions/create-release" in hits[0]["title"]


def test_archived_offline_negative(repo):
    write_workflow(repo, "ok.yml", _workflow("actions/checkout@v4"))
    assert _category(_intel(repo), "dependency-stale") == []


# ── dataset freshness / bounds ──────────────────────────────────────────────

def test_stale_dataset_warns(repo, tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    shutil.copytree(pipewatch._DATA_DIR, data_dir)
    advisory_file = data_dir / "action_advisories.json"
    payload = json.loads(advisory_file.read_text())
    payload["checked"] = "2020-01-01"
    advisory_file.write_text(json.dumps(payload))
    monkeypatch.setattr(pipewatch, "_DATA_DIR", data_dir)

    intel = _intel(repo)
    assert any("stale" in w and "2020-01-01" in w for w in intel.warnings)
    report = pipewatch.build_report([], repo, None, intel.warnings)
    assert report["warnings"] == intel.warnings


def test_oversized_dataset_is_refused(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "popular_actions.json").write_text(
        "x" * (pipewatch._MAX_DATASET_BYTES + 1))
    monkeypatch.setattr(pipewatch, "_DATA_DIR", data_dir)
    actions, warnings = pipewatch._load_popular_actions()
    assert actions == []
    assert any("larger than" in w for w in warnings)


def test_missing_datasets_are_coverage_gaps(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(pipewatch, "_DATA_DIR", tmp_path / "does-not-exist")
    intel = _intel(repo)
    gaps = [f for f in intel.findings if f["category"] == "coverage-gap"]
    assert len(gaps) == 3
    assert all(f["non_scored"] is True for f in gaps)
    assert all(f["id"].startswith("PW-DATA-") for f in gaps)


def test_hostile_long_action_name_is_bounded(repo):
    write_workflow(repo, "long.yml", _workflow(f"{'a' * 5000}/checkout@v4"))
    intel = _intel(repo)
    assert _category(intel, "slopsquatting") == []


# ── --token GitHub API path (mocked) ─────────────────────────────────────────

def test_token_archived_api_mocked(repo, monkeypatch):
    write_workflow(repo, "api.yml", _workflow("some-org/some-action@v1"))
    calls = []

    def fake(owner_repos, token, version, max_repos=25):
        calls.append((list(owner_repos), token))
        return {"some-org/some-action": True}, ["archived check skipped for x: boom"]

    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags", fake)
    intel = pipewatch.audit_action_intel(repo, token="t0k")
    assert calls and calls[0][1] == "t0k"
    hits = [f for f in intel.findings if "GitHub API" in f["title"]]
    assert len(hits) == 1
    assert hits[0]["category"] == "dependency-stale"
    assert "archived check skipped for x: boom" in intel.warnings


def test_no_token_means_no_network(repo, monkeypatch):
    write_workflow(repo, "api.yml", _workflow("some-org/some-action@v1"))

    def boom(*args, **kwargs):
        raise AssertionError("network must not be used without --token")

    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags", boom)
    assert pipewatch.audit_action_intel(repo).findings == []


def test_token_skips_offline_archived_repos(repo, monkeypatch):
    write_workflow(repo, "arch.yml", _workflow("actions/create-release@v1"))
    seen = []

    def fake(owner_repos, token, version, max_repos=25):
        seen.extend(owner_repos)
        return {}, []

    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags", fake)
    intel = pipewatch.audit_action_intel(repo, token="t0k")
    assert seen == []
    assert len(_category(intel, "dependency-stale")) == 1


def test_cli_token_flag_reaches_archived_check(repo, monkeypatch, capsys):
    import argparse

    write_workflow(repo, "api.yml", _workflow("some-org/some-action@v1"))
    seen = []

    def fake(owner_repos, token, version, max_repos=25):
        seen.append((list(owner_repos), token))
        return {}, []

    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags", fake)
    args = argparse.Namespace(repo=str(repo), token="t0k", verify_shas=False,
                              json=True, verbose=False, fail_on="none")
    with pytest.raises(SystemExit) as exc:
        pipewatch.cmd_pin_audit(args)
    assert exc.value.code == 0
    assert seen == [(["some-org/some-action"], "t0k")]
    assert json.loads(capsys.readouterr().out)["tool"] == "pipewatch"


# ── dedupe with the pin audit, envelope, category registration ─────────────

def test_pin_audit_dedupes_action_intel(repo):
    write_workflow(repo, "mix.yml", _workflow(
        "tj-actions/changed-files@v45",
        "actions/checkout@v4",
    ))
    res = run_cli("pin-audit", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)

    vuln = [f for f in report["findings"]
            if f["category"] == "known-vulnerability"]
    assert len(vuln) == 1
    assert "tj-actions/changed-files" in vuln[0]["title"]

    # The ref already reported by PW-ACT is not repeated as a generic pin.
    assert not [f for f in report["findings"]
                if f["category"] == "mutable-pin"
                and "tj-actions/changed-files" in f["title"]]
    # An unrelated unpinned action is still reported by the pin audit.
    assert [f for f in report["findings"]
            if f["category"] == "mutable-pin"
            and "actions/checkout" in f["title"]]


def test_pin_audit_envelope_schema_valid_and_categories_registered(repo):
    import jsonschema

    write_workflow(repo, "all.yml", _workflow(
        "actons/checkout@v4",
        "tj-actions/changed-files@v45",
        "actions/create-release@v1",
        "actions/checkout@v4",
    ))
    res = run_cli("pin-audit", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)

    schema = json.loads(
        (SCHEMA_DIR / "finding-envelope.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(report)

    registered = {c["slug"] for c in
                  json.loads((SCHEMA_DIR / "categories.json").read_text())["categories"]}
    for f in report["findings"]:
        assert f["category"] in registered
        assert f["id"].startswith("PW-")

    act = [f for f in report["findings"] if f["id"].startswith("PW-ACT-")]
    assert {f["category"] for f in act} == {
        "slopsquatting", "known-vulnerability", "dependency-stale"}
    assert [f["id"] for f in act] == sorted(f["id"] for f in act)


# ── review follow-ups: missing verify module, network layer, bounds ─────────

def test_token_without_verify_module_degrades_to_warning(repo, monkeypatch):
    write_workflow(repo, "api.yml", _workflow("some-org/some-action@v1"))
    monkeypatch.setitem(sys.modules, "pipewatch_verify", None)
    intel = pipewatch.audit_action_intel(repo, token="t0k")
    assert any("pipewatch_verify.py is not available" in w
               for w in intel.warnings)
    assert _category(intel, "dependency-stale") == []


def test_verify_shas_without_verify_module_is_clean_error(repo, monkeypatch):
    monkeypatch.setitem(sys.modules, "pipewatch_verify", None)
    with pytest.raises(SystemExit) as exc:
        pipewatch._run_verify_shas(repo, None)
    assert exc.value.code == 2


def test_token_cli_without_verify_module_has_no_traceback(tmp_path):
    r = tmp_path / "r"
    (r / ".github" / "workflows").mkdir(parents=True)
    git(r, "init", "-q")
    git(r, "config", "user.email", "t@t")
    git(r, "config", "user.name", "t")
    (r / ".github" / "workflows" / "wf.yml").write_text(
        _workflow("some-org/some-action@v1"))
    git(r, "add", "-A")
    git(r, "commit", "-qm", "init")

    script = tmp_path / "pipewatch.py"
    shutil.copy(REPO_ROOT / "pipewatch.py", script)
    # Simulate the missing module deterministically: an installed pipewatch
    # would otherwise satisfy the import from site-packages (CI), while a
    # source-only machine would not.
    shadow = tmp_path / "shadow"
    shadow.mkdir()
    (shadow / "pipewatch_verify.py").write_text(
        "raise ImportError('simulated: no pipewatch_verify')\n")
    res = subprocess.run(
        [sys.executable, str(script), "pin-audit", "--json", "--token",
         "faketoken", str(r)],
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "PYTHONPATH": str(shadow)})
    assert "Traceback" not in res.stderr
    report = json.loads(res.stdout)
    assert any("pipewatch_verify.py is not available" in w
               for w in report.get("warnings", []))


def test_tj_actions_malicious_sha_is_listed(repo):
    sha = "0e58ed8671d6b60d0890c21b07f8835ace038e67"
    write_workflow(repo, "vuln.yml", _workflow(f"tj-actions/changed-files@{sha}"))
    hits = _category(_intel(repo), "known-vulnerability")
    assert len(hits) == 1
    assert "CVE-2025-30066" in hits[0]["description"]


def _fake_response(payload):
    class _Resp:
        status = 200

        def read(self, n=-1):
            return (payload if isinstance(payload, bytes)
                    else json.dumps(payload).encode())

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    return _Resp()


def test_fetch_repo_archived_true_and_request_shape(monkeypatch):
    seen = []

    def fake_urlopen(req, timeout):
        seen.append((req.full_url, req.get_header("Authorization"), timeout))
        return _fake_response({"archived": True})

    monkeypatch.setattr(pipewatch_verify.urllib.request, "urlopen", fake_urlopen)
    assert pipewatch_verify._fetch_repo_archived(
        "Actions", "Checkout", "tok", "1.0") is True
    assert seen == [("https://api.github.com/repos/Actions/Checkout",
                     "Bearer tok", 10)]


def test_fetch_repo_archived_false(monkeypatch):
    monkeypatch.setattr(pipewatch_verify.urllib.request, "urlopen",
                        lambda req, timeout: _fake_response({"archived": False}))
    assert pipewatch_verify._fetch_repo_archived("a", "b", None, "1") is False


def test_fetch_repo_archived_404_is_none(monkeypatch):
    def raise_404(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

    monkeypatch.setattr(pipewatch_verify.urllib.request, "urlopen", raise_404)
    assert pipewatch_verify._fetch_repo_archived("a", "b", None, "1") is None


def test_fetch_repo_archived_network_error_raises(monkeypatch):
    def boom(req, timeout):
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(pipewatch_verify.urllib.request, "urlopen", boom)
    with pytest.raises(pipewatch_verify.VerifyNetworkError):
        pipewatch_verify._fetch_repo_archived("a", "b", None, "1")


def test_fetch_repo_archived_invalid_json_raises(monkeypatch):
    monkeypatch.setattr(pipewatch_verify.urllib.request, "urlopen",
                        lambda req, timeout: _fake_response(b"{"))
    with pytest.raises(pipewatch_verify.VerifyNetworkError):
        pipewatch_verify._fetch_repo_archived("a", "b", None, "1")


def test_fetch_repo_archived_rejects_path_traversal(monkeypatch):
    called = []
    monkeypatch.setattr(pipewatch_verify.urllib.request, "urlopen",
                        lambda *a, **k: called.append(a))
    with pytest.raises(pipewatch_verify.VerifyNetworkError):
        pipewatch_verify._fetch_repo_archived("..", "foo", None, "1")
    assert called == []


def test_fetch_archived_flags_caps_lookups_at_25(monkeypatch):
    calls = []
    monkeypatch.setattr(
        pipewatch_verify, "_fetch_repo_archived",
        lambda o, n, t, v: calls.append(f"{o}/{n}") or False)
    repos = [f"o{i}/r{i}" for i in range(30)]
    flags, warnings = pipewatch_verify.fetch_archived_flags(repos, None, "1")
    assert len(calls) == 25
    assert len(flags) == 25
    assert any("limited to 25" in w for w in warnings)


def test_fetch_archived_flags_dedupes_case_insensitively(monkeypatch):
    calls = []
    monkeypatch.setattr(
        pipewatch_verify, "_fetch_repo_archived",
        lambda o, n, t, v: calls.append(f"{o}/{n}") or False)
    flags, _ = pipewatch_verify.fetch_archived_flags(
        ["Foo/Bar", "foo/bar", "FOO/BAR"], None, "1")
    assert calls == ["Foo/Bar"]
    assert list(flags) == ["Foo/Bar"]


def test_fetch_archived_flags_skips_invalid_names(monkeypatch):
    calls = []
    monkeypatch.setattr(
        pipewatch_verify, "_fetch_repo_archived",
        lambda o, n, t, v: calls.append(f"{o}/{n}") or False)
    _flags, warnings = pipewatch_verify.fetch_archived_flags(
        ["../foo", "ok/repo"], None, "1")
    assert calls == ["ok/repo"]
    assert any("../foo" in w for w in warnings)


def test_fetch_archived_flags_turns_errors_into_warnings(monkeypatch):
    def fake(owner, name, token, version):
        if owner == "gone":
            return None
        if owner == "err":
            raise pipewatch_verify.VerifyNetworkError("boom")
        return False

    monkeypatch.setattr(pipewatch_verify, "_fetch_repo_archived", fake)
    flags, warnings = pipewatch_verify.fetch_archived_flags(
        ["gone/repo", "err/repo", "ok/repo"], None, "1")
    assert flags == {"ok/repo": False}
    assert len(warnings) == 2


def test_typosquat_two_edit_band_for_long_names():
    popular = [("actions/checkout",
                pipewatch._normalize_action_name("actions/checkout"))]
    normalized = pipewatch._normalize_action_name("actons/checkoutt")
    assert pipewatch._typosquat_match(normalized, popular) == (
        "actions/checkout", 2)


def test_version_range_introduced_is_inclusive():
    rng = pipewatch._parse_version_range("v1.0.0")
    assert pipewatch._version_range_hits(rng, (1, 0, 0), None) is True


def test_version_range_fixed_is_exclusive():
    rng = pipewatch._parse_version_range("v46.0.1")
    assert pipewatch._version_range_hits(rng, None, (46, 0, 1)) is False


def test_advisory_tag_match_is_case_insensitive():
    ref = pipewatch.ActionRef(
        "wf.yml", "j", 0, None, "reviewdog/action-setup@V1",
        "reviewdog/action-setup")
    advisory = {"action": "reviewdog/action-setup",
                "vulnerable_refs": ["v1"]}
    assert pipewatch._advisory_match(ref, advisory) is not None


def test_archived_api_groups_refs_case_insensitively(repo, monkeypatch):
    write_workflow(repo, "api.yml", _workflow("Foo/Bar@v1", "foo/bar@v1"))

    def fake(repos, token, version, max_repos=25):
        assert repos == ["Foo/Bar"]  # one lookup for both spellings
        return {"Foo/Bar": True}, []

    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags", fake)
    intel = pipewatch.audit_action_intel(repo, token="t0k")
    hits = _category(intel, "dependency-stale")
    assert len(hits) == 1
    assert "2 step(s)" in hits[0]["description"]


def test_severity_merge_keeps_highest(repo, tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    shutil.copytree(pipewatch._DATA_DIR, data_dir)
    advisory_file = data_dir / "action_advisories.json"
    payload = json.loads(advisory_file.read_text())
    payload["advisories"].append({
        "action": "tj-actions/changed-files", "id": "PW-TEST-CRIT",
        "severity": "CRITICAL", "introduced": "1.0.0", "fixed": "46.0.1",
        "summary": "test override", "source": "test"})
    advisory_file.write_text(json.dumps(payload))
    monkeypatch.setattr(pipewatch, "_DATA_DIR", data_dir)

    write_workflow(repo, "vuln.yml", _workflow("tj-actions/changed-files@v45"))
    hits = _category(_intel(repo), "known-vulnerability")
    assert len(hits) == 1
    assert hits[0]["severity"] == "CRITICAL"


def test_advisory_list_is_capped():
    ref = pipewatch.ActionRef("wf.yml", "j", 0, None, "x/y@v1", "x/y")
    entry = {"action": "x/y", "vulnerable_refs": ["zzz"] * 149 + ["v1"]}
    assert pipewatch._advisory_match(ref, entry) is None


def test_dataset_entry_cap(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    entries = [f"o{i}/r{i}" for i in range(600)]
    entries[550] = "zzz/unique"
    (data_dir / "popular_actions.json").write_text(json.dumps(
        {"checked": "2026-12-22", "actions": entries}))
    monkeypatch.setattr(pipewatch, "_DATA_DIR", data_dir)
    actions, _ = pipewatch._load_popular_actions()
    assert len(actions) == pipewatch._MAX_DATASET_ENTRIES
    assert "zzz/unique" not in actions


def test_future_checked_date_warns(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "popular_actions.json").write_text(json.dumps(
        {"checked": "2999-01-01", "actions": ["actions/checkout"]}))
    monkeypatch.setattr(pipewatch, "_DATA_DIR", data_dir)
    _actions, warnings = pipewatch._load_popular_actions()
    assert any("future" in w for w in warnings)


def test_advisory_subdir_key_is_rejected_with_warning(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "action_advisories.json").write_text(json.dumps({
        "checked": "2026-12-22",
        "advisories": [{"action": "actions/checkout/sub", "id": "X",
                        "severity": "HIGH"}]}))
    monkeypatch.setattr(pipewatch, "_DATA_DIR", data_dir)
    advisories, warnings = pipewatch._load_action_advisories()
    assert advisories == []
    assert any("skipped" in w for w in warnings)


def test_archived_invalid_entry_warns(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "archived_actions.json").write_text(json.dumps({
        "checked": "2026-12-22",
        "actions": [{"action": "not-a-repo"}, {"action": "ok/repo"}]}))
    monkeypatch.setattr(pipewatch, "_DATA_DIR", data_dir)
    archived, warnings = pipewatch._load_archived_actions()
    assert list(archived) == ["ok/repo"]
    assert any("invalid action" in w for w in warnings)


def test_pin_dedupe_strips_whitespace(repo):
    write_workflow(repo, "ws.yml",
                   "on: push\njobs:\n  j:\n    steps:\n"
                   "      - uses: ' actons/checkout@v4 '\n")
    res = run_cli("pin-audit", "--json", str(repo))
    report = json.loads(res.stdout)
    cats = [f["category"] for f in report["findings"]]
    assert cats.count("slopsquatting") == 1
    assert "mutable-pin" not in cats


def test_job_level_reusable_workflow_uses_is_analyzed(repo):
    write_workflow(repo, "rw.yml", """\
on: push
jobs:
  call:
    uses: actons/checkout/.github/workflows/x.yml@v1
""")
    typo = _category(_intel(repo), "slopsquatting")
    assert len(typo) == 1
    assert typo[0]["location"] == (
        ".github/workflows/rw.yml::call::reusable-workflow")


def test_job_level_reusable_workflow_is_pin_audited(repo):
    write_workflow(repo, "rw.yml", """\
on: push
jobs:
  call:
    uses: actions/checkout/.github/workflows/x.yml@v1
""")
    findings = pipewatch.audit_pinning(repo)
    assert len(findings) == 1
    assert findings[0].uses_ref == (
        "actions/checkout/.github/workflows/x.yml@v1")
