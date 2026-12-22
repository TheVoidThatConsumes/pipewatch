"""PW-I3: impostor commits / ref confusion (offline, and opt-in network)."""
import json
import urllib.error
import urllib.request

import pytest

import pipewatch
import pipewatch_verify
from conftest import REPO_ROOT, run_cli, write_workflow

SCHEMA_DIR = REPO_ROOT / "tests" / "suite_schema"
SHA_A = "a" * 40
SHA_B = "b" * 40


def _workflow(*uses_lines: str) -> str:
    steps = "\n".join(f"      - uses: {ref}" for ref in uses_lines)
    return ("on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
            f"    steps:\n{steps}\n")


def _confusions(repo):
    return pipewatch.audit_ref_confusion(pipewatch.collect_action_refs(repo))


def _ref(uses: str, path: str = "wf.yml", job: str = "j", idx: int = 0):
    return pipewatch.ActionRef(path, job, idx, None, uses, uses.split("@")[0])


class _Resp:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


# ── offline: same SHA, different repositories ───────────────────────────────

def test_same_sha_two_repos_flagged(repo):
    write_workflow(repo, "conf.yml",
                   _workflow(f"acme-alpha/deploy@{SHA_A}",
                             f"acme-beta/deploy@{SHA_A}"))
    findings = _confusions(repo)
    assert len(findings) == 1
    f = findings[0]
    assert f["id"] == "PW-CONF-001"
    assert f["severity"] == "HIGH"
    assert f["category"] == "invalid-pin"
    assert SHA_A in f["evidence"]
    assert "acme-alpha/deploy" in f["evidence"]
    assert "acme-beta/deploy" in f["evidence"]


@pytest.mark.parametrize("refs", [
    # subdirectories of one repository share its commits
    (f"actions/cache@{SHA_A}", f"actions/cache/save@{SHA_A}"),
    # owner/repo names are case-insensitive
    (f"Actions/Checkout@{SHA_A}", f"actions/checkout@{SHA_A}"),
    # different SHAs for the same repository are ordinary version skew
    (f"actions/checkout@{SHA_A}", f"actions/checkout@{SHA_B}"),
    # a tag alias is not confusion (@v4 vs @v4.2.2 is normal)
    ("actions/checkout@v4", "actions/checkout@v4.2.2"),
])
def test_no_confusion_negatives(repo, refs):
    write_workflow(repo, "ok.yml", _workflow(*refs))
    assert _confusions(repo) == []


def test_same_file_collision_is_annotated(repo):
    write_workflow(repo, "conf.yml",
                   _workflow(f"acme-alpha/deploy@{SHA_A}",
                             f"acme-beta/deploy@{SHA_A}"))
    f = _confusions(repo)[0]
    assert "same-file=.github/workflows/conf.yml" in f["evidence"]
    assert "more than one action in one file" in f["description"]


def test_repeated_instances_group_into_one_finding(repo):
    write_workflow(repo, "one.yml", _workflow(f"acme-alpha/deploy@{SHA_A}"))
    write_workflow(repo, "two.yml",
                   _workflow(f"acme-beta/deploy@{SHA_A}",
                             f"acme-beta/deploy@{SHA_A}"))
    findings = _confusions(repo)
    assert len(findings) == 1
    assert "instances=3" in findings[0]["evidence"]


def test_different_shas_are_two_separate_findings(repo):
    write_workflow(repo, "conf.yml", _workflow(
        f"acme-alpha/deploy@{SHA_A}", f"acme-beta/deploy@{SHA_A}",
        f"acme-alpha/deploy@{SHA_B}", f"acme-gamma/deploy@{SHA_B}"))
    findings = _confusions(repo)
    assert [f["id"] for f in findings] == ["PW-CONF-001", "PW-CONF-002"]


def test_offline_check_is_deterministic(repo):
    write_workflow(repo, "conf.yml", _workflow(
        f"zeta/one@{SHA_B}", f"alpha/two@{SHA_B}",
        f"zeta/one@{SHA_A}", f"alpha/two@{SHA_A}"))
    first = [f["evidence"] for f in _confusions(repo)]
    pipewatch._reset_read_cache()
    second = [f["evidence"] for f in _confusions(repo)]
    assert first == second


# ── network: mocked 200 / 404 / 403 / 500 ──────────────────────────────────

def _http(code):
    def raise_(req, timeout):
        raise urllib.error.HTTPError(req.full_url, code, "x", {}, None)
    return raise_


@pytest.mark.parametrize("code,expected", [
    (404, (False, None)),
    (403, (None, "GitHub API returned HTTP 403")),
    (429, (None, "GitHub API returned HTTP 429")),
    (500, (None, "GitHub API returned HTTP 500")),
])
def test_fetch_commit_presence_http_codes(monkeypatch, code, expected):
    monkeypatch.setattr(pipewatch_verify, "_open_request", _http(code))
    assert pipewatch_verify._fetch_commit_presence(
        "acme", "deploy", SHA_A, None, "1.0") == expected


def test_fetch_commit_presence_200_request_shape(monkeypatch):
    seen = []

    def fake(req, timeout):
        seen.append((req.full_url, req.get_header("Authorization"), timeout))
        return _Resp()

    monkeypatch.setattr(pipewatch_verify, "_open_request", fake)
    assert pipewatch_verify._fetch_commit_presence(
        "Acme", "Deploy", SHA_A, "sekret-token", "1.0") == (True, None)
    url, auth, timeout = seen[0]
    assert url == f"https://api.github.com/repos/Acme/Deploy/commits/{SHA_A}"
    assert auth == "Bearer sekret-token"
    assert "sekret-token" not in url
    assert timeout == 10


def test_fetch_commit_presence_network_error(monkeypatch):
    def boom(req, timeout):
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(pipewatch_verify, "_open_request", boom)
    exists, warning = pipewatch_verify._fetch_commit_presence(
        "acme", "deploy", SHA_A, None, "1.0")
    assert exists is None
    assert "network error" in warning


def test_fetch_commit_presence_rejects_path_traversal(monkeypatch):
    called = []
    monkeypatch.setattr(pipewatch_verify, "_open_request",
                        lambda *a: called.append(a))
    assert pipewatch_verify._fetch_commit_presence(
        "..", "deploy", SHA_A, None, "1.0") == (
            None, "invalid GitHub repository name")
    assert called == []


def test_redirect_to_other_host_is_refused():
    req = urllib.request.Request(
        f"https://api.github.com/repos/acme/deploy/commits/{SHA_A}")
    handler = pipewatch_verify._SameHostRedirectHandler()
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(
            req, None, 302, "Found", {}, "https://evil.example/x")
    same_host = handler.redirect_request(
        req, None, 302, "Found", {}, "https://api.github.com/other")
    assert same_host.full_url == "https://api.github.com/other"


def test_network_404_is_high_impostor_finding(monkeypatch):
    monkeypatch.setattr(pipewatch_verify, "_fetch_commit_presence",
                        lambda o, n, s, t, v: (False, None))
    findings, warnings = pipewatch_verify.verify_impostor_commits(
        [_ref(f"acme-alpha/deploy@{SHA_A}")], pipewatch._finding)
    assert warnings == []
    assert len(findings) == 1
    f = findings[0]
    assert f["id"] == "PW-IMP-001"
    assert f["severity"] == "HIGH"
    assert f["category"] == "invalid-pin"
    assert "does not exist" in f["description"]
    assert SHA_A in f["evidence"]


def test_network_200_is_clean(monkeypatch):
    monkeypatch.setattr(pipewatch_verify, "_fetch_commit_presence",
                        lambda o, n, s, t, v: (True, None))
    assert pipewatch_verify.verify_impostor_commits(
        [_ref(f"acme-alpha/deploy@{SHA_A}")], pipewatch._finding) == ([], [])


@pytest.mark.parametrize("reason", [
    "GitHub API returned HTTP 403",
    "GitHub API returned HTTP 429",
    "GitHub API returned HTTP 500",
    "network error (URLError)",
])
def test_network_failures_become_warnings(monkeypatch, reason):
    monkeypatch.setattr(pipewatch_verify, "_fetch_commit_presence",
                        lambda o, n, s, t, v: (None, reason))
    findings, warnings = pipewatch_verify.verify_impostor_commits(
        [_ref(f"acme-alpha/deploy@{SHA_A}")], pipewatch._finding)
    assert findings == []
    assert any(reason in w for w in warnings)


def test_network_lookups_are_capped(monkeypatch):
    calls = []
    monkeypatch.setattr(
        pipewatch_verify, "_fetch_commit_presence",
        lambda o, n, s, t, v: calls.append(f"{o}/{n}@{s}") or (True, None))
    refs = [_ref(f"owner{i}/action@{i:040x}") for i in range(30)]
    _findings, warnings = pipewatch_verify.verify_impostor_commits(
        refs, pipewatch._finding)
    assert len(calls) == 25
    assert any("limited to 25" in w for w in warnings)


def test_network_dedupes_lookups_and_findings(monkeypatch):
    calls = []
    monkeypatch.setattr(
        pipewatch_verify, "_fetch_commit_presence",
        lambda o, n, s, t, v: calls.append((o, n, s)) or (False, None))
    refs = [_ref(f"acme-alpha/deploy@{SHA_A}", "a.yml", "j", 0),
            _ref(f"acme-alpha/deploy@{SHA_A}", "b.yml", "k", 3)]
    findings, _ = pipewatch_verify.verify_impostor_commits(
        refs, pipewatch._finding)
    assert calls == [("acme-alpha", "deploy", SHA_A)]
    assert len(findings) == 1
    assert "instances=2" in findings[0]["evidence"]


def test_token_never_appears_in_findings_or_warnings(monkeypatch):
    secret = "ghp_supersecret"
    monkeypatch.setattr(pipewatch_verify, "_fetch_commit_presence",
                        lambda o, n, s, t, v: (None, "HTTP 403"))
    findings, warnings = pipewatch_verify.verify_impostor_commits(
        [_ref(f"acme-alpha/deploy@{SHA_A}")], pipewatch._finding,
        token=secret)
    assert findings == []
    assert warnings
    assert secret not in json.dumps(warnings)


# ── opt-in gating from the CLI layer ────────────────────────────────────────

def _sha_workflow(repo):
    write_workflow(repo, "sha.yml",
                   _workflow(f"acme-alpha/deploy@{SHA_A}"))


def test_without_token_or_verify_shas_no_network(repo, monkeypatch):
    _sha_workflow(repo)

    def boom(*args, **kwargs):
        raise AssertionError("network must not run without --token/--verify-shas")

    monkeypatch.setattr(pipewatch_verify, "verify_impostor_commits", boom)
    findings, _warnings = pipewatch._audit_uses(repo, token=None)
    assert findings == []


def test_token_opts_into_impostor_check(repo, monkeypatch):
    _sha_workflow(repo)
    seen = []

    def fake(refs, make_finding, token=None, _version="", max_lookups=25,
             lookup=None):
        seen.append((len(list(refs)), lookup.token))
        return [], []

    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags",
                        lambda *a, **k: ({}, []))
    monkeypatch.setattr(pipewatch_verify, "verify_impostor_commits", fake)
    pipewatch._audit_uses(repo, token="t0k")
    assert seen == [(1, "t0k")]


def test_verify_shas_opts_into_impostor_check(repo, monkeypatch):
    _sha_workflow(repo)
    seen = []

    def fake(refs, make_finding, token=None, _version="", max_lookups=25,
             lookup=None):
        seen.append(lookup.token)
        return [], []

    monkeypatch.setattr(pipewatch_verify, "verify_impostor_commits", fake)
    monkeypatch.setattr(pipewatch_verify, "_verify_commit_exists",
                        lambda *a, **k: True)
    pipewatch._audit_uses(repo, token=None, verify_shas=True)
    assert seen == [None]


def test_cli_envelope_schema_valid_and_category_registered(repo):
    import jsonschema

    write_workflow(repo, "conf.yml",
                   _workflow(f"acme-alpha/deploy@{SHA_A}",
                             f"acme-beta/deploy@{SHA_A}"))
    res = run_cli("pin-audit", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)

    schema = json.loads(
        (SCHEMA_DIR / "finding-envelope.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(report)

    registered = {c["slug"] for c in json.loads(
        (SCHEMA_DIR / "categories.json").read_text())["categories"]}
    conf = [f for f in report["findings"] if f["id"].startswith("PW-CONF-")]
    assert len(conf) == 1
    assert conf[0]["category"] in registered


def test_token_cli_network_envelope_is_schema_valid(repo, monkeypatch, capsys):
    import argparse
    import jsonschema

    write_workflow(repo, "sha.yml",
                   _workflow(f"acme-alpha/deploy@{SHA_A}"))
    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags",
                        lambda *a, **k: ({}, []))

    def fake(refs, make_finding, token=None, _version="", max_lookups=25,
             lookup=None):
        assert lookup.token == "t0k"
        return [make_finding(
            "PW-IMP-001", "HIGH", "invalid-pin", "Impostor commit: x",
            "commit not found", ".github/workflows/sha.yml::j::step[0]",
            f"checked: GET /repos/acme-alpha/deploy/commits/{SHA_A}")], []

    monkeypatch.setattr(pipewatch_verify, "verify_impostor_commits", fake)
    args = argparse.Namespace(repo=str(repo), token="t0k", verify_shas=False,
                              json=True, verbose=False, fail_on="none")
    with pytest.raises(SystemExit) as exc:
        pipewatch.cmd_pin_audit(args)
    assert exc.value.code == 0
    report = json.loads(capsys.readouterr().out)
    schema = json.loads(
        (SCHEMA_DIR / "finding-envelope.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(report)
    imp = [f for f in report["findings"] if f["id"].startswith("PW-IMP-")]
    assert len(imp) == 1
    assert "t0k" not in json.dumps(report)


# ── review follow-ups: shared bounded lookup, audit wiring, hardening ──────

def test_verify_shas_and_impostor_share_one_lookup(repo, monkeypatch):
    """One pin, one request, one HIGH finding (PW-IMP owns the 404)."""
    _sha_workflow(repo)
    calls = []
    monkeypatch.setattr(
        pipewatch_verify, "_fetch_commit_presence",
        lambda o, n, s, t, v: calls.append((o, n, s)) or (False, None))
    findings, _warnings = pipewatch._audit_uses(
        repo, token=None, verify_shas=True)
    assert calls == [("acme-alpha", "deploy", SHA_A)]
    high = [f for f in findings if f["severity"] == "HIGH"]
    assert len(high) == 1
    assert high[0]["id"].startswith("PW-IMP-")
    assert not [f for f in findings if f["id"].startswith("PW-SHA-")]


@pytest.mark.parametrize("token,verify_shas", [(None, True), ("t0k", False)])
def test_network_lookups_are_bounded_by_the_shared_cap(
        repo, monkeypatch, token, verify_shas):
    steps = "\n".join(
        f"      - uses: owner{i}/action@{i:040x}" for i in range(30))
    write_workflow(repo, "many.yml",
                   "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n"
                   f"    steps:\n{steps}\n")
    calls = []
    monkeypatch.setattr(
        pipewatch_verify, "_fetch_commit_presence",
        lambda o, n, s, t, v: calls.append((o, n, s)) or (True, None))
    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags",
                        lambda *a, **k: ({}, []))
    _findings, warnings = pipewatch._audit_uses(
        repo, token=token, verify_shas=verify_shas)
    assert len(calls) == 25
    assert any("limited to 25" in w for w in warnings)


def test_verify_pinned_shas_alone_is_bounded(repo, monkeypatch):
    steps = "\n".join(
        f"      - uses: owner{i}/action@{i:040x}" for i in range(30))
    write_workflow(repo, "many.yml",
                   "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n"
                   f"    steps:\n{steps}\n")
    calls = []
    monkeypatch.setattr(pipewatch_verify, "_verify_commit_exists",
                        lambda *a, **k: calls.append(a) or True)
    findings = pipewatch_verify.verify_pinned_shas(
        repo, pipewatch.find_pipeline_files, pipewatch._is_sha_pinned,
        pipewatch._finding, read_file=pipewatch._read_pipeline_file,
        load_yaml=pipewatch._load_yaml)
    assert findings == []
    assert len(calls) == 25


def test_lookup_time_budget_is_bounded(monkeypatch):
    calls = []
    monkeypatch.setattr(pipewatch_verify, "_verify_commit_exists",
                        lambda *a, **k: calls.append(a) or True)
    lookup = pipewatch_verify.CommitLookup(max_lookups=25, total_budget=0)
    assert lookup.lookup("acme", "deploy", SHA_A) == (
        None, pipewatch_verify._BUDGET_REASON)
    assert calls == []
    assert any("time budget" in w for w in lookup.warnings)


def test_audit_end_to_end_conf_and_imp(repo, monkeypatch, capsys):
    """cmd_audit wires both checks, their warnings, and the explained set."""
    import argparse
    from conftest import head

    (repo / ".pipewatch_baseline").write_text(head(repo) + "\n")
    write_workflow(repo, "zzz-alpha.yml", (
        "on: push\npermissions: read-all\njobs:\n  j:\n"
        "    runs-on: ubuntu-latest\n    steps:\n"
        f"      - uses: acme-alpha/deploy@{SHA_A}\n"))
    write_workflow(repo, "aaa-reuse.yml", (
        "on: push\npermissions: read-all\njobs:\n"
        f"  call:\n    uses: acme-beta/deploy/.github/workflows/x.yml@{SHA_A}\n"
        f"  other:\n    uses: gamma/other/.github/workflows/y.yml@{SHA_B}\n"))
    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags",
                        lambda *a, **k: ({}, []))

    def fake(owner, name, sha, token, version):
        if owner == "acme-alpha":
            return True, None
        if owner == "acme-beta":
            return False, None
        return None, "GitHub API returned HTTP 403"

    monkeypatch.setattr(pipewatch_verify, "_fetch_commit_presence", fake)
    args = argparse.Namespace(repo=str(repo), baseline=None, token="t0k",
                              verify_shas=False, json=True, verbose=False,
                              fail_on="none")
    with pytest.raises(SystemExit) as exc:
        pipewatch.cmd_audit(args)
    assert exc.value.code == 0
    report = json.loads(capsys.readouterr().out)
    ids = [f["id"] for f in report["findings"]]
    assert any(i.startswith("PW-CONF-") for i in ids)
    assert any(i.startswith("PW-IMP-") for i in ids)
    # aaa-reuse.yml has no step-level change: only the explained set
    # suppresses its pipeline-file-change fallback.
    assert not any(i.startswith("PW-DIFF-") for i in ids)
    assert any("impostor-commit check skipped for gamma/other" in w
               for w in report.get("warnings", []))
    assert "t0k" not in json.dumps(report)


def test_ambient_github_token_does_not_trigger_network(repo, monkeypatch):
    import argparse
    from conftest import head

    _sha_workflow(repo)
    (repo / ".pipewatch_baseline").write_text(head(repo) + "\n")
    monkeypatch.setenv("GITHUB_TOKEN", "ambient-token")

    def boom(*args, **kwargs):
        raise AssertionError(
            "network must not run for an ambient GITHUB_TOKEN")

    monkeypatch.setattr(pipewatch_verify, "verify_impostor_commits", boom)
    monkeypatch.setattr(pipewatch_verify, "fetch_archived_flags", boom)
    findings, _warnings = pipewatch._audit_uses(repo, token=None)
    assert findings == []

    # cmd_audit has its own gate -- cover it too.
    args = argparse.Namespace(repo=str(repo), baseline=None, token=None,
                              verify_shas=False, json=True, verbose=False,
                              fail_on="none")
    with pytest.raises(SystemExit) as exc:
        pipewatch.cmd_audit(args)
    assert exc.value.code == 0


def test_opener_installs_redirect_guard():
    assert pipewatch_verify._SameHostRedirectHandler in {
        type(h) for h in pipewatch_verify._OPENER.handlers}


def test_open_request_uses_the_guarded_opener(monkeypatch):
    def unguarded(*args, **kwargs):
        raise AssertionError("_open_request must not bypass the guarded opener")

    monkeypatch.setattr(urllib.request, "urlopen", unguarded)
    seen = []
    monkeypatch.setattr(
        pipewatch_verify._OPENER, "open",
        lambda req, timeout: seen.append((req.full_url, timeout)) or _Resp())
    pipewatch_verify._open_request(
        urllib.request.Request("https://api.github.com/x"), 7)
    assert seen == [("https://api.github.com/x", 7)]


def test_fetch_commit_presence_non_200_2xx_is_unknown(monkeypatch):
    class _NoContent(_Resp):
        status = 204

    monkeypatch.setattr(pipewatch_verify, "_open_request",
                        lambda req, timeout: _NoContent())
    assert pipewatch_verify._fetch_commit_presence(
        "acme", "deploy", SHA_A, None, "1.0") == (None, "unexpected HTTP 204")


def test_repo_and_sha_reject_trailing_newline(monkeypatch):
    called = []
    monkeypatch.setattr(pipewatch_verify, "_open_request",
                        lambda *a: called.append(a))
    assert pipewatch_verify._fetch_commit_presence(
        "acme\n", "deploy", SHA_A, None, "1.0") == (
            None, "invalid GitHub repository name")
    assert pipewatch_verify._fetch_commit_presence(
        "acme", "deploy", SHA_A + "\n", None, "1.0") == (
            None, "not a full commit SHA")
    assert called == []


def test_redirect_requires_the_same_origin():
    req = urllib.request.Request("https://api.github.com/x")
    handler = pipewatch_verify._SameHostRedirectHandler()
    for target in ("https://evil.example/x",
                   "https://api.github.com:8443/x",
                   "http://api.github.com/x"):
        with pytest.raises(urllib.error.HTTPError):
            handler.redirect_request(req, None, 302, "Found", {}, target)
    same = handler.redirect_request(
        req, None, 302, "Found", {}, "https://api.github.com:443/other")
    assert same.full_url == "https://api.github.com:443/other"


def test_finding_cap_is_annotated(repo):
    lines = []
    for i in range(pipewatch._MAX_CONFUSION_FINDINGS + 1):
        lines += [f"acme-alpha/a{i}@{i:040x}", f"acme-beta/b{i}@{i:040x}"]
    write_workflow(repo, "many.yml", _workflow(*lines))
    findings = _confusions(repo)
    assert len(findings) == pipewatch._MAX_CONFUSION_FINDINGS
    assert "finding cap 100 reached: 1 more SHA group(s) not reported" in (
        findings[-1]["evidence"])


def test_network_evidence_lists_one_valid_url_per_repo(monkeypatch):
    monkeypatch.setattr(pipewatch_verify, "_fetch_commit_presence",
                        lambda o, n, s, t, v: (False, None))
    refs = [_ref(f"acme-alpha/deploy@{SHA_A}"),
            _ref(f"acme-beta/deploy@{SHA_A}")]
    findings, _ = pipewatch_verify.verify_impostor_commits(
        refs, pipewatch._finding)
    assert len(findings) == 1
    evidence = findings[0]["evidence"]
    assert f"GET /repos/acme-alpha/deploy/commits/{SHA_A}" in evidence
    assert f"GET /repos/acme-beta/deploy/commits/{SHA_A}" in evidence
    assert "deploy, acme-beta" not in evidence
