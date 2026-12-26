"""PW-02/PW-06/PW-07/PW-18: baseline trust, option injection, replay, atomicity."""
import json
import os
import subprocess
from pathlib import Path

import pytest

import pipewatch
from conftest import commit_all, git, head, run_cli, write_workflow


def test_git_head_refuses_unborn_repo(tmp_path):
    r = tmp_path / "empty"
    r.mkdir()
    git(r, "init", "-q")
    with pytest.raises(SystemExit) as exc:
        pipewatch.git_head(r)
    assert exc.value.code == 2


def test_baseline_cli_unborn_repo_writes_nothing(tmp_path):
    r = tmp_path / "empty"
    r.mkdir()
    git(r, "init", "-q")
    res = run_cli("baseline", str(r))
    assert res.returncode == 2
    assert "could not determine HEAD" in res.stderr
    assert not (r / "pw.bsl").exists()


@pytest.mark.parametrize("bad", ["HEAD", "main", "5ef9665", "not-a-sha", "--output=/tmp/x"])
def test_baseline_commit_requires_full_sha(repo, bad):
    res = run_cli("baseline", str(repo), "--commit", bad)
    assert res.returncode == 2
    assert not (repo / "pw.bsl").exists()


def test_baseline_commit_full_sha_accepted(repo):
    sha = head(repo)
    res = run_cli("baseline", str(repo), "--commit", sha)
    assert res.returncode == 0
    assert (repo / "pw.bsl").read_text().strip() == sha


def test_load_baseline_dual_read_legacy_name(repo, capsys):
    """Phase-1 migration: the legacy .pipewatch_baseline still loads, with a note."""
    sha = head(repo)
    (repo / ".pipewatch_baseline").write_text(sha + "\n")
    assert pipewatch.load_baseline(repo, None).strip() == sha
    assert "renamed from .pipewatch_baseline to pw.bsl" in capsys.readouterr().err


def test_load_baseline_new_wins_over_legacy(repo):
    """New name takes precedence when both are present."""
    sha = head(repo)
    (repo / ".pipewatch_baseline").write_text("deadbeef" + "0" * 32 + "\n")
    (repo / "pw.bsl").write_text(sha + "\n")
    assert pipewatch.load_baseline(repo, None).strip() == sha


def test_option_injection_via_baseline_file(repo, tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("IMPORTANT DATA\n")
    (repo / "pw.bsl").write_text(f"--output={victim}\n")

    res = run_cli("audit", "--json", str(repo))

    assert res.returncode == 2
    assert "not a hexadecimal commit SHA" in res.stderr
    assert victim.read_text() == "IMPORTANT DATA\n"


def test_option_injection_via_baseline_override(repo, tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("IMPORTANT DATA\n")
    res = run_cli("scan", "--json", f"--baseline=--output={victim}", str(repo))
    assert res.returncode == 2
    assert victim.read_text() == "IMPORTANT DATA\n"


def test_git_helpers_refuse_non_sha_commit(repo):
    with pytest.raises(SystemExit) as exc:
        pipewatch.git_deleted_pipeline_files(repo, "--output=/tmp/x")
    assert exc.value.code == 2
    with pytest.raises(SystemExit):
        pipewatch.git_show(repo, "HEAD", ".github/workflows/ci.yml")


def test_hmac_baseline_replay_from_orphan_history_rejected(repo, env_key):
    run_cli("baseline", str(repo))
    git(repo, "checkout", "-q", "--orphan", "evil")
    (repo / "x").write_text("x")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "evil")

    res = run_cli("audit", "--json", str(repo))

    assert res.returncode == 2
    assert "not an ancestor of HEAD" in res.stderr
    assert res.stdout == ""


def test_baseline_tamper_rejected(repo, env_key, monkeypatch):
    run_cli("baseline", str(repo))
    bf = repo / "pw.bsl"
    data = json.loads(bf.read_text())
    data["commit"] = "0" * 40
    bf.write_text(json.dumps(data))
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "HMAC verification failed" in res.stderr
    # Older-ancestor replay is accepted by design; the error must not claim
    # replay detection it does not implement.
    assert "replayed" not in res.stderr


def test_plain_baseline_refused_when_key_set(repo, env_key):
    (repo / "pw.bsl").write_text(head(repo) + "\n")
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "not in" in res.stderr and "signed JSON" in res.stderr


def test_short_hex_baseline_resolves_to_full_sha(repo):
    sha = head(repo)
    (repo / "pw.bsl").write_text(sha[:7] + "\n")
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 0, res.stderr
    report = json.loads(res.stdout)
    assert report["baseline_commit"] == sha


@pytest.mark.parametrize("content", ["[]\n", "{}\n", '{"commit": 123}\n', "   \n", "zzzzzz\n"])
def test_malformed_baseline_rejected_cleanly(repo, content):
    (repo / "pw.bsl").write_text(content)
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "Traceback" not in res.stderr


def test_nonexistent_baseline_commit_rejected(repo):
    (repo / "pw.bsl").write_text("deadbeef" + "0" * 32 + "\n")
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "does not exist" in res.stderr


def test_baseline_symlink_does_not_leak_content(repo, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET-abcdef")
    (repo / "pw.bsl").symlink_to(secret)
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "TOPSECRET" not in res.stderr
    assert "TOPSECRET" not in res.stdout


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no mkfifo on this platform")
def test_baseline_fifo_does_not_block(repo):
    os.mkfifo(repo / "pw.bsl")
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "regular file" in res.stderr


def test_save_baseline_is_atomic_on_failure(repo, monkeypatch):
    old = "a" * 40
    pipewatch.save_baseline(repo, old)

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(pipewatch.os, "replace", boom)
    with pytest.raises(OSError):
        pipewatch.save_baseline(repo, "b" * 40)

    assert (repo / "pw.bsl").read_text().strip() == old
    leftovers = [p.name for p in repo.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_save_baseline_refuses_non_sha(repo):
    with pytest.raises(SystemExit) as exc:
        pipewatch.save_baseline(repo, "HEAD")
    assert exc.value.code == 2
    assert not (repo / "pw.bsl").exists()


def test_missing_baseline_json_is_coverage_gap(repo):
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    assert [f["id"] for f in report["findings"]] == ["PW-GAP-001"]
    assert report["findings"][0]["non_scored"] is True
    assert report["findings"][0]["category"] == "coverage-gap"
    assert "baseline_commit" not in report


def test_missing_baseline_human_mode_is_error(repo):
    res = run_cli("scan", str(repo))
    assert res.returncode == 2
    assert "no baseline set" in res.stderr
    assert res.stdout == ""


def test_fail_on_none_exits_zero_for_coverage_gap(repo):
    res = run_cli("scan", "--json", "--fail-on", "none", str(repo))
    assert res.returncode == 0
    report = json.loads(res.stdout)
    assert report["findings"][0]["non_scored"] is True


def test_yaml_limit_hit_is_coverage_gap(repo):
    write_workflow(repo, "big.yml", "a: [" + ",".join(["1"] * 25_000) + "]\n")
    res = run_cli("static", "--json", str(repo))
    report = json.loads(res.stdout)
    gaps = [f for f in report["findings"]
            if f["category"] == "coverage-gap" and "big.yml" in f["location"]]
    assert gaps and gaps[0]["non_scored"] is True
    assert "safety limits" in gaps[0]["evidence"]


def _findings_for(report, rel):
    return [f for f in report["findings"]
            if str(f.get("location", "")).split("::", 1)[0] == rel]


def test_scan_yaml_limit_refusal_is_coverage_gap(repo):
    write_workflow(repo, "big.yml", "a: [" + ",".join(["1"] * 25_000) + "]\n")
    (repo / "pw.bsl").write_text(head(repo) + "\n")
    res = run_cli("scan", "--json", str(repo))
    report = json.loads(res.stdout)
    hits = _findings_for(report, ".github/workflows/big.yml")
    assert [f["category"] for f in hits] == ["coverage-gap"]
    assert hits[0]["non_scored"] is True


def test_audit_yaml_limit_refusal_is_one_coverage_gap_no_fallback(repo):
    write_workflow(repo, "big.yml", "a: [" + ",".join(["1"] * 25_000) + "]\n")
    (repo / "pw.bsl").write_text(head(repo) + "\n")
    res = run_cli("audit", "--json", str(repo))
    report = json.loads(res.stdout)
    hits = _findings_for(report, ".github/workflows/big.yml")
    assert [f["category"] for f in hits] == ["coverage-gap"], (
        "pipeline-file-change must not fire alongside a coverage-gap for the same file")
    assert hits[0]["non_scored"] is True


def test_scan_invalid_yaml_is_coverage_gap_not_fallback(repo):
    write_workflow(repo, "broken.yml", "on: [push\n  jobs: {\n")
    (repo / "pw.bsl").write_text(head(repo) + "\n")
    res = run_cli("scan", "--json", str(repo))
    report = json.loads(res.stdout)
    hits = _findings_for(report, ".github/workflows/broken.yml")
    assert [f["category"] for f in hits] == ["coverage-gap"]


def test_shallow_clone_ancestry_error_mentions_shallow(tmp_path):
    origin = tmp_path / "origin"
    (origin / ".github" / "workflows").mkdir(parents=True)
    git(origin, "init", "-q")
    git(origin, "config", "user.email", "t@t")
    git(origin, "config", "user.name", "t")
    (origin / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "one")
    first = head(origin)
    (origin / "pw.bsl").write_text(first + "\n")
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "two")

    clone = tmp_path / "clone"
    r = subprocess.run(["git", "clone", "--depth", "1", f"file://{origin}", str(clone)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr

    res = run_cli("scan", "--json", str(clone))
    assert res.returncode == 2
    assert "shallow" in res.stderr.lower()
    assert "fetch --unshallow" in res.stderr


# ── HMAC v2 ──────────────────────────────────────────────────────────────────

def test_hmac_v2_roundtrip(repo, env_key):
    res = run_cli("baseline", str(repo))
    assert res.returncode == 0
    data = json.loads((repo / "pw.bsl").read_text())
    assert data["hmac_version"] == 2
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 0, res.stderr
    assert res.stderr == ""  # no deprecation warning for v2


@pytest.mark.parametrize("field,value", [
    ("commit", "0" * 40),
    ("timestamp", "1999-01-01T00:00:00+00:00"),
    ("injected", "extra"),
])
def test_hmac_v2_covers_every_field(repo, env_key, field, value):
    run_cli("baseline", str(repo))
    bf = repo / "pw.bsl"
    data = json.loads(bf.read_text())
    data[field] = value
    bf.write_text(json.dumps(data))
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "HMAC verification failed" in res.stderr


def test_hmac_v2_rejects_unsupported_version(repo, env_key):
    run_cli("baseline", str(repo))
    bf = repo / "pw.bsl"
    data = json.loads(bf.read_text())
    data["hmac_version"] = 3
    bf.write_text(json.dumps(data))
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "unsupported baseline HMAC version" in res.stderr


def test_legacy_v1_baseline_accepted_with_deprecation_warning(repo, env_key):
    sha = head(repo)
    ts = "2026-01-01T00:00:00+00:00"
    data = {"commit": sha, "timestamp": ts,
            "hmac": pipewatch._hmac_sign(sha, ts, "test-hmac-key")}
    (repo / "pw.bsl").write_text(json.dumps(data))
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 0, res.stderr
    assert "legacy HMAC v1" in res.stderr
    assert "pipewatch baseline" in res.stderr
    json.loads(res.stdout)  # stdout stays pure JSON


def test_legacy_v1_tamper_still_rejected(repo, env_key):
    sha = head(repo)
    ts = "2026-01-01T00:00:00+00:00"
    data = {"commit": sha, "timestamp": ts,
            "hmac": pipewatch._hmac_sign(sha, ts, "test-hmac-key")}
    data["timestamp"] = "1999-01-01T00:00:00+00:00"
    (repo / "pw.bsl").write_text(json.dumps(data))
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "HMAC verification failed" in res.stderr
