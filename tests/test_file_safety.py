"""PW-01: pipeline discovery never follows symlinks out of the repo, and
PW-18: each file is read once per run."""
import json
from pathlib import Path

import pytest

import pipewatch
from conftest import head, run_cli

SECRET = "AWS_SECRET_ACCESS_KEY=SUPER-SECRET-VALUE\n"


def test_symlink_to_outside_secret_is_rejected(repo, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text(SECRET)
    link = repo / ".github" / "workflows" / "evil.yml"
    link.symlink_to(secret)

    assert link not in pipewatch.find_pipeline_files(repo)
    assert pipewatch._read_pipeline_file(link, repo) is None

    rendered = json.dumps(pipewatch.diff_pipeline_files(repo, head(repo)))
    rendered += json.dumps(pipewatch.static_analysis(repo))
    rendered += json.dumps([p.__dict__ for p in pipewatch.audit_pinning(repo)])
    assert "SUPER-SECRET-VALUE" not in rendered


@pytest.mark.skipif(not Path("/proc/self/environ").exists(), reason="no /proc on this platform")
def test_symlink_to_proc_environ_is_rejected(repo):
    link = repo / ".github" / "workflows" / "proc.yml"
    link.symlink_to("/proc/self/environ")
    assert pipewatch._read_pipeline_file(link, repo) is None


def test_symlink_inside_repo_is_still_rejected(repo):
    target = repo / "inner.yml"
    target.write_text("on: push\n")
    link = repo / ".github" / "workflows" / "inner-link.yml"
    link.symlink_to(target)
    # A symlink is refused even when its target is inside the repo: the check
    # is file-type first, containment second.
    assert pipewatch._read_pipeline_file(link, repo) is None
    assert link not in pipewatch.find_pipeline_files(repo)


def test_non_regular_pipeline_candidate_is_rejected(repo):
    d = repo / ".github" / "workflows" / "directory.yml"
    d.mkdir()
    assert d not in pipewatch.find_pipeline_files(repo)
    assert pipewatch._read_pipeline_file(d, repo) is None


def test_oversized_pipeline_file_is_rejected(repo):
    big = repo / ".github" / "workflows" / "huge.yml"
    big.write_text("a: " + "x" * (pipewatch._MAX_PIPELINE_BYTES + 1))
    assert pipewatch._read_pipeline_file(big, repo) is None


def test_just_under_cap_is_read(repo):
    ok = repo / ".github" / "workflows" / "ok.yml"
    content = "on: push\n" + "#" * (pipewatch._MAX_PIPELINE_BYTES - 20)
    ok.write_text(content)
    assert pipewatch._read_pipeline_file(ok, repo) == content


def test_read_once_per_run(repo):
    path = repo / ".github" / "workflows" / "ci.yml"
    first = pipewatch._read_pipeline_file(path, repo)
    path.write_text("on: pull_request\n")
    second = pipewatch._read_pipeline_file(path, repo)
    assert second == first  # cached: the file cannot change mid-run
    pipewatch._reset_read_cache()
    assert pipewatch._read_pipeline_file(path, repo) == "on: pull_request\n"


def test_read_uses_o_nofollow(repo, monkeypatch):
    import os
    if not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("no O_NOFOLLOW on this platform")
    real_open = os.open
    seen = []

    def spy(path, flags, *args, **kwargs):
        seen.append(flags)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy)
    pipewatch._reset_read_cache()
    pipewatch._read_pipeline_file(repo / ".github" / "workflows" / "ci.yml", repo)
    assert seen and all(flags & os.O_NOFOLLOW for flags in seen)


def test_read_refuses_inode_swap(repo, tmp_path, monkeypatch):
    """If the path is swapped for a different file between the lstat and the
    open, the dev/inode re-check refuses it (TOCTOU defense)."""
    import os as _os
    target = repo / ".github" / "workflows" / "ci.yml"
    other = tmp_path / "other.txt"
    other.write_text("on: pull_request\n")
    real_open = _os.open

    def swap(path, flags, *args, **kwargs):
        return real_open(other, _os.O_RDONLY)

    monkeypatch.setattr(_os, "open", swap)
    pipewatch._reset_read_cache()
    assert pipewatch._read_pipeline_file(target, repo) is None


def test_deleted_symlink_file_not_read(repo, tmp_path):
    # A symlink that points nowhere must not crash discovery either.
    link = repo / ".github" / "workflows" / "dangling.yml"
    link.symlink_to(tmp_path / "missing")
    assert pipewatch._read_pipeline_file(link, repo) is None
    assert pipewatch.static_analysis(repo) is not None


def test_refused_files_are_reported_not_silently_skipped(repo, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text(SECRET)
    (repo / ".github" / "workflows" / "evil.yml").symlink_to(secret)
    big = repo / ".github" / "workflows" / "huge.yml"
    big.write_text("a: " + "x" * (pipewatch._MAX_PIPELINE_BYTES + 1))
    pipewatch._reset_read_cache()

    findings = pipewatch._findings_from_refused_files(repo)

    locations = {f["location"] for f in findings}
    assert ".github/workflows/evil.yml" in locations
    assert ".github/workflows/huge.yml" in locations
    assert all(f["category"] == "coverage-gap" and f["non_scored"] for f in findings)


def test_static_cli_surfaces_refused_file(repo):
    big = repo / ".github" / "workflows" / "huge.yml"
    big.write_text("permissions: {contents: write}\n"
                   + "#" * (pipewatch._MAX_PIPELINE_BYTES + 1))
    res = run_cli("static", "--json", str(repo))
    assert res.returncode == 1
    report = json.loads(res.stdout)
    gaps = [f for f in report["findings"] if f["category"] == "coverage-gap"]
    assert gaps and gaps[0]["non_scored"] is True
    # The unreadable file cannot be reported as clean, but its content is
    # not analyzed either -- no content-derived finding for huge.yml.
    assert not [f for f in report["findings"]
                if "huge.yml" in str(f.get("location", ""))
                and f["category"] != "coverage-gap"]


def test_read_cache_keyed_by_resolved_path(repo, monkeypatch):
    """A different spelling of the same file hits the same cache entry."""
    path = repo / ".github" / "workflows" / "ci.yml"
    first = pipewatch._read_pipeline_file(path, repo)
    path.write_text("on: pull_request\n")
    monkeypatch.chdir(repo)
    second = pipewatch._read_pipeline_file(Path(".github/workflows/ci.yml"), repo)
    # Still the cached first read -- if the cache key were the raw path the
    # relative spelling would miss and return the modified content.
    assert second == first
    pipewatch._reset_read_cache()
    assert pipewatch._read_pipeline_file(Path(".github/workflows/ci.yml"), repo) == "on: pull_request\n"


def test_read_cache_not_shared_between_repos(repo, tmp_path):
    other = tmp_path / "other" / ".github" / "workflows"
    other.mkdir(parents=True)
    (other / "ci.yml").write_text("on: pull_request\n")
    pipewatch._reset_read_cache()
    first = pipewatch._read_pipeline_file(repo / ".github" / "workflows" / "ci.yml", repo)
    second = pipewatch._read_pipeline_file(other / "ci.yml", tmp_path / "other")
    assert second == "on: pull_request\n"
    assert first != second
