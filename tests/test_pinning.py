"""PW-14: docker:// refs are handled as OCI images, non-GitHub refs skipped."""
import pipewatch
import pipewatch_verify
from conftest import git


def _repo_with_workflow(tmp_path, body):
    r = tmp_path / "r"
    (r / ".github" / "workflows").mkdir(parents=True)
    git(r, "init", "-q")
    git(r, "config", "user.email", "t@t")
    git(r, "config", "user.name", "t")
    (r / ".github" / "workflows" / "wf.yml").write_text(body)
    git(r, "add", "-A")
    git(r, "commit", "-qm", "init")
    pipewatch._reset_read_cache()
    return r


def test_docker_tag_is_mutable_pin_with_oci_recommendation(tmp_path):
    r = _repo_with_workflow(tmp_path,
        "on: push\njobs:\n  j:\n    steps:\n      - uses: docker://alpine:3.19\n")
    findings = pipewatch.audit_pinning(r)
    assert len(findings) == 1
    assert findings[0].uses_ref == "docker://alpine:3.19"
    assert "sha256:<digest>" in findings[0].recommendation
    assert "github.com/docker" not in findings[0].recommendation

    report_findings = pipewatch._findings_from_pinning(findings)
    assert "github.com/docker" not in report_findings[0]["evidence"]
    assert "sha256:<digest>" in report_findings[0]["evidence"]


def test_docker_digest_is_pinned(tmp_path):
    digest = "sha256:" + "a" * 64
    r = _repo_with_workflow(tmp_path,
        f"on: push\njobs:\n  j:\n    steps:\n      - uses: docker://alpine@{digest}\n")
    assert pipewatch.audit_pinning(r) == []


def test_github_action_unpinned_still_flagged(tmp_path):
    r = _repo_with_workflow(tmp_path,
        "on: push\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n")
    findings = pipewatch.audit_pinning(r)
    assert len(findings) == 1
    assert "https://github.com/actions/checkout/commits" in findings[0].recommendation


def test_github_action_sha_pinned_not_flagged(tmp_path):
    r = _repo_with_workflow(tmp_path,
        f"on: push\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@{'a'*40}\n")
    assert pipewatch.audit_pinning(r) == []


def test_verify_skips_docker_and_non_github_without_network(tmp_path, monkeypatch):
    r = _repo_with_workflow(tmp_path, (
        "on: push\njobs:\n  j:\n    steps:\n"
        f"      - uses: docker://alpine@{'sha256:' + 'a'*64}\n"
        f"      - uses: https://example.com/x@{'b'*40}\n"
        f"      - uses: ./local@{'c'*40}\n"
    ))
    calls = []
    monkeypatch.setattr(pipewatch_verify, "_verify_commit_exists",
                        lambda *a, **k: calls.append(a) or True)
    findings = pipewatch_verify.verify_pinned_shas(
        r, pipewatch.find_pipeline_files, pipewatch._is_sha_pinned,
        pipewatch._finding, read_file=pipewatch._read_pipeline_file,
        load_yaml=pipewatch._load_yaml,
    )
    assert findings == []
    assert calls == []


def test_verify_checks_real_github_action(tmp_path, monkeypatch):
    r = _repo_with_workflow(tmp_path,
        f"on: push\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@{'a'*40}\n")
    calls = []
    monkeypatch.setattr(pipewatch_verify, "_verify_commit_exists",
                        lambda owner, name, sha, token, ver: calls.append((owner, name)) or False)
    findings = pipewatch_verify.verify_pinned_shas(
        r, pipewatch.find_pipeline_files, pipewatch._is_sha_pinned,
        pipewatch._finding, read_file=pipewatch._read_pipeline_file,
        load_yaml=pipewatch._load_yaml,
    )
    assert calls == [("actions", "checkout")]
    assert len(findings) == 1
    assert findings[0]["category"] == "invalid-pin"
