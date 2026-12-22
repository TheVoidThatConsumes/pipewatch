"""PW-08/PW-09: permission scopes and injection vectors across all scopes."""
import pytest

import pipewatch


def _docs(workflow, path="wf.yml"):
    return {path: workflow}


def _perm_titles(findings):
    return [f["title"] for f in findings]


# ── PW-08 ────────────────────────────────────────────────────────────────────

def test_top_level_write_permissions_flagged():
    docs = _docs({
        "on": "push",
        "permissions": {"contents": "write", "id-token": "write"},
        "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"run": "echo"}]}},
    })
    findings = pipewatch._check_permissions(docs)
    high = [f for f in findings if f["severity"] == "HIGH"]
    assert len(high) == 1
    assert "contents" in high[0]["evidence"]
    assert "id-token" not in high[0]["evidence"]


def test_top_level_admin_permissions_flagged():
    docs = _docs({"on": "push", "permissions": {"contents": "admin"},
                  "jobs": {}})
    assert any(f["severity"] == "HIGH" for f in pipewatch._check_permissions(docs))


def test_top_level_read_permissions_clean():
    docs = _docs({"on": "push", "permissions": {"contents": "read"},
                  "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"run": "echo"}]}}})
    assert pipewatch._check_permissions(docs) == []


def test_job_override_to_write_flagged_even_when_top_read():
    docs = _docs({
        "on": "push",
        "permissions": {"contents": "read"},
        "jobs": {"j": {"permissions": {"contents": "write"}, "steps": []}},
    })
    findings = pipewatch._check_permissions(docs)
    assert any("write-scoped" in f["title"] for f in findings)


def test_missing_permissions_block_flagged():
    docs = _docs({"on": "push", "jobs": {}})
    findings = pipewatch._check_permissions(docs)
    assert any("No permissions block" in f["title"] for f in findings)


def test_write_all_flagged():
    docs = _docs({"on": "push", "permissions": "write-all", "jobs": {}})
    assert any(f["severity"] == "HIGH" for f in pipewatch._check_permissions(docs))


def test_id_token_write_alone_is_clean():
    # id-token: write is required for Trusted Publishing / OIDC and grants no
    # repository write access -- it must not be a permission-misconfig.
    docs = _docs({
        "on": "push",
        "permissions": {"contents": "read", "id-token": "write"},
        "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"run": "echo"}]}},
    })
    assert pipewatch._check_permissions(docs) == []


def test_id_token_write_at_job_level_is_clean():
    docs = _docs({
        "on": "push",
        "permissions": {"contents": "read"},
        "jobs": {"publish": {"permissions": {"contents": "read", "id-token": "write"},
                             "steps": []}},
    })
    assert pipewatch._check_permissions(docs) == []


def test_id_token_does_not_mask_contents_write():
    docs = _docs({
        "on": "push",
        "permissions": {"contents": "write", "id-token": "write"},
        "jobs": {},
    })
    high = [f for f in pipewatch._check_permissions(docs) if f["severity"] == "HIGH"]
    assert len(high) == 1
    assert "contents" in high[0]["evidence"]
    assert "id-token" not in high[0]["evidence"]


def test_job_override_with_contents_write_still_flagged():
    docs = _docs({
        "on": "push",
        "permissions": {"contents": "read"},
        "jobs": {"publish": {
            "permissions": {"contents": "write", "id-token": "write"},
            "steps": [],
        }},
    })
    high = [f for f in pipewatch._check_permissions(docs) if f["severity"] == "HIGH"]
    assert len(high) == 1
    assert "contents" in high[0]["evidence"]
    assert "id-token" not in high[0]["evidence"]


def test_real_release_workflow_permissions_are_clean():
    from conftest import REPO_ROOT
    path = REPO_ROOT / ".github" / "workflows" / "release.yml"
    if not path.exists():
        pytest.skip("release workflow not present")
    doc = pipewatch._load_yaml(path.read_text())
    assert isinstance(doc, dict)
    assert pipewatch._check_permissions({"release.yml": doc}) == []


# ── PW-09 ────────────────────────────────────────────────────────────────────

def test_job_level_env_injection_detected():
    docs = _docs({
        "on": "pull_request",
        "jobs": {"j": {
            "runs-on": "ubuntu-latest",
            "env": {"TITLE": "${{ github.event.pull_request.title }}"},
            "steps": [{"run": 'echo "$TITLE"'}],
        }},
    })
    findings = pipewatch._check_script_injection(docs)
    assert len(findings) == 1
    assert "env:" in findings[0]["description"]
    assert "github.event.pull_request.title" in findings[0]["evidence"]


def test_workflow_level_env_injection_detected():
    docs = _docs({
        "on": "pull_request",
        "env": {"BODY": "${{ github.event.issue.body }}"},
        "jobs": {"j": {"steps": [{"run": 'printf "%s" "$BODY"'}]}},
    })
    assert len(pipewatch._check_script_injection(docs)) == 1


def test_step_env_injection_still_detected():
    docs = _docs({
        "on": "pull_request",
        "jobs": {"j": {"steps": [
            {"run": "echo hi", "env": {"T": "${{ github.event.pull_request.title }}"}}
        ]}},
    })
    assert len(pipewatch._check_script_injection(docs)) == 1


def test_job_env_flagged_even_if_run_does_not_expand_it():
    docs = _docs({
        "on": "pull_request",
        "jobs": {"j": {
            "env": {"TITLE": "${{ github.event.pull_request.title }}"},
            "steps": [{"run": "echo no expansion here"}],
        }},
    })
    findings = pipewatch._check_script_injection(docs)
    assert len(findings) == 1
    assert "job-level env" in findings[0]["title"]


def test_transitive_env_taint_is_propagated():
    docs = _docs({
        "on": "pull_request",
        "jobs": {"j": {
            "env": {"A": "${{ github.event.pull_request.title }}", "B": "${{ env.A }}"},
            "steps": [{"run": "echo $B"}],
        }},
    })
    findings = pipewatch._check_script_injection(docs)
    assert len(findings) == 1
    assert "B" in findings[0]["evidence"]


def test_direct_run_interpolation_detected():
    docs = _docs({
        "on": "pull_request",
        "jobs": {"j": {"steps": [{"run": 'echo "${{ github.event.pull_request.body }}"'}]}},
    })
    findings = pipewatch._check_script_injection(docs)
    assert len(findings) == 1
    assert "run:" in findings[0]["description"]


def test_newly_covered_dangerous_contexts():
    for expr in (
        "${{ github.event.workflow_run.head_branch }}",
        "${{ github.event.workflow_run.head_commit.message }}",
        "${{ github.event.head_commit.message }}",
        "${{ github.event.commits[0].message }}",
        "${{ github.event.commits[3].author.name }}",
        "${{ github.event.inputs.release_name }}",
        "${{ inputs.version }}",
    ):
        docs = _docs({"on": "push", "jobs": {"j": {"steps": [{"run": f"echo {expr}"}]}}})
        findings = pipewatch._check_script_injection(docs)
        assert findings, expr


def test_safe_contexts_not_flagged():
    for expr in (
        "${{ github.event.pull_request.number }}",
        "${{ github.sha }}",
        "${{ github.ref }}",
        "${{ secrets.MY_TOKEN }}",
    ):
        docs = _docs({"on": "push", "jobs": {"j": {"steps": [{"run": f"echo {expr}"}]}}})
        assert pipewatch._check_script_injection(docs) == [], expr


def test_pull_request_target_is_unsafe_chain_source():
    docs = {
        "source.yml": {"name": "src", "on": "pull_request_target",
                       "jobs": {}},
        "sink.yml": {"name": "sink",
                     "on": {"workflow_run": {"workflows": ["src"]}},
                     "permissions": {"contents": "write"},
                     "jobs": {}},
    }
    findings = pipewatch._check_workflow_run_chains(docs)
    assert len(findings) == 1
    assert findings[0]["category"] == "workflow-chain"
    assert "pull_request_target" in findings[0]["evidence"]


def test_workflow_run_workflows_string_shape():
    docs = {
        "source.yml": {"name": "src", "on": "pull_request", "jobs": {}},
        "sink.yml": {"name": "sink",
                     "on": {"workflow_run": {"workflows": "src"}},
                     "permissions": {"contents": "write"},
                     "jobs": {}},
    }
    assert len(pipewatch._check_workflow_run_chains(docs)) == 1
