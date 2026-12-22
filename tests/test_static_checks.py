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


# ── PW-I1: checkout credentials vs artifact upload / cache save ─────────────

CHECKOUT = {"uses": "actions/checkout@v4"}
# Uploading the workspace is only a credential leak when hidden files are
# included -- .git is hidden and upload-artifact excludes it by default.
UPLOAD = {"uses": "actions/upload-artifact@v4",
          "with": {"name": "dist", "path": ".",
                   "include-hidden-files": True}}
CACHE = {"uses": "actions/cache@v4", "with": {"path": ".", "key": "k"}}


def _artifact_docs(steps, path="wf.yml"):
    return {path: {"on": "push", "jobs": {"build": {
        "runs-on": "ubuntu-latest", "steps": steps}}}}


def _artifact_findings(steps):
    return pipewatch._check_artifact_credential_leaks(_artifact_docs(steps))


def test_checkout_then_upload_flags():
    findings = _artifact_findings([CHECKOUT, UPLOAD])
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "HIGH"
    assert f["category"] == "artifact-integrity"
    assert f["id"].startswith("PW-ART-")
    assert "build" in f["title"]
    assert "upload" in f["title"].lower()
    assert "build" in f["description"]
    assert "v4" in f["description"]  # version-qualified
    assert "step[1]" in f["location"]
    assert "step[0]" in f["evidence"]


def test_native_fields_are_populated():
    f = _artifact_findings([CHECKOUT, UPLOAD])[0]
    assert f["workflow"] == "wf.yml"
    assert f["step"] == "build::step[1]"


def test_checkout_then_cache_save_flags():
    for step in (CACHE, {"uses": "actions/cache/save@v4",
                         "with": {"path": ".", "key": "k"}}):
        findings = _artifact_findings([CHECKOUT, step])
        assert len(findings) == 1, step
        assert "cache save" in findings[0]["title"], step


def test_cache_restore_and_lookup_only_are_safe():
    for step in (
        {"uses": "actions/cache/restore@v4", "with": {"path": ".", "key": "k"}},
        {"uses": "actions/cache@v4",
         "with": {"path": ".", "key": "k", "lookup-only": True}},
    ):
        assert _artifact_findings([CHECKOUT, step]) == [], step


def test_lookup_only_yes_still_saves():
    # YAML 1.1 `yes` stays the string "yes"; Actions compares it to "true",
    # so the cache is saved after all.
    doc = pipewatch._load_yaml("""\
on: push
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache@v4
        with: {path: ., key: k, lookup-only: yes}
""")
    findings = pipewatch._check_artifact_credential_leaks({"wf.yml": doc})
    assert len(findings) == 1


def test_yaml11_bool_spellings_stay_strings():
    doc = pipewatch._load_yaml("a: yes\nb: true\nc: on\nd: false\n")
    assert doc == {"a": "yes", "b": True, "c": "on", "d": False}


def test_persist_credentials_false_is_safe():
    steps = [{"uses": "actions/checkout@v4",
              "with": {"persist-credentials": False}}, UPLOAD]
    assert _artifact_findings(steps) == []


def test_persist_credentials_string_false_is_safe():
    steps = [{"uses": "actions/checkout@v4",
              "with": {"persist-credentials": "false"}}, UPLOAD]
    assert _artifact_findings(steps) == []


def test_no_upload_or_cache_save_is_safe():
    assert _artifact_findings([CHECKOUT, {"run": "make test"}]) == []


def test_upload_before_checkout_is_safe():
    assert _artifact_findings([UPLOAD, CHECKOUT]) == []


def test_checkout_and_upload_in_different_jobs_are_safe():
    docs = {"wf.yml": {"on": "push", "jobs": {
        "build": {"runs-on": "ubuntu-latest", "steps": [CHECKOUT]},
        "publish": {"runs-on": "ubuntu-latest", "steps": [UPLOAD]},
    }}}
    assert pipewatch._check_artifact_credential_leaks(docs) == []


def test_unresolved_persist_credentials_is_flagged():
    steps = [{"uses": "actions/checkout@v4",
              "with": {"persist-credentials": "${{ inputs.persist }}"}}, UPLOAD]
    findings = _artifact_findings(steps)
    assert len(findings) == 1
    assert "unresolved" in findings[0]["evidence"]


def test_v6_checkout_is_not_a_workspace_leak():
    # v6 stores the token in $RUNNER_TEMP, not the workspace git config.
    assert _artifact_findings([{"uses": "actions/checkout@v6"}, UPLOAD]) == []
    assert _artifact_findings(
        [{"uses": "actions/checkout@v6.0.3"}, CACHE]) == []


def test_sha_checkout_is_flagged_conservatively():
    steps = [{"uses": "actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10"},
             UPLOAD]
    findings = _artifact_findings(steps)
    assert len(findings) == 1
    assert "conservatively" in findings[0]["description"]
    assert "RUNNER_TEMP" in findings[0]["description"]


def test_upload_without_hidden_files_does_not_capture_git():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@v4",
                        "with": {"path": "."}}]
    assert _artifact_findings(steps) == []


def test_upload_of_git_dir_flags_without_hidden_files():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@v4",
                        "with": {"path": ".git"}}]
    assert len(_artifact_findings(steps)) == 1


def test_cache_path_outside_workspace_is_safe():
    steps = [CHECKOUT, {"uses": "actions/cache@v4",
                        "with": {"path": "~/.npm", "key": "k"}}]
    assert _artifact_findings(steps) == []


def test_upload_absolute_path_without_git_is_safe():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@v4",
                        "with": {"path": "/tmp/out"}}]
    assert _artifact_findings(steps) == []


def test_upload_absolute_git_path_flags():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@v4",
                        "with": {"path": "/home/runner/work/repo/repo/.git"}}]
    assert len(_artifact_findings(steps)) == 1


def test_multicheckout_same_path_safe_later_wins():
    # configureAuth() calls removeAuth(), so the second checkout clears the
    # first checkout's credentials at the same path.
    steps = [CHECKOUT,
             {"uses": "actions/checkout@v4",
              "with": {"persist-credentials": False}},
             CACHE]
    assert _artifact_findings(steps) == []


def test_multicheckout_different_path_keeps_earlier_auth():
    steps = [CHECKOUT,
             {"uses": "actions/checkout@v4",
              "with": {"path": "sub", "persist-credentials": False}},
             CACHE]
    findings = _artifact_findings(steps)
    assert len(findings) == 1
    assert "at '.'" in findings[0]["evidence"]


def test_checkout_action_regex_is_anchored():
    steps = [{"uses": "actions/checkout-something-else@v4"}, UPLOAD]
    assert _artifact_findings(steps) == []


def test_action_matching_is_case_insensitive():
    steps = [{"uses": "Actions/Checkout@v4"},
             {"uses": "Actions/Upload-Artifact@v4", "with": {"path": ".git"}}]
    assert len(_artifact_findings(steps)) == 1


def test_if_false_checkout_is_skipped():
    steps = [{"uses": "actions/checkout@v4", "if": "false"}, UPLOAD]
    assert _artifact_findings(steps) == []


def test_if_false_upload_is_skipped():
    steps = [CHECKOUT, {**UPLOAD, "if": "${{ false }}"}]
    assert _artifact_findings(steps) == []


# ── round-2 re-review: workspace suffixes, unknown paths, upload versions ────

def test_workspace_expression_suffix_matches_checkout_path():
    steps = [{"uses": "actions/checkout@v4", "with": {"path": "sub"}},
             {"uses": "actions/cache@v4",
              "with": {"path": "${{ github.workspace }}/sub", "key": "k"}}]
    assert len(_artifact_findings(steps)) == 1


def test_workspace_expression_git_path_upload():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@v4",
                        "with": {"path": "${{ github.workspace }}/.git"}}]
    assert len(_artifact_findings(steps)) == 1


def test_workspace_expression_root_cache():
    steps = [CHECKOUT, {"uses": "actions/cache@v4",
                        "with": {"path": "${{ github.workspace }}/", "key": "k"}}]
    assert len(_artifact_findings(steps)) == 1


def test_workspace_expression_checkout_path():
    steps = [{"uses": "actions/checkout@v4",
              "with": {"path": "${{ github.workspace }}/sub"}},
             {"uses": "actions/cache@v4", "with": {"path": "sub", "key": "k"}}]
    assert len(_artifact_findings(steps)) == 1


def test_unknown_checkout_path_matches_any_sink():
    steps = [{"uses": "actions/checkout@v4",
              "with": {"path": "${{ inputs.dir }}"}},
             {"uses": "actions/cache@v4",
              "with": {"path": "narrow", "key": "k"}}]
    assert len(_artifact_findings(steps)) == 1


def test_upload_v43_includes_hidden_files():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@v4.3.0",
                        "with": {"path": "."}}]
    assert len(_artifact_findings(steps)) == 1


def test_upload_v3_includes_hidden_files():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@v3",
                        "with": {"path": "."}}]
    assert len(_artifact_findings(steps)) == 1


def test_upload_v44_excludes_hidden_files_by_default():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@v4.4.0",
                        "with": {"path": "."}}]
    assert _artifact_findings(steps) == []


def test_upload_hidden_expression_is_conservative():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@v4",
                        "with": {"path": ".",
                                 "include-hidden-files": "${{ inputs.hidden }}"}}]
    assert len(_artifact_findings(steps)) == 1


def test_upload_sha_ref_hidden_is_conservative():
    steps = [CHECKOUT, {"uses": "actions/upload-artifact@0123456789abcdef",
                        "with": {"path": "."}}]
    assert len(_artifact_findings(steps)) == 1


def test_v6_runner_temp_cache_flags():
    steps = [{"uses": "actions/checkout@v6"},
             {"uses": "actions/cache@v4",
              "with": {"path": "${{ runner.temp }}", "key": "k"}}]
    findings = _artifact_findings(steps)
    assert len(findings) == 1
    assert "RUNNER_TEMP" in findings[0]["description"]


def test_v6_runner_temp_upload_flags():
    steps = [{"uses": "actions/checkout@v6"},
             {"uses": "actions/upload-artifact@v4",
              "with": {"path": "${{ runner.temp }}"}}]
    assert len(_artifact_findings(steps)) == 1


def test_v6_runner_temp_subdir_is_safe():
    steps = [{"uses": "actions/checkout@v6"},
             {"uses": "actions/cache@v4",
              "with": {"path": "${{ runner.temp }}/logs", "key": "k"}}]
    assert _artifact_findings(steps) == []


def test_v6_workspace_root_is_not_runner_temp():
    assert _artifact_findings([{"uses": "actions/checkout@v6"}, CACHE]) == []


def test_home_work_paths_are_flagged():
    for p in ("~/work", "~/work/myrepo"):
        steps = [CHECKOUT, {"uses": "actions/cache@v4",
                            "with": {"path": p, "key": "k"}}]
        assert len(_artifact_findings(steps)) == 1, p


def test_persist_credentials_no_disables_persistence():
    steps = [{"uses": "actions/checkout@v4",
              "with": {"persist-credentials": "no"}}, UPLOAD]
    assert _artifact_findings(steps) == []


def test_persist_credentials_yes_disables_persistence():
    # actions/checkout only enables persistence for the literal "true".
    steps = [{"uses": "actions/checkout@v4",
              "with": {"persist-credentials": "yes"}}, UPLOAD]
    assert _artifact_findings(steps) == []
