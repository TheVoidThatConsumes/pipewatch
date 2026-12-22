"""PW-04/PW-05: hostile-but-valid YAML shapes never raise, and alias/nesting
bombs are bounded in both the loader and the hashing canonicalizer."""
import time

import pytest
import yaml

import pipewatch
from conftest import commit_all, head, write_workflow


@pytest.mark.parametrize("content", [
    "- a\n- b\n",                                                   # root list
    "on: push\njobs:\n  j:\n    steps:\n      - uses: 123\n",          # uses: int
    "on: push\njobs: [a]\n",                                         # jobs: list
    "on: push\njobs:\n  j:\n    steps: 5\n",                         # steps: int
    "on: push\njobs:\n  j:\n    steps: [5, null, {run: 7}]\n",       # mixed steps
    "on: [push, 5]\n",                                               # trigger list
    "on: push\njobs:\n  j:\n    runs-on: {x: 1}\n    steps:\n      - run: echo\n",
    "env: [1, 2]\n",
    "on: push\npermissions: [1]\njobs:\n  j:\n    permissions: 7\n    steps: []\n",
    "on: push\njobs:\n  j:\n    steps:\n      - run: echo\n        env: [1, 2]\n",
])
def test_hostile_workflow_shapes_do_not_crash(repo, content):
    write_workflow(repo, "hostile.yml", content)
    assert isinstance(pipewatch.static_analysis(repo), list)
    assert isinstance(pipewatch.audit_pinning(repo), list)
    assert isinstance(pipewatch._load_workflow_docs(repo), dict)
    assert isinstance(pipewatch.diff_fingerprints(repo, head(repo)), list)
    assert isinstance(pipewatch.diff_pipeline_files(repo, head(repo)), list)


def test_gitlab_integer_job_key():
    fps = pipewatch._fingerprints_gitlab("123:\n  script: [echo hi]\n")
    assert ("123", "script", 0) in fps


def test_jenkinsfile_hostile_shapes():
    assert pipewatch._fingerprints_jenkinsfile("stage('a') { sh 'x' }\n" * 3)


def test_non_utf8_workflow_blob(repo):
    p = repo / ".github" / "workflows" / "binary.yml"
    p.write_bytes(b"on: push\njobs:\n  j:\n    steps:\n      - run: \xff\xfe\n")
    pipewatch._reset_read_cache()
    assert isinstance(pipewatch.static_analysis(repo), list)
    assert isinstance(pipewatch.audit_pinning(repo), list)


def test_non_utf8_baseline_content(repo):
    p = repo / ".github" / "workflows" / "binary.yml"
    p.write_bytes(b"on: push\n# ascii baseline\n")
    base = commit_all(repo)
    p.write_bytes(b"on: push\n\xfe\n")
    pipewatch._reset_read_cache()
    diffs = pipewatch.diff_pipeline_files(repo, base)
    assert diffs  # decoded with errors='replace', no UnicodeDecodeError
    assert isinstance(pipewatch.diff_fingerprints(repo, base), list)


def test_deeply_nested_yaml_is_bounded():
    content = "a: " + "[" * 5000 + "]" * 5000 + "\n"
    with pytest.raises(yaml.YAMLError):
        pipewatch._load_yaml(content)
    assert pipewatch._fingerprints(content) == {}


def _bomb_text(depth=9):
    text = "a0: &a0 [x,x,x,x,x,x,x,x]\n"
    prev = "a0"
    for i in range(1, depth + 1):
        text += f"a{i}: &a{i} [" + ",".join([f"*{prev}"] * 8) + "]\n"
        prev = f"a{i}"
    text += f"jobs:\n  j:\n    steps:\n      - run: echo\n        env:\n          E: *{prev}\n"
    return text


def _expanded(depth=12):
    node = ["x"] * 8
    for _ in range(depth):
        node = [node] * 8
    return node


def test_alias_bomb_refused_by_loader():
    with pytest.raises(yaml.YAMLError):
        pipewatch._load_yaml(_bomb_text())
    assert pipewatch._fingerprints(_bomb_text()) == {}


def test_hash_step_is_bounded_on_expanded_graph():
    start = time.monotonic()
    fp = pipewatch.hash_step({"env": _expanded()})
    assert time.monotonic() - start < 2
    assert isinstance(fp, str) and len(fp) == 16


def test_hash_content_is_bounded_on_expanded_graph():
    start = time.monotonic()
    fp = pipewatch._hash_content(_expanded(20))
    assert time.monotonic() - start < 2
    assert isinstance(fp, str) and len(fp) == 16


def test_canonical_json_handles_deep_python_structure():
    deep = []
    cur = deep
    for _ in range(10_000):
        nxt = []
        cur.append(nxt)
        cur = nxt
    out = pipewatch._canonical_json(deep)
    assert isinstance(out, str) and len(out) < 10_000


def test_canonical_distinguishes_padded_steps():
    a = pipewatch.hash_step({"with": {"x": ["y"] * 6000, "z": "safe"}})
    b = pipewatch.hash_step({"with": {"x": ["y"] * 6000, "z": "evil"}})
    assert a != b


def test_canonical_distinguishes_long_run_tails():
    prefix = "echo " + "a" * 10_001
    a = pipewatch.hash_step({"run": prefix + " one"})
    b = pipewatch.hash_step({"run": prefix + " two"})
    assert a != b


def test_canonical_distinguishes_deep_trees():
    def tree(leaf):
        node = leaf
        for _ in range(100):
            node = {"n": node}
        return node

    a = pipewatch.hash_step({"with": tree("safe")})
    b = pipewatch.hash_step({"with": tree("evil")})
    assert a != b


def test_canonical_keys_are_not_truncated():
    k1 = "k" * 300 + "A"
    k2 = "k" * 300 + "B"
    assert pipewatch.hash_step({"with": {k1: 1}}) != pipewatch.hash_step({"with": {k2: 1}})


def test_dangerous_context_scan_is_linear_on_unclosed_expressions():
    evil = "${{a" * (64 * 1024 // 4)
    start = time.monotonic()
    assert pipewatch._dangerous_contexts(evil) == []
    assert time.monotonic() - start < 1
    docs = {"w": {"on": "push", "jobs": {"j": {
        "env": {"E": evil}, "steps": [{"run": evil}]}}}}
    start = time.monotonic()
    pipewatch._check_script_injection(docs)
    assert time.monotonic() - start < 1


def test_dangerous_context_scan_is_linear_on_many_expressions():
    text = "${{ x }}" * 10_000
    start = time.monotonic()
    assert pipewatch._dangerous_contexts(text) == []
    assert time.monotonic() - start < 1


def test_dangerous_context_still_detected():
    found = pipewatch._dangerous_contexts(
        "echo ${{ github.event.pull_request.title }}")
    assert found == ["github.event.pull_request.title"]


def test_injection_check_bounded_env():
    docs = {"wf": {"on": "push", "jobs": {"j": {"steps": [
        {"run": "echo hi", "env": {"E": _expanded(20)}}]}}}}
    start = time.monotonic()
    assert pipewatch._check_script_injection(docs) == []
    assert time.monotonic() - start < 2


def test_pr_target_check_bounded_with_block():
    docs = {"wf": {"on": "pull_request_target", "jobs": {"j": {"steps": [
        {"uses": "actions/checkout@v4", "with": {"ref": _expanded(20)}}]}}}}
    start = time.monotonic()
    assert pipewatch._check_pr_target_misuse(docs) == []
    assert time.monotonic() - start < 2
