"""PW-15: NUL-separated diff parsing; PW-16: stable step identities."""
import pipewatch
from conftest import commit_all, write_workflow


# ── PW-15 ────────────────────────────────────────────────────────────────────

def test_deleted_file_with_newline_in_name_is_detected(repo):
    weird = ".github/workflows/evil\nname.yml"
    (repo / weird).parent.mkdir(parents=True, exist_ok=True)
    (repo / weird).write_text("on: push\n")
    base = commit_all(repo, "add weird")
    (repo / weird).unlink()
    commit_all(repo, "delete weird")
    assert pipewatch.git_deleted_pipeline_files(repo, base) == [weird]


def test_deleted_normal_file_still_detected(repo):
    p = repo / ".github" / "workflows" / "old.yml"
    p.write_text("on: push\n")
    base = commit_all(repo, "add old")
    p.unlink()
    commit_all(repo, "delete old")
    assert pipewatch.git_deleted_pipeline_files(repo, base) == [
        ".github/workflows/old.yml"]


def test_deleted_file_diff_reaches_report(repo):
    p = repo / ".github" / "workflows" / "gone.yml"
    p.write_text("on: push\n")
    base = commit_all(repo, "add gone")
    p.unlink()
    commit_all(repo, "delete gone")
    pipewatch._reset_read_cache()
    diffs = pipewatch.diff_pipeline_files(repo, base)
    assert any(d.path == ".github/workflows/gone.yml" and d.status == "deleted"
               for d in diffs)


def test_nested_workflow_path_is_not_a_pipeline_file():
    # Discovery only globs direct children, so deletion tracking must agree.
    assert pipewatch._is_pipeline_path(".github/workflows/sub/x.yml") is False
    assert pipewatch._is_pipeline_path(".github/workflows/x.yml") is True


# ── PW-16 ────────────────────────────────────────────────────────────────────

BASE = """\
on: push
jobs:
  j:
    steps:
      - name: A
        run: a
      - name: B
        run: b
"""


def _changes(repo, current):
    write_workflow(repo, "ci.yml", BASE)
    base = commit_all(repo, "base")
    write_workflow(repo, "ci.yml", current)
    return pipewatch.diff_fingerprints(repo, base)


def test_inserting_a_step_reports_only_one_added(repo):
    current = BASE.replace("      - name: A", "      - name: X\n        run: x\n      - name: A")
    changes = _changes(repo, current)
    assert [c.status for c in changes] == ["added"]
    assert changes[0].step_name == "X"


def test_modifying_a_step_reports_only_that_step(repo):
    current = BASE.replace("run: b", "run: b --changed")
    changes = _changes(repo, current)
    assert [c.status for c in changes] == ["modified"]
    assert changes[0].step_name == "B"


def test_removing_a_step_reports_only_one_removed(repo):
    current = BASE.replace("      - name: A\n        run: a\n", "")
    changes = _changes(repo, current)
    assert [c.status for c in changes] == ["removed"]
    assert changes[0].step_name == "A"


def test_reordering_steps_is_not_a_cascade(repo):
    a = "      - name: A\n        run: a\n"
    b = "      - name: B\n        run: b\n"
    current = BASE.replace(a + b, b + a)
    changes = _changes(repo, current)
    # Same two identities, same fingerprints -> reordering is invisible.
    assert changes == []


def test_duplicate_step_names_use_occurrence_counter(repo):
    base = ("on: push\njobs:\n  j:\n    steps:\n"
            "      - name: A\n        run: a1\n"
            "      - name: A\n        run: a2\n")
    write_workflow(repo, "ci.yml", base)
    base_sha = commit_all(repo, "dup base")
    write_workflow(repo, "ci.yml", base.replace("run: a2", "run: a2-changed"))
    changes = pipewatch.diff_fingerprints(repo, base_sha)
    assert [c.status for c in changes] == ["modified"]
    assert changes[0].step_index == 1


def test_evidence_preview_uses_current_index(repo):
    current = BASE.replace("      - name: A", "      - name: X\n        run: x\n      - name: A")
    changes = _changes(repo, current)
    assert changes[0].step_index == 0
    assert "x" in (changes[0].step_preview or "")


def test_gitlab_block_identity_not_index(repo):
    base = "build:\n  before_script: [echo before]\n  script: [echo build]\n"
    cur = "build:\n  script: [echo build]\n"
    (repo / ".gitlab-ci.yml").write_text(base)
    base_sha = commit_all(repo, "gitlab base")
    (repo / ".gitlab-ci.yml").write_text(cur)
    pipewatch._reset_read_cache()
    changes = pipewatch.diff_fingerprints(repo, base_sha)
    assert [c.status for c in changes] == ["removed"]
    assert changes[0].step_name == "before_script"
