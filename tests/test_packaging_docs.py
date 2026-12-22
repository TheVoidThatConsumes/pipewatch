"""PW-11/PW-12/PW-13/PW-19: packaging metadata, CI wiring and doc claims."""
import re
from pathlib import Path

import pytest

import pipewatch
from conftest import REPO_ROOT

tomllib = pytest.importorskip("tomllib")


def _pyproject():
    return tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())


def _workflow(name):
    return pipewatch._load_yaml((REPO_ROOT / ".github" / "workflows" / name).read_text())


# ── PW-11 / PW-19 ────────────────────────────────────────────────────────────

def test_build_requires_setuptools_77():
    # PEP 639 license metadata (license = "Apache-2.0" + license-files)
    # cannot be built by setuptools 68; it needs >=77.
    reqs = _pyproject()["build-system"]["requires"]
    assert any(r.startswith("setuptools") and ">=77" in r for r in reqs)


def test_version_is_consistent():
    assert _pyproject()["project"]["version"] == pipewatch.__version__


def test_pyyaml_has_upper_bound():
    deps = _pyproject()["project"]["dependencies"]
    assert any(d.startswith("pyyaml>=6.0") and "<7" in d for d in deps)


def test_requires_python_reflects_reality():
    assert _pyproject()["project"]["requires-python"] == ">=3.10"


def test_both_modules_are_packaged():
    mods = _pyproject()["tool"]["setuptools"]["py-modules"]
    assert "pipewatch" in mods and "pipewatch_verify" in mods


# ── PW-13 ───────────────────────────────────────────────────────────────────

def test_module_docstring_has_no_stale_version():
    assert not re.search(r"v\d+\.\d+\.\d+", pipewatch.__doc__ or "")


def test_readme_matches_implemented_guarantees():
    readme = (REPO_ROOT / "README.md").read_text()
    assert "PW-GAP" in readme
    assert "treats network failures as non-findings" not in readme
    assert "pipewatch_verify.py" in readme          # no single-file claim
    assert "3.10+" in readme
    assert "0600" in readme
    assert "salted fingerprint" in readme
    assert "ancestor of HEAD" in readme


# ── PW-12 ───────────────────────────────────────────────────────────────────

def test_ci_tests_the_checkout_not_pypi():
    wf = _workflow("pipewatch.yml")
    steps = wf["jobs"]["test"]["steps"]
    runs = "\n".join(str(s.get("run", "")) for s in steps)
    assert "pip install pipewatch-cli" not in runs
    assert "pip install --require-hashes -r requirements/ci.txt" in runs
    assert "pip install --no-build-isolation --no-deps ." in runs
    assert "pytest" in runs


def test_ci_hmac_secret_is_scoped_to_the_audit_step():
    wf = _workflow("pipewatch.yml")
    assert "env" not in wf
    steps = wf["jobs"]["test"]["steps"]
    holders = [s for s in steps if "PIPEWATCH_HMAC_KEY" in (s.get("env") or {})]
    assert len(holders) == 1
    assert "audit" in holders[0]["run"]
    # and no other step carries the token either
    assert not any("GITHUB_TOKEN" in (s.get("env") or {}) for s in steps)


def test_ci_actions_are_sha_pinned():
    wf = _workflow("pipewatch.yml")
    for job in wf["jobs"].values():
        for step in job["steps"]:
            if "uses" in step:
                assert re.search(r"@[0-9a-f]{40}$", step["uses"]), step["uses"]


def test_requirements_are_hash_pinned():
    text = (REPO_ROOT / "requirements" / "ci.txt").read_text()
    blocks = re.split(r"\n(?=[A-Za-z0-9_.-]+==)", text)
    pinned = [b for b in blocks if re.match(r"[A-Za-z0-9_.-]+==", b)]
    assert len(pinned) >= 10
    assert all("--hash=sha256:" in b for b in pinned)


def test_requirements_are_locked_for_the_ci_interpreter():
    text = (REPO_ROOT / "requirements" / "ci.txt").read_text()
    assert "pip-compile with Python 3.12" in text
    # referencing needs typing-extensions below 3.13 -- it must be in the lock.
    assert "typing-extensions==" in text


def test_ci_gate_uses_the_checked_in_gate_script():
    wf = _workflow("pipewatch.yml")
    runs = "\n".join(str(s.get("run", "")) for s in wf["jobs"]["test"]["steps"])
    assert "scripts/gate_report.py" in runs
    assert (REPO_ROOT / "scripts" / "gate_report.py").exists()


def test_release_workflow_is_tag_triggered_and_read_only():
    wf = _workflow("release.yml")
    triggers = pipewatch._get_triggers(wf)
    assert "push" in triggers
    assert "v*" in str(triggers["push"])
    assert wf["permissions"] == {"contents": "read"}


def test_snapshot_file_is_gitignored():
    assert ".pipewatch_env_snapshot.json" in (REPO_ROOT / ".gitignore").read_text()
