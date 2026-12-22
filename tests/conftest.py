"""Shared fixtures for the pipewatch test suite."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import pipewatch  # noqa: E402


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)


def head(repo: Path) -> str:
    return git(repo, "rev-parse", "HEAD").stdout.strip()


def run_cli(*args: str, cwd: Path | None = None, env: dict | None = None,
            stdin: str | None = None) -> subprocess.CompletedProcess:
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / "pipewatch.py"), *args],
        capture_output=True, text=True, cwd=cwd, env=full_env, input=stdin,
        timeout=60,
    )


def write_workflow(repo: Path, name: str, content: str) -> Path:
    path = repo / ".github" / "workflows" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    pipewatch._reset_read_cache()
    return path


def commit_all(repo: Path, message: str = "change") -> str:
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", message)
    pipewatch._reset_read_cache()
    return head(repo)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A git repo with one committed GitHub Actions workflow."""
    r = tmp_path / "repo"
    (r / ".github" / "workflows").mkdir(parents=True)
    git(r, "init", "-q")
    git(r, "config", "user.email", "test@example.com")
    git(r, "config", "user.name", "Test")
    (r / ".github" / "workflows" / "ci.yml").write_text(
        "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - run: echo hi\n")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "init")
    pipewatch._reset_read_cache()
    return r


@pytest.fixture
def env_key(monkeypatch) -> str:
    key = "test-hmac-key"
    monkeypatch.setenv("PIPEWATCH_HMAC_KEY", key)
    return key
