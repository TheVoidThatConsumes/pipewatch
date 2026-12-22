"""
Opt-in, network-dependent SHA verification for pipewatch.

This is the ONE deliberate, structurally-isolated exception to pipewatch's
otherwise fully-offline invariant. Extracted from pipewatch.py specifically
so a static import grep can exempt it by filename rather than trying to
prove a flag-gate (`--verify-shas`) is airtight by reading control flow --
same pattern established by VSac's refresh.py/digest.py split.

Not imported by pipewatch.py's module-level code, and never invoked by
`gossamer audit`'s registered audit_args for pipewatch (audit_args =
("audit", "--json") in registry.py -- verified, does not include
--verify-shas). Only reached if the person running pipewatch directly
passes --verify-shas on the command line.

Fails loudly, not silently, on network unavailability: this used to
swallow any non-HTTPError exception (including a blocked/unreachable
socket) and return True ("commit exists"), which meant a network outage
or a sandboxed/offline CI runner would silently report zero
invalid-pin findings instead of surfacing that verification couldn't
run at all. Fixed here: network-layer failures now raise
VerifyNetworkError, which the --verify-shas CLI path in pipewatch.py
catches and turns into a hard, visible error -- never a silent clean
result.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional
from urllib.parse import quote

import yaml

# GitHub owner/repository names: alphanumerics, hyphen, underscore, dot --
# but never "." or ".." (which would traverse the API path).
_REPO_PART_RE = re.compile(r"^(?!\.{1,2}$)[A-Za-z0-9_.-]+$")


class VerifyNetworkError(Exception):
    """Raised when SHA verification can't reach GitHub's API at all
    (blocked socket, DNS failure, timeout, etc.) -- distinct from a
    confirmed 404, which is a real finding, not a network problem."""


def _verify_commit_exists(owner: str, repo_name: str, sha: str, token: Optional[str], _version: str) -> bool:
    """Return False only if GitHub's API returns a confirmed 404 for this
    commit. Raises VerifyNetworkError for anything else that prevents a
    real answer (blocked socket, timeout, DNS failure, non-404 HTTP
    error) -- callers must not treat "couldn't check" as "verified
    clean"."""
    url = f"https://api.github.com/repos/{owner}/{repo_name}/git/commits/{sha}"
    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": f"pipewatch/{_version}",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise VerifyNetworkError(f"GitHub API returned HTTP {e.code} for {owner}/{repo_name}@{sha}") from e
    except Exception as e:
        raise VerifyNetworkError(
            f"could not reach GitHub API to verify {owner}/{repo_name}@{sha}: {e}"
        ) from e


def verify_pinned_shas(
    repo: Path,
    find_pipeline_files,
    is_sha_pinned,
    make_finding,
    token: Optional[str] = None,
    _version: str = "",
    read_file=None,
    load_yaml=None,
) -> list[dict]:
    """
    For each SHA-pinned action, verify the commit exists in that repo via
    GitHub API. Opt-in: pass --verify-shas. Rate limit: 60 req/hr
    unauthenticated, 5000 with --token.

    API calls are deduplicated (one call per unique owner/repo+SHA pair),
    but a finding is emitted for *every* affected step so callers see the
    full blast radius of a compromised or deleted commit.

    Dependency-injected (find_pipeline_files, is_sha_pinned, make_finding,
    read_file, load_yaml) rather than imported back from pipewatch.py at
    module scope, so this file's own import list stays exactly what it
    needs and nothing more -- keeps the isolation the static grep relies on
    legible by inspection, not just by convention.

    Only GitHub-hosted action refs (owner/repo[/subdir]@sha) are checked.
    `docker://` OCI refs and other schemes have no GitHub commit to look up
    and are skipped rather than turned into nonsense API URLs.

    Raises VerifyNetworkError if the network is unavailable -- does not
    catch it here, so the caller (pipewatch.py's --verify-shas CLI path)
    can fail loudly rather than silently emit a clean-looking envelope.
    """
    findings = []
    verified: dict[tuple[str, str], bool] = {}
    github_action_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]*)?$")

    for fpath in find_pipeline_files(repo):
        if fpath.suffix not in (".yml", ".yaml"):
            continue
        try:
            content = (read_file(fpath, repo) if read_file
                       else fpath.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if content is None:
            continue
        try:
            doc = load_yaml(content) if load_yaml else yaml.safe_load(content)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        jobs = doc.get("jobs")
        if not isinstance(jobs, dict):
            continue

        rel = str(fpath.relative_to(repo))
        for job, job_def in jobs.items():
            if not isinstance(job_def, dict):
                continue
            steps = job_def.get("steps")
            if not isinstance(steps, list):
                continue
            for idx, step in enumerate(steps):
                if not isinstance(step, dict) or "uses" not in step:
                    continue
                ref = step["uses"]
                if not isinstance(ref, str):
                    continue
                if ref.startswith("./") or ref.startswith("docker://"):
                    continue
                if "@" not in ref or not is_sha_pinned(ref):
                    continue
                action, _, sha = ref.rpartition("@")
                if not github_action_re.match(action):
                    continue
                parts = action.split("/")
                owner, repo_name = parts[0], parts[1]
                key = (f"{owner}/{repo_name}", sha)
                if key not in verified:
                    verified[key] = _verify_commit_exists(owner, repo_name, sha, token, _version)
                if not verified[key]:
                    findings.append(make_finding(
                        f"PW-SHA-{len(findings)+1:03d}", "HIGH",
                        "invalid-pin",
                        f"Pinned SHA not found in repo: {ref}",
                        f"Commit {sha[:8]}... does not exist in {owner}/{repo_name}. "
                        "This may be a typo, a SHA from a fork, or a deleted commit.",
                        f"{rel}::{job}::step[{idx}]",
                        f"checked: GET /repos/{owner}/{repo_name}/git/commits/{sha}",
                    ))
    return findings


def _fetch_repo_archived(owner: str, repo_name: str, token: Optional[str],
                         _version: str) -> Optional[bool]:
    """The repository's `archived` flag, or None on a confirmed 404.

    Same contract as _verify_commit_exists: only a real answer (or a confirmed
    "does not exist") is returned; anything that prevents an answer raises
    VerifyNetworkError so the caller can record a warning instead of assuming
    the repository is maintained. owner/repo_name are validated before they
    are interpolated into the API URL (and quoted anyway).
    """
    if not (_REPO_PART_RE.match(owner) and _REPO_PART_RE.match(repo_name)):
        raise VerifyNetworkError(
            f"refusing invalid GitHub repository name {owner}/{repo_name}")
    url = (f"https://api.github.com/repos/{quote(owner, safe='')}"
           f"/{quote(repo_name, safe='')}")
    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": f"pipewatch/{_version}",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read(1_000_000)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise VerifyNetworkError(
            f"GitHub API returned HTTP {e.code} for {owner}/{repo_name}") from e
    except Exception as e:
        raise VerifyNetworkError(
            f"could not reach GitHub API for {owner}/{repo_name}: {e}") from e
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError) as e:
        raise VerifyNetworkError(
            f"GitHub API returned invalid JSON for {owner}/{repo_name}") from e
    if not isinstance(data, dict):
        raise VerifyNetworkError(
            f"GitHub API returned an unexpected shape for {owner}/{repo_name}")
    return data.get("archived") is True


def fetch_archived_flags(owner_repos, token: Optional[str], _version: str,
                         max_repos: int = 25
                         ) -> tuple[dict[str, bool], list[str]]:
    """Bounded GitHub API lookup of the `archived` flag per repository.

    Opt-in: only called when the caller passed --token (the archived check is
    additive, so every failure -- network, rate limit, 404, malformed body --
    becomes a warning in the report, never a crash and never a silent "not
    archived"). Calls are deduplicated case-insensitively and capped at
    `max_repos` per run.
    """
    flags: dict[str, bool] = {}
    warnings: list[str] = []
    unique: list[str] = []
    seen: set[str] = set()
    for name in owner_repos:
        if not isinstance(name, str):
            continue
        key = name.strip().lower()
        if not key or key in seen or "/" not in key:
            continue
        seen.add(key)
        unique.append(name.strip())
    cap = max(0, max_repos)
    for name in sorted(unique)[:cap]:
        owner, repo_name = name.split("/", 1)
        if not (_REPO_PART_RE.match(owner) and _REPO_PART_RE.match(repo_name)):
            warnings.append(
                f"archived check skipped for {name!r}: not a valid owner/repo")
            continue
        try:
            flag = _fetch_repo_archived(owner, repo_name, token, _version)
        except VerifyNetworkError as e:
            warnings.append(f"archived check skipped for {name}: {e}")
            continue
        if flag is None:
            warnings.append(f"archived check: {name} was not found on GitHub (404)")
            continue
        flags[name] = flag
    if len(unique) > cap:
        warnings.append(
            f"archived check limited to {cap} repositories "
            f"({len(unique) - cap} not queried)")
    return flags, warnings