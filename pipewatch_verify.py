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
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional
from urllib.parse import quote

import yaml

# GitHub owner/repository names: alphanumerics, hyphen, underscore, dot --
# but never "." or ".." (which would traverse the API path).
_REPO_PART_RE = re.compile(r"^(?!\.{1,2}$)[A-Za-z0-9_.-]+$")
# A full commit pin: 40 hex (SHA-1 repos) or 64 hex (SHA-256 repos).
_SHA_PIN_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$", re.IGNORECASE)


class VerifyNetworkError(Exception):
    """Raised when SHA verification can't reach GitHub's API at all
    (blocked socket, DNS failure, timeout, etc.) -- distinct from a
    confirmed 404, which is a real finding, not a network problem."""


def _verify_commit_exists(owner: str, repo_name: str, sha: str, token: Optional[str], _version: str) -> bool:
    """Return False only if GitHub's API returns a confirmed 404 for this
    commit. Raises VerifyNetworkError for anything else that prevents a
    real answer (blocked socket, timeout, DNS failure, non-404 HTTP
    error) -- callers must not treat "couldn't check" as "verified
    clean".

    One HTTP implementation is shared with the impostor-commit check
    (_fetch_commit_presence), so both rules see the same answer for the
    same pin and only one request is ever made per (repo, SHA).
    """
    exists, warning = _fetch_commit_presence(
        owner, repo_name, sha, token, _version)
    if exists is None:
        raise VerifyNetworkError(
            warning or f"could not verify {owner}/{repo_name}@{sha}")
    return exists


# Reasons a lookup returns "unknown" without being a network failure: the
# bounded session simply refused to do more work. Callers that are fail-loud
# (--verify-shas) skip these instead of turning a deliberate bound into an
# error; they are always surfaced as warnings by the CLI.
_CAP_REASON = "lookup cap reached"
_BUDGET_REASON = "time budget exhausted"


class CommitLookup:
    """One bounded, deduplicated GitHub commit-presence session.

    The per-step PW-SHA check and the grouped PW-IMP check share one
    instance when both run, so a pin is queried at most once and the two
    rules cannot disagree about it. Keys are (owner/repo lowercased, SHA
    lowercased): subdirectory actions share their repository's commit and
    owner/repo names are case-insensitive.

    Bounds: at most ``max_lookups`` HTTP requests and an overall
    ``total_budget`` seconds checked before each request (a request already
    in flight can still take its own 10 s timeout, so the worst case is the
    budget plus one request). Refusals are recorded once in ``warnings``.
    """

    def __init__(self, token: Optional[str] = None, version: str = "",
                 max_lookups: int = 25, total_budget: float = 60.0):
        self.token = token
        self.version = version
        self.max_lookups = max(0, max_lookups)
        self.cache: dict[tuple[str, str], tuple[Optional[bool], Optional[str]]] = {}
        self.missing: set[tuple[str, str]] = set()
        self.warnings: list[str] = []
        self.calls = 0
        self._deadline = time.monotonic() + max(0.0, total_budget)

    def _warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def lookup(self, owner: str, repo_name: str,
               sha: str) -> tuple[Optional[bool], Optional[str]]:
        key = (f"{owner}/{repo_name}".lower(), sha.lower())
        if key in self.cache:
            return self.cache[key]
        if self.calls >= self.max_lookups:
            self._warn(f"commit verification limited to {self.max_lookups} "
                       "lookups; remaining pins were not checked")
            return None, _CAP_REASON
        if time.monotonic() >= self._deadline:
            self._warn("commit verification time budget exhausted; "
                       "remaining pins were not checked")
            return None, _BUDGET_REASON
        self.calls += 1
        try:
            result: tuple[Optional[bool], Optional[str]] = (
                _verify_commit_exists(owner, repo_name, sha, self.token,
                                      self.version), None)
        except VerifyNetworkError as e:
            result = (None, str(e))
        self.cache[key] = result
        if result[0] is False:
            self.missing.add(key)
        return result


def verify_pinned_shas(
    repo: Path,
    find_pipeline_files,
    is_sha_pinned,
    make_finding,
    token: Optional[str] = None,
    _version: str = "",
    read_file=None,
    load_yaml=None,
    lookup: Optional[CommitLookup] = None,
    skip_keys: frozenset[tuple[str, str]] = frozenset(),
    max_lookups: int = 25,
) -> list[dict]:
    """
    For each SHA-pinned action, verify the commit exists in that repo via
    GitHub API. Opt-in: pass --verify-shas. Rate limit: 60 req/hr
    unauthenticated, 5000 with --token.

    Lookups are deduplicated and bounded (``max_lookups``, shared with the
    impostor check when ``lookup`` is passed), but a finding is emitted for
    *every* affected step so callers see the full blast radius of a
    compromised or deleted commit. ``skip_keys`` are (repo, SHA) pairs
    already reported by the impostor check, so one pin never produces two
    HIGH findings.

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
    lookup = lookup or CommitLookup(
        token=token, version=_version, max_lookups=max_lookups)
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
                key = (f"{owner}/{repo_name}".lower(), sha.lower())
                if key in skip_keys:
                    continue
                exists, warning = lookup.lookup(owner, repo_name, sha)
                if exists is None:
                    if warning in (_CAP_REASON, _BUDGET_REASON):
                        continue
                    raise VerifyNetworkError(
                        warning or f"could not verify {owner}/{repo_name}@{sha}")
                if not exists:
                    findings.append(make_finding(
                        f"PW-SHA-{len(findings)+1:03d}", "HIGH",
                        "invalid-pin",
                        f"Pinned SHA not found in repo: {ref}",
                        f"Commit {sha[:8]}... does not exist in {owner}/{repo_name}. "
                        "This may be a typo, a SHA from a fork, or a deleted commit.",
                        f"{rel}::{job}::step[{idx}]",
                        f"checked: GET /repos/{owner}/{repo_name}/commits/{sha}",
                    ))
    return findings


class _SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only when they stay on the same HTTPS origin.

    urllib forwards the Authorization header to the redirect target, so a
    redirect to another origin would leak the token. Scheme, host and port
    are all compared (a host-only check would allow https://host:evil-port
    or a downgrade to http). Anything else is refused (surfaced as the
    redirect's HTTP error, which the caller treats as an unusable answer).
    """

    @staticmethod
    def _origin(parts: urllib.parse.SplitResult):
        try:
            port = parts.port
        except ValueError:
            return None
        if port is None:
            port = {"https": 443, "http": 80}.get(parts.scheme)
        return parts.scheme, parts.hostname, port

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        new_origin = self._origin(new)
        if (new.scheme != "https" or new_origin is None
                or new_origin != self._origin(old)):
            raise urllib.error.HTTPError(
                req.full_url, code,
                f"refusing redirect from {self._origin(old)} "
                f"to {new_origin}",
                headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SameHostRedirectHandler)


def _open_request(req: urllib.request.Request, timeout: float):
    """One indirection so tests can observe/deny the actual request."""
    return _OPENER.open(req, timeout=timeout)


def _short_text(text: str, limit: int = 120) -> str:
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _fetch_commit_presence(owner: str, repo_name: str, sha: str,
                           token: Optional[str],
                           _version: str) -> tuple[Optional[bool], Optional[str]]:
    """(exists, warning) for one commit/repository pair.

    ``exists`` is True only on HTTP 200, False only on a confirmed 404 (the
    real "impostor commit" answer), and None for anything else -- 403/429/
    5xx, any other status (a 2xx that is not 200 is not a confirmed answer),
    a refused redirect or a network failure -- in which case ``warning``
    says why. This check is additive: it never raises for an API or network
    problem, and the token is only ever placed in the request header, never
    in a returned message.
    """
    if not (_REPO_PART_RE.fullmatch(owner or "")
            and _REPO_PART_RE.fullmatch(repo_name or "")):
        return None, "invalid GitHub repository name"
    if not _SHA_PIN_RE.fullmatch(sha or ""):
        return None, "not a full commit SHA"
    url = (f"https://api.github.com/repos/{quote(owner, safe='')}"
           f"/{quote(repo_name, safe='')}/commits/{sha}")
    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": f"pipewatch/{_version}",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        req = urllib.request.Request(url, headers=headers)
        with _open_request(req, 10) as resp:
            status = resp.status
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False, None
        return None, f"GitHub API returned HTTP {e.code}"
    except Exception as e:  # noqa: BLE001 -- additive check, never a crash
        return None, f"network error ({type(e).__name__})"
    if status == 200:
        return True, None
    if status == 404:
        return False, None
    return None, f"unexpected HTTP {status}"


def verify_impostor_commits(
    refs,
    make_finding,
    token: Optional[str] = None,
    _version: str = "",
    max_lookups: int = 25,
    lookup: Optional[CommitLookup] = None,
) -> tuple[list[dict], list[str]]:
    """Check that each SHA-pinned GitHub action's commit exists in its repo.

    Opt-in network tier: the caller only invokes this with ``--token`` or
    ``--verify-shas``. For every unique ``owner/repo`` + SHA pair (refs are
    ActionRef-shaped: ``path``, ``job``, ``step_index``, ``uses_ref``,
    ``action``), it asks ``GET /repos/{owner}/{repo}/commits/{sha}``. A 404
    means the pin does not belong to that repository -- an impostor/confused
    commit, emitted as ``PW-IMP-*`` HIGH (one finding per SHA, all affected
    refs grouped). 403/429/5xx, other statuses and network failures become
    warnings, never a crash.

    ``lookup`` is the shared bounded session: when verify_pinned_shas runs
    with the same instance, a pin is queried once and keys already reported
    here are skipped there, so one problem never yields two HIGH findings.
    A standalone call creates its own lookup and folds its cap/budget
    warnings into the returned warnings; a shared call leaves them in
    ``lookup.warnings`` for the caller to merge.
    """
    own_lookup = lookup is None
    lookup = lookup or CommitLookup(
        token=token, version=_version, max_lookups=max_lookups)
    lookups: dict[tuple[str, str], list] = {}
    for ref in refs:
        uses = getattr(ref, "uses_ref", "")
        action = getattr(ref, "action", "")
        if not isinstance(uses, str) or not isinstance(action, str):
            continue
        pin = uses.rpartition("@")[2].strip() if "@" in uses else ""
        if not _SHA_PIN_RE.fullmatch(pin):
            continue
        parts = action.split("/")
        if len(parts) < 2:
            continue
        key = (f"{parts[0]}/{parts[1]}".lower(), pin.lower())
        lookups.setdefault(key, []).append(ref)

    warnings: list[str] = []
    missing: dict[str, list[tuple[str, list]]] = {}
    for repo_id, sha in sorted(lookups):
        owner, repo_name = repo_id.split("/", 1)
        exists, warning = lookup.lookup(owner, repo_name, sha)
        if exists is None:
            if warning in (_CAP_REASON, _BUDGET_REASON):
                continue
            warnings.append(
                f"impostor-commit check skipped for {_short_text(repo_id)}"
                f"@{sha[:12]}: {warning}")
            continue
        if not exists:
            missing.setdefault(sha, []).append((repo_id, lookups[(repo_id, sha)]))

    findings: list[dict] = []
    for i, sha in enumerate(sorted(missing), 1):
        entries = missing[sha]
        first = entries[0][1][0]
        repos_text = ", ".join(sorted(_short_text(rid) for rid, _ in entries))
        unique_refs = sorted({getattr(r, "uses_ref", "")
                             for _, refs in entries for r in refs})
        refs_text = ", ".join(_short_text(r) for r in unique_refs[:10])
        if len(unique_refs) > 10:
            refs_text += " …"
        step_count = sum(len(refs) for _, refs in entries)
        step_index = getattr(first, "step_index", 0)
        location = (f"{getattr(first, 'path', '')}::{getattr(first, 'job', '')}::"
                    + ("reusable-workflow" if step_index < 0
                       else f"step[{step_index}]"))
        # One readable, individually-valid URL per repository -- a grouped
        # "GET /repos/a/x, b/y/commits/..." would not be a URL at all.
        checked = "; ".join(
            f"GET /repos/{_short_text(rid)}/commits/{sha}" for rid, _ in entries)
        findings.append(make_finding(
            f"PW-IMP-{i:03d}", "HIGH", "invalid-pin",
            f"Impostor commit: {repos_text}@{sha[:12]}…",
            f"GitHub's API returns 404 for commit {sha[:12]}… in "
            f"{repos_text}: the pinned SHA does not exist in that "
            "repository. A pin copied from a different action (or a "
            "deleted/rewritten commit) cannot resolve to the code the "
            "workflow claims to run -- replace it with a commit from the "
            "intended repository.",
            location,
            f"checked: {checked}; refs={refs_text}; instances={step_count}",
        ))
    if own_lookup:
        warnings = lookup.warnings + warnings
    return findings, warnings


def _fetch_repo_archived(owner: str, repo_name: str, token: Optional[str],
                         _version: str) -> Optional[bool]:
    """The repository's `archived` flag, or None on a confirmed 404.

    Same contract as _verify_commit_exists: only a real answer (or a confirmed
    "does not exist") is returned; anything that prevents an answer raises
    VerifyNetworkError so the caller can record a warning instead of assuming
    the repository is maintained. owner/repo_name are validated before they
    are interpolated into the API URL (and quoted anyway).
    """
    if not (_REPO_PART_RE.fullmatch(owner) and _REPO_PART_RE.fullmatch(repo_name)):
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
        if not (_REPO_PART_RE.fullmatch(owner) and _REPO_PART_RE.fullmatch(repo_name)):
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