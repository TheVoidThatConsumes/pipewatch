# pipewatch

**Integrity monitoring and static analysis for software supply chains.**

CI/CD pipelines are high-value targets, given that they run with elevated permissions, pull from external registries, and execute arbitrary code on every commit. A single injected step, mutable action pin or misconfigured trigger is enough to exfiltrate secrets or pivot into production infrastructure, and the attack surface is almost always left unmonitored.

`pipewatch` audits GitHub Actions workflows, GitLab CI, and Jenkinsfiles for these risks. It combines commit-anchored baseline diffing, per-step SHA-256 fingerprinting, static misconfiguration analysis, and runner environment tracking into a single CLI tool. All commands exit non-zero on findings and emit structured JSON suitable as a pipeline gate, a pre-merge check, or a periodic audit job.

---

## What It Detects

| Check | What it catches |
|---|---|
| **Baseline diff** | Pipeline files modified, added, or deleted since a known-good commit |
| **Step fingerprinting** | Individual steps injected, removed, or silently modified between commits |
| **pull_request_target misuse** | Workflows that check out and execute PR head code with base-branch write permissions -- the pattern behind numerous CI poisoning attacks |
| **Script injection** | run: blocks and env: blocks that route user-controlled context values into shell commands -- both direct interpolation and the indirect env: VAR -> $VAR pattern are detected |
| **Shell hygiene** | run: blocks that pipe a download into an interpreter (`curl ... \| bash`), `eval` a variable or command substitution, expand a variable unquoted inside a destructive command (`rm -rf $DIR`), invoke `sudo`, or `cd` into an in-run-tainted directory. The optional `--shellcheck` backend adds shellcheck's error-level findings |
| **Workflow command file injection** | run: blocks that write attacker-influenced values into `$GITHUB_ENV` / `$GITHUB_OUTPUT` / `$GITHUB_PATH` -- direct `${{ }}` interpolation, shell variables carrying one, outputs consumed by privileged work -- plus the removed `::set-env::` / `::set-output::` commands |
| **Unsound conditions** | `if:` conditions that gate privileged work on substring tests (`contains`/`startsWith`/`endsWith`) of attacker-controlled context, ternary-style `cond && a || b` precedence bugs, `always()`/`!cancelled()` on steps that use secrets or upload artifacts, and `==` comparisons of untrusted values used as a privilege gate |
| **Permission misconfiguration** | Missing permissions: blocks and write-all or write-scoped permissions |
| **Secret exposure** | `secrets: inherit` (worst for a non-local reusable workflow), secrets in workflow/job-level env, secrets handed to third-party actions, and `fromJSON`/direct secret interpolation into `run:` blocks (unredacted multi-value expansion) |
| **Mutable action pins** | uses: references not locked to a full commit SHA -- tags like v3 can be silently overwritten by a supply-chain attacker |
| **Action reputation** | Typosquatted/lookalike action names, known-vulnerable action versions and archived actions, from bundled offline datasets (an optional `--token` check adds GitHub's live `archived` flag) |
| **Invalid pinned SHAs** | Pinned SHAs that do not exist in the upstream action repo (typos, deleted commits, fork SHAs) |
| **Impostor commits / ref confusion** | One commit SHA pinned for two different repositories (offline), or -- with `--token`/`--verify-shas` -- a SHA-pinned action whose commit does not exist in the repository it claims to come from (GitHub API 404) |
| **Unsafe workflow_run chains** | Write-permissioned workflows triggered indirectly by external pull requests or issues, creating a privilege escalation path |
| **Self-hosted runners** | Non-ephemeral runners that persist state between runs and are not managed by GitHub |
| **Checkout credential leakage** | `actions/checkout` leaves its token in the workspace git config (v5 and earlier) or `$RUNNER_TEMP` (v6+); a later `actions/upload-artifact` or `actions/cache` save in the same job that reaches that directory can package it into the artifact or cache. For the workspace case, upload-artifact must include hidden files or name `.git` |
| **Cache poisoning** | A cache written by a workflow on an untrusted trigger (`pull_request_target`, `workflow_run`, `issue_comment`, `issues`, `discussion`, `discussion_comment`) and restored by a privileged workflow (release/publish/deploy job, environment-gated deploy, or a trusted branch with write permissions) under the same key, a key prefix, or an overlapping restore-key |
| **Runner environment drift** | Env var and tool version changes between CI runs that could indicate a compromised or modified runner |

Findings are severity-ranked (CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO) and always include a location, description, and evidence field.

---

## Installation

Requires Python 3.10+. `pyyaml` is the only external dependency.

**Via pip (recommended):**

```
pip install pipewatch-cli
```

The PyPI distribution is named `pipewatch-cli`; it installs the `pipewatch`
module and the `pipewatch` command. (The name differs from the command because
the plain `pipewatch` name on PyPI was not available.)

**Directly from GitHub (no clone required):**

```
pip install git+https://github.com/TheVoidThatConsumes/pipewatch.git
```

**Copy into your project** -- download `pipewatch.py` (and the `pipewatch_data/` directory next to it) and drop them anywhere in the repo you want to monitor. The bundled JSON datasets power the action-reputation checks; without them those checks report a coverage gap. `--verify-shas` additionally needs its sibling module `pipewatch_verify.py` in the same directory. Install `pyyaml` manually:

```
pip install pyyaml
```

Then run it as `py pipewatch.py <command>` instead of `pipewatch <command>`.

---

## Quick Start

```
# Record the current HEAD as known-good
pipewatch baseline

# Scan for changes and misconfigurations
pipewatch scan

# Full audit in one pass (scan + pin-audit + static)
pipewatch audit --verify-shas
```

---

## Commands

### `baseline`

Records the current (or a specified) commit as the integrity reference point. Set `PIPEWATCH_HMAC_KEY` to store a signed baseline. If the file is modified to suppress future findings, the HMAC check will fail and the tool will refuse to proceed.

For the stronger, primary integrity signal, create a detached Ed25519 signature with `pipewatch sign .pipewatch_baseline` and commit `.pipewatch_baseline.sig` next to the baseline. When an allowed-signers anchor is configured (`.github/allowed_signers` by default), a present signature must verify or the baseline is refused; a missing one is a warning unless `--require-signature` is used.

An intentional pipeline edit (including a Dependabot bump of a pinned action SHA) always shows as step-fingerprint drift until the baseline is regenerated after merge: the drift findings on the PR are the gate working. Merge deliberately, then re-run `pipewatch baseline` with the key and commit the refreshed baseline as its own follow-up commit. Saving a new baseline removes any stale `.sig` (it can never match the new bytes) and says so; re-sign afterwards.

```
pipewatch baseline [--repo PATH] [--commit SHA]
```

---

### `sign`

Creates a detached OpenSSH Ed25519 signature (`FILE.sig`, namespace `file`) for a file, normally `.pipewatch_baseline`. The key is only ever passed to `ssh-keygen` by path -- pipewatch never reads, echoes or logs key material.

```
pipewatch sign .pipewatch_baseline [--key PATH]
```

`--key` defaults to `PIPEWATCH_SIGNING_KEY`, then `~/.ssh/id_ed25519`. Verification needs `ssh-keygen` (OpenSSH) on `PATH`; it is the only crypto backend and adds no Python dependency.

---

### `scan`

Diffs pipeline files and per-step fingerprints against the baseline commit. Detects both file-level changes (unified diff) and step-level tampering, a step whose `uses`, `run`, `with`, `env`, or `shell` fields change gets flagged even if the surrounding file diff looks normal.

```
pipewatch scan [--repo PATH] [--baseline SHA] [--allowed-signers PATH] [--signer-identity PRINCIPAL] [--require-signature] [--verbose] [--json]
```

Covers GitHub Actions, GitLab CI, and Jenkinsfile stages.

---

### `static`

Static analysis with no baseline required. Audits all GitHub Actions workflow files in `.github/workflows/` for structural misconfigurations.

```
pipewatch static [--repo PATH] [--shellcheck] [--verbose] [--json]
```

Checks: `pull_request_target` misuse, script injection, workflow command file injection (`$GITHUB_ENV`/`$GITHUB_OUTPUT`/`$GITHUB_PATH` writes, deprecated `::set-env::`/`::set-output::`), missing or overpermissioned `permissions:` blocks, secret exposure (`secrets: inherit`, overprovisioned secret `env:`, unredacted `fromJSON`/direct secrets in `run:`), unsound `if:` conditions, self-hosted runners, unsafe `workflow_run` trigger chains, checkout credentials exposed to artifact uploads or cache saves, cache poisoning across workflows, and shell hygiene.

`--shellcheck` (or `PIPEWATCH_SHELLCHECK=1`) additionally runs the external `shellcheck` backend over each `run:` block when the binary is installed. It is never on by default; a missing binary, a timeout, or unparseable backend output becomes a report warning, not a crash or a silent clean result.

---

### `pin-audit`

Flags `uses:` references not pinned to a full 40- or 64-character commit SHA. With `--verify-shas`, it makes live GitHub API calls to confirm each pinned SHA actually exists in its upstream repository.

The same pass runs the action-reputation checks (`PW-ACT-*`), all offline by default:

- **Typosquatting/lookalikes** -- `owner/repo` is compared against a curated list of popular actions with a bounded edit distance, so `actons/checkout`, `action/checkout` or `actions/checkoutt` are reported against their intended target.
- **Known-vulnerable versions** -- a bundled advisory dataset keyed by action and vulnerable version range (plus compromised tags/SHAs). `v45` is treated as the whole 45.x series, so a partial ref that intersects a vulnerable range is flagged; a SHA pin is only matched when it is a listed malicious commit, because its version cannot be resolved offline.
- **Archived actions** -- a bundled archived-repository list. With `--token`, a bounded GitHub API lookup (`GET /repos/{owner}/{repo}`) also checks the live `archived` flag; API errors become report warnings, never a crash.

A ref already reported by a `PW-ACT-*` finding is not repeated as a generic `PW-PIN-*` mutable-pin finding -- the pin state is folded into the ACT finding's evidence. Dataset freshness is checked against each file's `checked` date; stale data produces a `warnings` entry in the report (and a coverage-gap finding if a dataset is missing or unusable).

The same pass runs the ref-confusion checks. Offline (`PW-CONF-*`), only the provable case is flagged: one commit SHA pinned for two different repository identities anywhere in the repo. A commit belongs to one repository history, so at least one pin is confused or impersonating another action (a fork sharing the commit object is the benign explanation -- verify the owner). Subdirectories and case variants of one repository, different SHAs for one action, and tag aliases like `@v4` vs `@v4.2.2` are not flagged; the same-file variant (one file pinning the SHA for two different actions) is reported inside the same finding rather than as a second one. With `--token` or `--verify-shas`, each SHA-pinned GitHub action is checked with `GET /repos/{owner}/{repo}/commits/{sha}` (`PW-IMP-*`): a 404 means the commit does not exist in that repository (impostor commit, HIGH), while 403/429/5xx and network failures become report warnings. When `--verify-shas` also runs, both checks share one bounded lookup session: a pin is queried once and reported once (`PW-IMP` owns the 404, `PW-SHA` skips it). Lookups are deduplicated and capped at 25 per run, time out after 10 seconds per request under a 60-second overall budget, only follow redirects to the same HTTPS origin, and the token never appears in the output.

```
pipewatch pin-audit [--repo PATH] [--verify-shas] [--token TOKEN] [--verbose] [--json]
```

Rate limit: 60 requests/hr unauthenticated, 5000/hr with `--token` or `GITHUB_TOKEN`. API calls are deduplicated -- the same `owner/repo@sha` is only verified once -- and the network checks share a 25-lookup cap per run. Findings are **not** deduplicated across steps: if the same invalid SHA appears across multiple files or jobs, each affected step produces its own finding so the full scope of a compromised action is visible (ref-confusion findings instead group all instances of one SHA into a single finding).

---

### `snapshot`

Captures the runner environment (environment variables and tool versions) to a JSON file for later comparison.

```
pipewatch snapshot [--output FILE]
```

Tracked tools: `python3`, `python`, `node`, `npm`, `pip`, `pip3`, `git`, `curl`, `wget`, `docker`, `kubectl`, `terraform`, `aws`, `gcloud`, `az`. Volatile per-run variables (`GITHUB_RUN_ID`, `RUNNER_TEMP`, etc.) are excluded to prevent noise on every comparison.

**Credential handling:** env values are never written verbatim unless the variable name is a structural allowlist entry (`PATH`, `LANG`, `SHELL`, ...). Every other value is stored as a salted fingerprint: the salt is derived from `PIPEWATCH_HMAC_KEY` when set, otherwise a random salt is persisted inside the snapshot and reused on later runs. Rotating a secret changes its fingerprint and is reported as runner drift, while the value itself is never written. URLs have their userinfo stripped before fingerprinting (`postgres://user:pass@host` → `postgres://***@host`) -- the one case that cannot be both safe and drift-visible: a password-only change inside a URL is deliberately not reported. Snapshots are written with mode 0600. Fingerprints are change detectors, not a secret vault: with a public salt a low-entropy secret could still be guessed offline.

Add the snapshot file to `.gitignore` to prevent it from being accidentally committed:

```
.pipewatch_env_snapshot.json
```

---

### `env-diff`

Diffs two runner environment snapshots. Detects new, removed, or changed environment variables and tool versions (useful for identifying runner poisoning or unexpected environment mutations between runs). If `--current-snapshot` is omitted, it captures the live environment.

```
pipewatch env-diff BASELINE_SNAPSHOT [--current-snapshot FILE] [--repo PATH] [--verbose] [--json]
```

---

### `audit`

Full audit in one pass: `scan` + `pin-audit` + `static`. Exits non-zero if any findings exist.

```
pipewatch audit [--repo PATH] [--baseline SHA] [--verify-shas] [--token TOKEN] [--shellcheck] [--allowed-signers PATH] [--signer-identity PRINCIPAL] [--require-signature] [--verbose] [--json]
```

---

### `init-runner`

Prints a ready-to-paste GitHub Actions step block that adds runner environment monitoring to any existing job.

```
pipewatch init-runner [--snapshot-path PATH]
```

---

## Finding IDs

| Prefix | Category | Default Severity |
|---|---|---|
| `PW-DIFF-NNN` | Pipeline file added / modified / deleted | HIGH / MEDIUM |
| `PW-STEP-NNN` | Step fingerprint changed / injected / removed | HIGH / MEDIUM |
| `PW-PRT-NNN` | pull_request_target misuse | HIGH |
| `PW-INJ-NNN` | Script injection risk | HIGH |
| `PW-PERM-NNN` | Permission misconfiguration | HIGH / MEDIUM |
| `PW-CHAIN-NNN` | Unsafe workflow_run chain | HIGH |
| `PW-PIN-NNN` | Unpinned action reference | MEDIUM |
| `PW-SHA-NNN` | Pinned SHA not found in upstream repo | HIGH |
| `PW-CONF-NNN` | Same commit SHA pinned for different repositories (offline ref confusion) | HIGH |
| `PW-IMP-NNN` | SHA-pinned commit not found in its repository (opt-in network) | HIGH |
| `PW-ACT-NNN` | Action reputation: lookalike name / known-vulnerable version / archived | HIGH / MEDIUM |
| `PW-DATA-NNN` | Bundled action dataset unavailable -- checks did not run (`non_scored` coverage gap) | INFO |
| `PW-RUNNER-NNN` | Self-hosted runner | INFO |
| `PW-ART-NNN` | Checkout credentials exposed to artifact upload / cache save | HIGH |
| `PW-CACHE-NNN` | Cache written on an untrusted trigger and restored by a privileged workflow | HIGH |
| `PW-SEC-NNN` | Secret exposure: `secrets: inherit`, overprovisioned secret env, unredacted `fromJSON`/direct secret in `run:` | HIGH / MEDIUM |
| `PW-COND-NNN` | Unsound condition gating privileged work (substring check, ternary, `always()`, untrusted `==`) | HIGH / MEDIUM |
| `PW-WCMD-NNN` | Workflow command file injection (`$GITHUB_ENV`/`$GITHUB_OUTPUT`/`$GITHUB_PATH`) or deprecated `::set-env::`/`::set-output::` | HIGH / MEDIUM / LOW |
| `PW-SH-NNN` | Shell hygiene in `run:` blocks: remote-code pipe, `eval`, unquoted destructive expansion, `sudo`, `cd` injection, optional shellcheck | HIGH / MEDIUM / LOW |
| `PW-ENV-NNN` | Runner environment drift | MEDIUM / LOW |
| `PW-GAP-001` | No baseline configured -- nothing was compared (`non_scored` coverage gap) | INFO |

---

## JSON Output

All commands accept `--json`:

```
{
  "schema_version": "1.0",
  "tool": "pipewatch",
  "version": "0.9.0",
  "timestamp": "2025-01-01T00:00:00+00:00",
  "repo": "/path/to/repo",
  "baseline_commit": "abc123...",
  "findings": [
    {
      "id": "PW-INJ-001",
      "severity": "HIGH",
      "category": "script-injection",
      "title": "Script injection risk: .github/workflows/ci.yml::build::step[2]",
      "description": "A run: block interpolates a user-controlled context value...",
      "location": ".github/workflows/ci.yml::build::step[2]",
      "evidence": "dangerous expressions found: ['github.event.pull_request.title']"
    }
  ],
  "summary": { "total": 1, "CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0 }
}
```

Gate on exit code, or filter with `jq`:

```
# fail the build on any HIGH or CRITICAL finding
pipewatch audit --json | jq -e '.summary.HIGH == 0 and .summary.CRITICAL == 0'

# list all finding titles
pipewatch audit --json | jq -r '.findings[].title'
```

---

## Tamper-Evident Baselines

### Ed25519 detached signatures (primary)

The baseline can be signed with an Ed25519 key and verified against an allowed-signers file:

```
pipewatch sign .pipewatch_baseline --key ~/.ssh/id_ed25519
pipewatch audit --allowed-signers .github/allowed_signers --require-signature --json .
```

- The signature is `.pipewatch_baseline.sig` (OpenSSH format, namespace `file`), verified with `ssh-keygen -Y verify`.
- The anchor is `--allowed-signers PATH`, then `PIPEWATCH_ALLOWED_SIGNERS`, then `.github/allowed_signers` when that file exists. The identity is `--signer-identity`, defaulting to the first principal in the anchor.
- Fail closed: a present signature with no anchor, an unreadable/non-regular signature path (broken symlink, directory, FIFO), a wrong identity or namespace, an oversized file, or a missing `ssh-keygen` all exit 2. A signature that does not verify also exits 2.
- No signature with an anchor configured is a warning; `--require-signature` turns it into a refusal. No signature and no anchor keeps the old behavior.
- The baseline and signature are each read once, bounded (64 KiB baseline, 16 KiB signature), through `lstat` + `O_NOFOLLOW` + `fstat` checks. The exact bytes that were verified are the bytes parsed -- no second read, so no TOCTOU window.
- `ssh-keygen` is the backend; there is no extra Python dependency.

### HMAC-signed baselines (legacy, still supported)

Set `PIPEWATCH_HMAC_KEY` before running `baseline`. The baseline is stored as a signed JSON object:

```
{
  "hmac_version": 2,
  "commit": "abc123...",
  "timestamp": "2025-01-01T00:00:00+00:00",
  "hmac": "<HMAC-SHA256 of the canonical baseline document minus hmac>"
}
```

HMAC v2 authenticates the **whole baseline document** — commit, timestamp, version and any field added later are canonicalized and signed together, so no covered field can be added, removed or altered without failing verification. This protects against two distinct attacks:

- **Tampering** -- an attacker who modifies any field cannot produce a valid HMAC without the key.
- **Format downgrade** -- if `PIPEWATCH_HMAC_KEY` is set and the baseline file is plain text, the tool refuses to proceed.

Legacy v1 baselines (HMAC over commit+timestamp only) are still verified but print a deprecation warning; re-sign with `pipewatch baseline` to upgrade. On `scan` or `audit`, the HMAC is verified, and the baseline commit is then resolved to a full SHA and required to be an **ancestor of HEAD** before any git command runs. A baseline replayed from an unrelated history, or one pointing at a commit HEAD does not descend from, fails loudly. Replay of an *older ancestor* is not distinguishable without trusted external state, and the baseline is rejected if it is not a hexadecimal commit SHA at all, so its content can never be interpreted as a git option.

If you set `PIPEWATCH_HMAC_KEY` for the first time on a repo that already has an unsigned baseline, re-run `pipewatch baseline` to generate a signed one before your next scan.

Store the key in a CI secret, scoped to the step that runs the audit.

When an Ed25519 signature verifies, the HMAC becomes advisory: a legacy HMAC that cannot be checked (no key) only warns, but a present HMAC that is wrong while `PIPEWATCH_HMAC_KEY` is set still fails closed. Without a verified signature, HMAC handling is exactly as before.

---

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` (default `info`: any finding fails). |
| 1 | Findings at or above `--fail-on`. With `--json` a complete envelope is on stdout. |
| 2 | Tool error (bad baseline, HMAC/Ed25519 signature or ancestry failure, unreadable input, missing `ssh-keygen` when verification is needed, network failure for `--verify-shas`). No findings envelope. |

`--fail-on {none,info,low,medium,high,critical}` is available on `scan`, `audit`, `pin-audit`, `static` and `env-diff`; `--fail-on high` makes the command exit 0 when only MEDIUM findings exist, while errors still exit 2.

---

## Pipeline Integration

```
- name: pipewatch audit
  env:
    GITHUB_TOKEN: (your GITHUB_TOKEN secret)
    PIPEWATCH_HMAC_KEY: (your PIPEWATCH_HMAC_KEY secret)
  run: |
    pipewatch audit --verify-shas --json | tee pw-report.json
    jq -e '.summary.HIGH == 0 and .summary.CRITICAL == 0' pw-report.json
```

Use `init-runner` to add runner environment monitoring alongside the audit step.

For a signed baseline, add `--allowed-signers .github/allowed_signers --require-signature` to the audit command and commit `.pipewatch_baseline.sig` next to the baseline. The anchor is public key material; the signing key stays with its holder.

---

## Design Decisions

**HMAC-signed baselines** -- tamper-evident storage for the known-good commit reference. The HMAC covers both the commit SHA and the timestamp, so an attacker who can write to the repo cannot forge a modified commit or downgrade a signed baseline to plain text while `PIPEWATCH_HMAC_KEY` is set. At use time the baseline must resolve to a real commit that is an ancestor of HEAD; a baseline from an unrelated history is rejected. Older-ancestor replay is out of scope without external monotonic state.

**Ed25519 is the primary baseline signature** -- the symmetric HMAC can be recomputed by anyone who holds the key, so a detached OpenSSH signature (`.pipewatch_baseline.sig`, namespace `file`) verified against a public allowed-signers anchor is the stronger evidence and the private key never needs to exist in CI. The exact bytes that were signature-verified are the bytes parsed (one bounded read), so there is no window to swap the file between check and use; the signature path itself is refused unless it is a regular file reached without following a symlink. Fail-closed rules: a signature without an anchor, a bad signature, a wrong identity/namespace, or a missing `ssh-keygen` refuses; an anchor without a signature warns unless `--require-signature`. A verified Ed25519 signature makes the legacy HMAC advisory, except that a present HMAC that is wrong while the key is set still fails closed. `ssh-keygen` is the backend, so no Python crypto dependency is added.

**Volatile variable exclusion** -- `snapshot` strips run-specific GitHub variables so that `env-diff` does not generate noise on every comparison. Only structurally stable variables that could indicate environment manipulation are tracked. Non-structural values are salted fingerprints (salt from `PIPEWATCH_HMAC_KEY` or persisted in the snapshot), so a rotated secret still shows up as drift, and the file is 0600 -- secrets are not written in clear text to the snapshot file or the Actions cache.

**Fail-loud SHA verification** -- `--verify-shas` raises a hard error when GitHub's API cannot be reached, instead of reporting a clean scan. A network outage must never look like "all pins valid".

**Offline-first action intelligence** -- typosquat, advisory and archived checks read bundled JSON datasets (`pipewatch_data/`) by default, so the registered `gossamer audit` path stays fully offline. Each dataset carries its own `checked` date and max age; stale data is a warning, never a silent clean result, and an unusable dataset is a non-scored coverage gap. The only network use is the optional `--token` archived lookup, which is bounded (25 repositories), deduplicated, and turns every API failure into a warning rather than a crash. See `DECISIONS.md` (PW-I2) for provenance and the update procedure.

**Cache trust boundaries** -- GitHub scopes a cache written by a fork PR to that PR's merge ref, so a `pull_request` run cannot poison the base branch's cache; `pull_request_target`, `workflow_run`, `issue_comment` and similar base-context triggers can, and their entries are visible to release and deploy workflows. pipewatch pairs those writes with reads in privileged workflows and reports the shared key or restore-key prefix. An explicit `cache-mode: read`/`none` at job or workflow level suppresses the write; an absent or unresolved `cache-mode` is treated conservatively as writable, because pipewatch cannot see repository cache settings. Equal keys are only paired when their static path sets can share a cache version. Dynamic `${{ ... }}` key parts are compared as exact text only -- pipewatch never guesses what an expression evaluates to. See `DECISIONS.md` (PW-I4).

**Secret exposure is proven, not guessed** -- the `PW-SEC-*` family only reports cases that can be decided from the workflow text: `secrets: inherit` (HIGH when the callee is not a local workflow, MEDIUM for `./.github/workflows/...`), secret reads in workflow/job-level `env:` (exported to every step in scope), secret `env:` handed to a third-party action, and `fromJSON(secrets.*)` / `fromJSON(needs.*.outputs.*)` reaching a `run:` block directly or through an env var the shell expands. A direct `${{ secrets.X }}` in `run:` is the stronger case. "Passes many secrets to a step that may not need them" is not provable statically and is deliberately not reported. A secret vector already reported as an injection vector in the same expression is not reported twice; a distinct vector in the same step still is. See `DECISIONS.md` (PW-I5).

**Conditions are not a security boundary** -- an `if:` that decides whether privileged work runs is only as strong as its weakest test. The `PW-COND-*` family reports substring/prefix/suffix tests (`contains`/`startsWith`/`endsWith`) over attacker-controlled context (`github.event.*`, `github.head_ref`, `github.ref_name`, `inputs.*`) because `contains(head_ref, 'release')` also matches `release-evil` (HIGH when it gates a deploy/publish/release-like step, a step using secrets, or a job with write permissions or an environment; MEDIUM otherwise); `cond && a || b` ternary precedence bugs (the `||` fallback wins when the middle operand is falsy); after-failure conditions (`always()`, `!cancelled()`, `cancelled() == false`, `if: true`, ...) on steps that use secrets or upload artifacts (they run after failures with potentially untrusted state); and `==` comparisons of untrusted values used as a privilege gate (MEDIUM; environment-gated jobs are exempt because the environment's protection rules are the real gate). One finding is emitted per condition with every rule merged, and `PW-09`/`PW-I5` keep ownership of their `run:`/`env:` sinks -- a step can carry one finding from each family, but no vector is counted twice. The category is the registered `script-injection` slug: the untrusted value reaches executable logic (the runner evaluates the condition), the same trust failure as a shell sink. See `DECISIONS.md` (PW-I6).

**Command files are a privilege boundary** -- a `run:` step that writes to `$GITHUB_ENV`, `$GITHUB_OUTPUT` or `$GITHUB_PATH` is handing data to every later step, so the written value matters more than the shell that wrote it. The `PW-WCMD-*` family reports one finding per (step, target) with every reason merged: a directly interpolated attacker-controlled context (HIGH for env/path), a shell variable carrying one (MEDIUM -- a newline still injects a whole extra variable; the safe form is a heredoc with a random delimiter), and an `$GITHUB_OUTPUT` value consumed by deploy/publish/release-like, environment-gated or write-permissioned work (HIGH; MEDIUM when no privileged consumer is proven). `$GITHUB_STEP_SUMMARY` is not a target -- it is display-only -- and the removed `::set-env::`/`::set-output::` commands are still reported (MEDIUM/LOW). The family uses the registered `script-injection` slug and coexists with `PW-INJ`/`PW-SEC`/`PW-COND` (each owns a distinct sink) but never repeats a reason inside itself. See `DECISIONS.md` (PW-I7).

**Shell constructs are code too** -- a `run:` block can be dangerous without any `${{ }}` interpolation: piping a download into an interpreter executes whatever the server returns, `eval` re-parses variable or substituted content as code, an unquoted expansion in `rm -rf $DIR` splits and globs attacker-shaped words, and `sudo` on a runner is a privilege surface. The `PW-SH-*` family reports one merged finding per step (pipe HIGH, eval MEDIUM/HIGH, unquoted destructive expansion MEDIUM, sudo LOW, `cd` into an in-run-tainted directory HIGH). Its `cd` vector is deduplicated against `PW-09`: the exact expression or tainted env var already reported as interpolation is not repeated, while in-run taint (`DIR="${{ ... }}"; cd "$DIR"`) is invisible to PW-09 and stays. The optional `--shellcheck` backend (never on by default) maps shellcheck's error-level rows to MEDIUM; a missing binary, timeout or bad output is a report warning, never a crash or a silent clean result. See `DECISIONS.md` (PW-I8).

**Stdlib-first** -- `pyyaml` is the only dependency. The tool audits supply-chain risk and its own footprint is minimal by design.

---

## Platform Support

| Platform | Coverage |
|---|---|
| GitHub Actions (.github/workflows/*.yml) | Full -- file diff, step fingerprinting, static analysis, pin audit. Step evidence includes uses, run first line, or step name. |
| GitLab CI (.gitlab-ci.yml) | File diff + before_script / script / after_script fingerprinting. Step evidence shows the first command in the changed block. |
| Jenkins (Jenkinsfile) | File diff + best-effort stage / sh / bat fingerprinting (regex-based, not a Groovy parser). Step evidence shows the first sh/bat command where extractable; falls back to stage name. |

---

## Releasing

The version is duplicated in `pipewatch.py` (`__version__`) and `pyproject.toml` (`version`); a test enforces that they match.

1. Bump both, run `pytest`.
2. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z` -- the release workflow tests and builds the tagged tree and checks the wheel version matches the tag.
3. Publish manually (needs credentials the CI deliberately does not hold): `python -m build` then `twine upload dist/*` and `gh release create vX.Y.Z dist/* --generate-notes`.

---

## License

Copyright (c) 2026 David Obi. Licensed under [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). See [LICENSE](LICENSE).
