# pipewatch — DECISIONS.md

Seeded from the gossamer-suite integration audit (Aug 2026), same process
as tokenwatch's. No prior `DECISIONS.md` existed for pipewatch before this
— this is the first version. As of this entry, only Section 0 (inventory)
and a narrow slice of Section 2 (CLI contract) have been run against real
execution; this file will grow as the rest of the checklist gets worked
through, same as tokenwatch's did incrementally rather than in one pass.

## Inventory (Section 0)

- No prior `DECISIONS.md`, no test suite in the repo at clone time.
- Packaging is present and plausible: `pyproject.toml`, `LICENSE`,
  `README.md`. `license = "CC-BY-4.0"` in `pyproject.toml` — flagged for
  the license-audit step, since the suite standard split (per tokenwatch's
  own relicense) is Apache 2.0 *code* / CC BY 4.0 *docs*, and pipewatch's
  code itself (`pipewatch.py`) carrying a docs license is worth confirming
  is deliberate rather than copy-paste from the README's licensing, not
  yet resolved either way.
- `pip install -e .` succeeds cleanly; console script `pipewatch` resolves
  on PATH, matching `registry.py`'s `ToolSpec` expectations.
- Single-file implementation (`pipewatch.py`, ~1200 lines) — no package
  subfolder, unlike tokenwatch's `tokenwatch/` layout. `pyproject.toml`
  declares it via `[tool.setuptools] py-modules = ["pipewatch"]` rather
  than a package `packages =` entry. Not a defect, just a structurally
  different distribution shape to keep in mind for later sections. **See
  Addendum 3**: this changed — `pipewatch_verify.py` was added as a
  second, deliberately isolated module, and `py-modules` now lists both.

## Known open item: `--json` doesn't protect the baseline-missing path

`cmd_audit()` calls `load_baseline(repo, args.baseline)` **before** any
`--json`-conditional branching. When no baseline has been set (`pipewatch
baseline` never run), this exits via a plain `sys.exit("error: no baseline
set. Run \`pipewatch baseline\` first.")` — a bare string to stderr, exit
code 1 — regardless of whether `--json` was passed on the command line.

Verified directly, not inferred: ran `pipewatch audit --json .` against a
fresh git repo with no baseline. Got exit 1, the string error on stderr,
**empty stdout** (not malformed JSON, just nothing).

This matters for gossamer-suite specifically: `aggregate.py`'s
`run_tool()` treats any non-JSON stdout as a tool error and records it in
`errors` — which is technically correct behavior on `aggregate.py`'s part
(pipewatch really did fail to produce its envelope), but it means every
`gossamer audit` run against a repo that hasn't had `pipewatch baseline`
run first will silently list pipewatch under `errors` with a fairly
generic `"non-JSON output (exit 1)"` reason, rather than something a CI
consumer could act on programmatically (e.g. "run `pipewatch baseline`
first" as a structured, actionable field). Whether that's worth fixing
(making the baseline-missing case still emit a minimal JSON envelope
under `--json`, schema-conformant, with a category/severity that flags
"no baseline configured" as its own condition) or left as legitimate
tool-level error reporting is an open design question, not yet decided —
noted here rather than fixed silently, per audit process. **RESOLVED in
Addendum 4 — the envelope option was chosen.**

## Section 1 — schema conformance: CLOSED (see Addenda 1 and 2)

Original findings (real fixture run, `jsonschema.Draft202012Validator`
against the actual `finding-envelope.schema.json`):

- **Missing `schema_version`** — fixed in Addendum 1.
- **Category taxonomy drift** — every multi-word category used
  underscores, none matched `categories.json`'s registered slugs. Fully
  resolved in Addendum 2 (six renames, three new registrations, one
  registration correction in this session — see below).
- `summary` was already schema-conformant.
- `id` scheme was already correct (`PW-` prefix, correct pattern).

**Full resolution is documented in Addenda 1 and 2 below. Section 1 is
CLOSED as of this file's most recent update**, verified against the
controller's own current `categories.json` and `finding-envelope.schema.json`.

## Known open items (not yet audited — logged, not assumed clean)

- ~~Section 3 (network boundary)~~ — **CLOSED, see Addendum 3.**
- Section 5 (`gossamer audit` integration) not yet run end-to-end with a
  properly baselined fixture.
- Section 6 (real-repo true/false positive) not yet run.
- ~~License field (`CC-BY-4.0` on the code itself)~~ — **RESOLVED, see Addendum 5.**
- Section 2 (exit-code/CLI contract) not yet run as its own explicit pass
  — some incidental coverage exists (the baseline-missing exit-code
  behavior above, the `--verify-shas` failure-mode work in Addendum 3),
  but the checklist's own clean-fixture/non-zero-per-severity matrix
  hasn't been run.
- Section 4 (cache/state edge cases) not yet run.
- Section 7 (documentation gaps) not yet run as its own pass — though
  this file itself, and the fact that it wasn't committed to the repo
  until this point, is itself a Section 7 finding (see below).

---

## Addendum 1 (Aug 12 2026) — schema_version fix, verified

Root cause confirmed directly in source: `build_report()` (pipewatch.py,
~line 1007) constructed the envelope dict without a `schema_version` key
at all — not a regression, never added in the first place. Added
`"schema_version": "1.0"` as the first key.

Verified against real execution: fresh venv, `pip install -e .`, git repo
baselined clean, then the same `pull_request_target` + PR-head checkout +
write-permissions + unpinned-actions diff used in the original Section 1
audit. Real `pipewatch audit --json` run confirmed: exit 1 (findings
present), stdout parses as pure JSON, `schema_version: "1.0"` present as
first key, 9 findings, summary totals unchanged (6 HIGH / 3 MEDIUM).

**Follow-up fix, same addendum**: a static-type-checker complaint
surfaced (`Argument of type "Path" cannot be assigned to parameter "repo"
of type "str"`) — `build_report`'s signature declared `repo: str` but
`_repo(args.repo)` returns a `Path`; the function coerced it internally
with `str(repo)`, so this was a type-hint mismatch, not a runtime bug.
Fixed: `repo: "str | Path"`. Re-verified with a fresh install and a real
audit run: syntax valid, install succeeds, output unchanged
(`schema_version: "1.0"`, 9 findings, `repo` field still serializes as a
string).

---

## Addendum 2 (Aug 12 2026) — category reconciliation closed; pipeline-file-change fallback implemented

### Category renames — six applied, verified against real code and real runs

| Old (code) | New (code, now live) |
|---|---|
| `script_injection` | `script-injection` |
| `pull_request_target_misuse` | `pull-request-target` |
| `unpinned_dependency` | `mutable-pin` |
| `permissions` | `permission-misconfig` |
| `invalid_pinned_sha` | `invalid-pin` |
| `runner_environment` | `runner-drift` |

Applied via exact string-literal replacement, scoped to confirm zero
collision with `doc.get("permissions")`/`job_def.get("permissions")`
dict-key lookups elsewhere in the same file (5 category-arg occurrences of
`"permissions"` renamed; dict-key lookups untouched).

Two more renames, landing on new registrations:

| Old (code) | New (code, now live) | Registration |
|---|---|---|
| `step_fingerprint` | `workflow-step-tampering` | new |
| `self_hosted_runner` | `self-hosted-runner` | new |

**Correction discovered mid-session and resolved**: the original closed
decision table classified `pull_request_target_misuse` → `pull-request-target`
as an *existing* registered slug. Re-validation against the controller's
actually-uploaded `categories.json` showed `pull-request-target` was not
present at that time (only `workflow-chain`, a different concept, was).
The controller added it as a genuinely new registration. Final registry
state (confirmed by direct diff against the controller's re-uploaded
`categories.json`) now includes all four new slugs pipewatch needed:
`pull-request-target`, `workflow-step-tampering`, `self-hosted-runner`,
`pipeline-file-change`. All four fixture outputs from this session
validate with **zero unregistered categories** against that file.

`coverage-gap` and `workflow-chain` (registered, but not currently emitted
by pipewatch's code) remain reserved-but-unimplemented — not retired, not
force-fit onto anything pipewatch currently does.

### `pipeline-file-change` — fallback-only, implemented and verified

Previously fired unconditionally for every changed tracked pipeline file.
Reworked per the closed spec: fires only when a genuinely-changed file has
zero findings from any other pipewatch category referencing that file
this run.

**Implementation**: `explained_files` is built from the *raw*
per-detector outputs (`StepChange.path`, `PinningFinding.path`, and
`static_finding["location"].split("::", 1)[0]`) — deliberately not from
other findings' rendered `location` text, because
`_findings_from_pinning`'s grouped finding truncates its `location` to a
comma-list of at most 5 files. Building the explained-set from that
truncated string would silently under-count files 6+ and produce
false-positive `pipeline-file-change` findings on files that actually had
a real, specific pinning finding that just got grouped past the display
cutoff.

Severity fixed at `MEDIUM` in both sub-cases (unmatched-but-analyzable,
and couldn't-be-analyzed at all) — no auto-escalation. One category, two
description strings — no slug split.

**Parse-failure sub-case — real gap found and closed, not assumed already
wired**: before this change, YAML parse failures were caught and silently
swallowed (`except yaml.YAMLError: cur_doc = {}`) with no signal retained
anywhere. Fixed at the root: added `FileDiff.parse_failed: bool`, a real
YAML-parse attempt (`_yaml_parse_failed`) run against each file's current
content during `diff_pipeline_files` (Jenkinsfiles exempted — previewed
via regex, never YAML-parsed), threaded through both the "added" and
"modified" `FileDiff` construction paths.

**Follow-up gap, caught by the controller's own pressure-test, fixed in
the same session**: a previously-valid file that becomes unparseable
doesn't hit `pipeline-file-change`'s parse-failure branch at all — it gets
explained via `workflow-step-tampering` instead, because
`diff_fingerprints`'s own independent YAML-parse-failure handling
(`_fingerprints()`, separately swallowing `yaml.YAMLError` → `{}`) makes
all baseline steps read as "removed." Original description text for that
case was a flat "was removed since baseline" — indistinguishable from a
genuine deliberate edit, a real information-loss bug for any CI consumer
reading it. Fixed at the root: added `StepChange.parse_failed: bool`,
threaded through from the same parse attempt, and `_findings_from_steps`'
description now explicitly states when a "removed" reading is a
parse-failure artifact rather than a confirmed removal.

**Verified against real fixtures** (four distinct scenarios, re-confirmed
against a fresh GitHub clone, not just the local working copy that
produced the fix):

1. Original Section-1 fixture: file fully explained by 4 specific
   categories → `pipeline-file-change` correctly absent (9 findings → 8).
2. Step-content-only change, well-formed YAML: `workflow-step-tampering`
   explains it → `pipeline-file-change` correctly suppressed.
3. Top-level-only change (no job/step diff at all): fallback correctly
   fires, non-parse-failure description text.
4. Brand-new pipeline file, permanently unparseable YAML: fallback
   correctly fires with the parse-failure description branch.
5. (Follow-up) Baseline-valid file that becomes unparseable: now
   correctly states the parse-failure cause in `workflow-step-tampering`'s
   description, rather than reading as an unqualified removal.

---

## Addendum 3 (Aug 13 2026) — Section 3 (network boundary): closed

### Correction to a standing instruction, per controller

Originally told "no network-capable imports anywhere in pipewatch's own
code" as an absolute. Controller corrected this mid-session: the actual
suite-wide invariant is that the *registered, `gossamer audit`-invoked*
path is fully offline; a legitimate opt-in network tier is permitted if
it's structurally isolated into its own file so a static grep can exempt
it by name, documented, and never reachable via the registered
`audit_args` — same precedent as VSac's `refresh.py`/`digest.py` split.

### Extraction: `pipewatch_verify.py`

`_verify_commit_exists` and `verify_pinned_shas` (the `--verify-shas`
opt-in GitHub-API pin-verification feature) moved out of `pipewatch.py`
into a new sibling module, `pipewatch_verify.py`. `pipewatch.py` no longer
imports `urllib.error`/`urllib.request` at all — confirmed via a precise
import-statement grep (matches only lines starting with `import`/`from`,
not substring occurrences): **0 hits**, post-extraction.

`pipewatch_verify.py` is lazy-imported inside a new `_run_verify_shas`
helper in `pipewatch.py`, called only from the two CLI paths that accept
`--verify-shas` — never at module load time, never on the default
registered path. Confirmed against `registry.py`: pipewatch's registered
`audit_args = ("audit", "--json")` — no `--verify-shas`, no `--token`.

### Real bug found and fixed: silent failure on network unavailability

`_verify_commit_exists`'s original exception handling swallowed *any*
non-HTTPError failure (blocked socket, DNS failure, timeout) and returned
`True` — "commit confirmed to exist" — meaning an offline environment or a
genuine outage would silently produce a clean-looking scan instead of
surfacing that verification never ran. Fixed at the root:
`pipewatch_verify.py` now defines `VerifyNetworkError`, raised for any
network-layer failure (everything except a confirmed HTTP 404, the real
"pin doesn't exist" finding). `pipewatch.py`'s `_run_verify_shas` catches
it once at the CLI boundary and exits with a clear, specific stderr
message rather than returning findings.

### Real packaging gap found and fixed

`py-modules = ["pipewatch"]` in `pyproject.toml` only listed the original
file. Confirmed this actually mattered via a real, non-editable
`pip install .` into a clean venv: `pipewatch_verify.py` was omitted
entirely until fixed. Corrected to
`py-modules = ["pipewatch", "pipewatch_verify"]`, re-verified with a fresh
non-editable install — `pipewatch_verify.py` now present in site-packages
with a real hash-verified `RECORD` entry.

### Runtime verification — real, not simulated

- **Default registered path (`pipewatch audit --json`, no flags) under a
  `sitecustomize.py`-injected hard socket block**: output byte-for-byte
  identical to a network-available run on the same fixture (timestamp
  excluded), same exit code, no stderr noise.
- **`--verify-shas` with a real SHA-pinned action, same socket block**:
  fails loudly — empty stdout, clear stderr, exit 1.
- **Same fixture, real network, unauthenticated and rate-limited (GitHub
  API returned HTTP 403)**: also failed loudly via the same
  `VerifyNetworkError` path — independent confirmation the fix isn't an
  artifact of the synthetic block.

### Static-grep precision note

Precise import-statement match found 1 real hit pre-extraction (the
`import urllib.request` itself), 0 post-extraction. A naive substring
match over-counted at 3 hits for the same pre-extraction code — the extra
2 were usage lines (`urllib.request.Request(...)`,
`urllib.request.urlopen(...)`), not additional imports. Confirms the
precision requirement wasn't precautionary.

### Status

All four checklist items for Section 3 covered on real evidence, re-run
and reconfirmed against a fresh GitHub clone after the controller
independently re-uploaded/verified state. Two real bugs found and fixed
in the course of doing this properly: the silent-failure
network-unavailability bug, and the packaging omission.

---

## Section 7 note (added during Addendum 3 discussion, not yet a full pass)

This file did not exist in the actual `pipewatch` repo until this
consolidated version was committed — everything above lived only in
session/project history until now. Flagging this explicitly as a process
gap this consolidation closes, not something to let recur: future audit
work on this tool should treat this file, at this path, as the ledger —
not chat history, not a project-only document.
---

## Addendum 4 (Aug 19 2026) — baseline-missing path emits a coverage-gap envelope

### Decision

The open item above (Section 0 / open-item section) is resolved: the
envelope option was chosen. Under `--json`, a missing baseline no longer
exits via a bare stderr string — pipewatch emits a schema-conformant
finding envelope and exits 1.

The synthetic finding is a **coverage-gap** (registered controller
category, `used_by: ["vsac", "pipewatch"]` — its locked description
explicitly names "no baseline configured"):

- `id: PW-GAP-001`, `severity: INFO` (schema-required placeholder),
  `non_scored: true`, `location` = the repo path (the thing that was not
  evaluated), description tells the CI consumer to run `pipewatch
  baseline` and re-run.
- `non_scored` makes the controller's `gate_passed()` fail closed —
  an unevaluated repo can never pass the gate as "clean". This was the
  original motivation for the DECISIONS.md non_scored rule (see
  gossamer-suite DECISIONS.md); pipewatch now exercises it for real.

### Scope guard

Only the *missing* baseline takes this path. HMAC verification failures
and plain-text-with-key refusals still exit loudly in both modes —
tamper suspicion must never be demoted to a coverage-gap finding. The
`--baseline <sha>` override path is unchanged.

### Found-and-fixed along the way

- `build_report(..., baseline=None)` emitted `"baseline_commit": null`,
  which violates the envelope schema (`type: string`). This silently
  broke `pin-audit --json` and `static --json` envelopes. `baseline_commit`
  is now omitted when there is no baseline.
- `__version__` was `"0.5.0"` while the distribution was `0.6.0`; the
  envelope's `version` field now matches the distribution.

### Verified

Fresh git repo, no baseline: `audit --json .` → coverage-gap envelope,
exit 1, schema-valid; human mode keeps the original error message and
exit 1; `--baseline` override and post-`pipewatch baseline` runs
unchanged; `pin-audit --json` / `static --json` now schema-valid.

## Addendum 5 (Aug 19 2026) — relicense to Apache-2.0 (code) / CC BY 4.0 (docs)

Resolves the Section 0 inventory flag and the open item on the license
field: pipewatch's code was shipping under `CC-BY-4.0`, a docs license,
not the suite's code standard (Apache 2.0). Confirmed with the project
lead — it was carried over from the README's docs licensing, not a
deliberate choice. The suite is now consistent:

- **Code** (`pipewatch.py`, `pipewatch_verify.py`): Apache-2.0.
  `pyproject.toml` declares `license = "Apache-2.0"` with
  `license-files = ["LICENSE"]`; `LICENSE` carries the full Apache 2.0
  text (byte-identical to the other suite members').
- **Docs** (README, DECISIONS.md): CC BY 4.0, unchanged — that is the
  docs license across the suite.
- The relicense is retroactive: David Obi is the sole copyright holder,
  so no third-party rights are affected. Published PyPI releases
  0.2.0–0.6.0 keep their original metadata; any future release ships
  under the corrected terms.

### Verified

`LICENSE` identical to vsac/tokenwatch's Apache 2.0 text; wheel built
from a clean copy contains the LICENSE file and
`License-Expression: Apache-2.0` in METADATA; README license section
points at Apache 2.0.

---

## Addendum 6 (Dec 22 2026) — adversarial audit remediation (PW-01…PW-19)

A full adversarial audit of the tool produced 19 findings; all are fixed in
this working tree, with a pytest regression suite added. The changes that
alter a documented guarantee:

### Baseline trust (manager decision)

The baseline is now **resolved to a verified full commit SHA and required
to be an ancestor of HEAD** before any git command runs. Baseline content
that is not hexadecimal is rejected before it can reach git's argument
parser (previously `--output=/tmp/victim` in `.pipewatch_baseline` was
passed to `git diff` as an option and truncated the target file).
`git_head` now checks the exit status of `git rev-parse --verify
HEAD^{commit}` instead of accepting the literal string "HEAD" in an unborn
repo. `--commit` on `pipewatch baseline` must be a full SHA.

**Docs corrected to match, not the reverse:** the previous README claim
that HMAC replay is blocked by the signed timestamp was too strong. The
HMAC does bind the timestamp, but without trusted external monotonic state
an older *ancestor* baseline is indistinguishable from a legitimate one.
What is enforced is ancestry against HEAD plus the HMAC and
format-downgrade checks; the README now says exactly that.

### Other behavioral changes

- **File safety**: pipeline discovery accepts only regular non-symlink
  files whose resolved path is inside the repo, reads with `O_NOFOLLOW`,
  caps reads at 1 MiB, and caches one read per file per run.
- **Bounded YAML**: a custom SafeLoader caps aliases (50), nodes (20k) and
  depth (100); hashing canonicalizes under a depth/node budget. A sub-KB
  alias bomb that previously took >60s/367MB now completes in milliseconds.
- **Shape validation**: every workflow/job/step/env/uses/permissions access
  is isinstance-guarded; YAML errors, RecursionError, non-UTF-8 content and
  malformed baseline JSON produce a clean skip/error path instead of a
  traceback.
- **Static checks**: top-level `permissions:` write scopes are flagged;
  workflow/job/step env scopes are merged; dangerous contexts now include
  workflow_run/head_commit/commits/inputs; `pull_request_target` counts as
  an unsafe trigger; `workflow_run_chain` was renamed to the registered
  `workflow-chain` slug.
- **Snapshot privacy**: credential-named and secret-looking env values are
  replaced with `<redacted>`; other non-structural values are stored as a
  fingerprint of the userinfo-stripped value; files are written 0600 and
  atomically.
- **Refused files are visible**: a pipeline file that cannot be analyzed
  safely (symlink, non-regular, oversized, unreadable) produces a
  `coverage-gap` finding instead of a silent skip.
- **OCI refs**: `docker://` refs are handled as OCI images (digest = pinned)
  and skipped by GitHub SHA verification instead of producing bogus
  `github.com/docker://` links.
- **Packaging/CI**: `setuptools>=77` (PEP 639 metadata), `pyyaml<7`,
  `requires-python >=3.10`, hash-pinned `requirements/ci.txt`, and CI now
  installs and tests the checkout instead of the PyPI package. The HMAC
  secret is scoped to the audit step only.

### Follow-up round (same audit, PW-20…PW-27)

- Context matching is a linear single-pass scan (`_dangerous_contexts`)
  instead of the backtracking `${{ ... }}` regex: a 1 MiB adversarial scalar
  scans in ~0.5 ms; the old pattern was quadratic (seconds at 16 KiB).
- The CI gate (`scripts/gate_report.py`) fails closed on any `non_scored`
  finding and on `summary.non_scored_count`, matching the suite convention.
- Envelope/taxonomy validation uses vendored copies of the suite schema in
  `tests/suite_schema/` (drift-checked against a live checkout when present),
  so it is never skipped in CI.
- Readable files refused by the YAML safety limits now produce a coverage-gap
  finding; ancestry errors in a shallow clone say so explicitly; a snapshot
  write failure is a clean error; `--fail-on none` exits 0 for the
  coverage-gap envelope in JSON mode.
- Canonical hashing no longer truncates mapping keys or long scalars.

### Round-2 follow-ups (PW-28, PW-29)

- The scan path records YAML parse refusals exactly like static/audit/pin-audit,
  so one refused file yields one `coverage-gap` finding in every command.
- `pipeline-file-change` is suppressed whenever another finding (including a
  coverage-gap) already references the same file in the same run, per the
  fallback-only contract in `categories.json`. For a file that cannot be
  parsed, the coverage-gap finding supersedes the old parse-failure fallback
  description.

### Residual round (R6, R7)

- Baseline HMAC v2 signs the canonical whole document (commit, timestamp,
  `hmac_version` and any future field), not just commit+timestamp. v1
  baselines are still verified but print a deprecation warning; re-sign with
  `pipewatch baseline`. Ancestry checks are unchanged.
- Snapshot values are stable salted fingerprints: the salt is derived from
  `PIPEWATCH_HMAC_KEY` when set, otherwise a random salt is persisted in the
  snapshot and reused, so rotating a secret is visible as runner drift while
  the value itself is never written. URL userinfo is stripped before
  fingerprinting -- a password-only change inside a URL is the documented
  case that cannot be both safe and drift-visible.
- `env-diff` never compares fingerprinted values across different salts: it
  emits a warning instead of false drift (new/removed variables and raw
  structural values are still compared).
- `id-token: write` is not a repository write scope: it only permits minting
  an OIDC token (required for Trusted Publishing), so it is not reported as
  `permission-misconfig`. Real scopes (`contents`, `actions`, `packages`, ...)
  are still flagged at workflow and job level.

---

## Addendum 7 (Dec 22 2026) — PW-I1: checkout credential leakage into artifacts/caches

`actions/checkout` persisted the job token in the workspace's git config up
to v5. A later `actions/upload-artifact` or cache save in the same job could
package that config into the artifact/cache. New static check
`_check_artifact_credential_leaks`, emitted as `PW-ART-NNN`, severity
`HIGH`, category `artifact-integrity`.

### Judgment calls

- **Category**: `artifact-integrity` is already registered, but its
  `used_by` lists only `molt`. The taxonomy is controller-owned, so the
  vendored copy was not edited; the needed upstream change is to add
  `pipewatch` to that slug's `used_by`.
- **Version-aware (verified against upstream source)**: checkout v4 and v5
  write the token into the workspace `.git/config`
  (`configureToken()` defaults to `<workdir>/.git/config`). Checkout v6
  writes it to `$RUNNER_TEMP/git-credentials-<uuid>.config` and only an
  `includeIf` entry in `.git/config`. Major versions <= 5 are checked for
  workspace capture; v6+ is checked for RUNNER_TEMP capture instead (a
  cache/upload that reaches `${{ runner.temp }}` or an ancestor still leaks
  the v6 token, which is not hidden). A SHA/branch ref has no resolvable
  major version, so both locations are considered conservatively and the
  finding text says so. For SHA-pinned checkouts the version-specific branch
  is therefore inert: they are flagged for either location already.
- **Ordering and job scope**: only a sink step *after* a persisted checkout
  in the *same job* is flagged. A sink before the checkout, or in another
  job, cannot see that checkout's token.
- **Persist detection matches actions/checkout**: upstream enables
  persistence only when the input upper-cases to `TRUE`, so only `true`
  (case-insensitive) persists; `no`, `yes`, `on`, `off` and `false` all
  disable it. A missing value uses the action default (`true`). An
  unresolved expression (e.g. `${{ inputs.persist }}`) is treated as
  persisted conservatively and the evidence says `unresolved`.
- **Multi-checkout is per path** (corrected from the first version of this
  addendum, which claimed any earlier checkout keeps counting): each
  `actions/checkout` runs `removeAuth()` from `configureAuth()` first, so a
  later checkout at the *same* path with `persist-credentials: false` (or a
  v6 checkout) clears the earlier auth there. A later checkout at a
  *different* path only clears its own path, so an earlier persisted
  checkout elsewhere still counts.
- **Sinks**: `actions/upload-artifact`; `actions/cache/save`; and
  `actions/cache` unless `lookup-only` is true (it saves in its post step).
  `actions/cache/restore` never saves and is not a sink. Whether a cache key
  hits (and so is not actually saved) is not statically knowable, so
  `actions/cache` is kept as a potential save.
- **upload-artifact hidden files are version-aware**: `include-hidden-files`
  exists since v4.4.0. v3 and v4.0-4.3 always include hidden files, so `.git`
  is captured there; v4.4+ excludes it unless `include-hidden-files: true`
  or the path explicitly names `.git` (or something inside it). An
  expression value or an unresolvable SHA/branch ref is treated
  conservatively as "hidden files included". `actions/cache` archives
  exactly its paths, hidden included.
- **Static path evaluation**: `${{ github.workspace }}` suffixes are
  stripped of leading separators before normalization, so
  `${{ github.workspace }}/sub` equals `sub` and
  `${{ github.workspace }}/.git` equals `.git`. Workspace-root paths
  (`.`, `./`, `${{ github.workspace }}`), ancestors and paths that
  explicitly name `.git` are treated as able to capture; `dist/` and other
  provably unrelated paths are skipped. An unknown checkout path
  (`${{ inputs.dir }}`, absolute, `~`) matches any sink conservatively.
  For upload-artifact's hidden-file default, an absolute path only counts
  when it explicitly has a `.git` segment. Unresolved expressions stay
  conservative (flagged), and a plain absolute path stays conservative for
  caches (the workspace could be anywhere). Home paths: `~`, `~/work` and
  anything under `~/work/` are treated as potentially capturing (hosted
  runners put the workspace under `~/work/<repo>/<repo>`); other `~/x`
  paths such as `~/.npm` are not.
- **Statically false steps**: a checkout or sink with `if: false` /
  `if: ${{ false }}` never runs and is skipped.
- **YAML 1.1 booleans**: `_BoundedSafeLoader` now keeps the spellings
  `yes/no/on/off` as strings (only `true`/`false` become booleans), matching
  Actions' string comparison for action inputs: `lookup-only: yes` saves a
  cache and `include-hidden-files: yes` does not include hidden files.
- **Action matching is case-insensitive** and anchored, so
  `Actions/Checkout@v4` matches but `actions/checkout-something-else@v4`
  does not.
- **Composite actions are not scanned**: only workflow files under
  `.github/workflows/` are analyzed; a `uses:` of a local composite action
  is opaque here (its internal checkout/upload steps are invisible).
  Pipeline discovery was deliberately left unchanged.
- **Glob heuristic is limited**: `_GLOB_CHARS` understands `*`, `?` and
  `[` only. Brace (`{a,b}`) and extglob (`!(...)`, `+(...)`, `@(...)`)
  patterns are treated as literal segments, which can under- or
  over-approximate; unresolved cases fall back to the conservative branch.
- One finding per sink step; `location` is the sink step
  (`path::job::step[n]`) and the evidence names the checkout step it
  follows. The native `step` field is now populated from `::` separators.

### Verified

`python3 -m pytest -q` (full suite, including new vulnerable/safe-shape
regression tests and a registered-category + envelope-schema test) and
`pipewatch audit --json .` on this repo.

---

## Addendum 8 (Dec 22 2026) — PW-I2: action reputation (typosquat / known-vulnerable / archived)

Three new checks over every `uses:` ref, emitted under one rule family
`PW-ACT-*` by the `pin-audit` and `audit` commands. Fully offline by default.

### Categories (taxonomy is controller-owned)

Existing registered slugs are reused; the vendored `categories.json` was
**not** edited:

- typosquat → `slopsquatting`
- known-vulnerable version → `known-vulnerability`
- archived action → `dependency-stale`
- unusable bundled dataset → `coverage-gap` (non-scored, `PW-DATA-NNN`)

`slopsquatting`, `known-vulnerability` and `dependency-stale` list only
`vsac` in `used_by`. The upstream change to request from the controller is
to add `pipewatch` to those three slugs' `used_by` (and, if the controller
prefers, to broaden `slopsquatting`'s description from "package" to
"dependency/action name"). Nothing in the code depends on `used_by`.

### Bundled datasets and provenance

`pipewatch_data/` ships as package data (JSON only, so it can be updated
without code changes). Each file has `checked`, `max_age_days`, `source`
and `update` fields:

| File | Content | Sources |
|---|---|---|
| `popular_actions.json` | curated popular `owner/repo` names for typosquat comparison | GitHub Marketplace + actions used by major OSS projects |
| `action_advisories.json` | advisory per action: `id`, `severity`, `introduced`/`fixed` and/or `vulnerable_refs`/`compromised_shas`, `summary`, `source` | GitHub Advisory Database (GHSA), NVD/CVE, CISA KEV, upstream advisories |
| `archived_actions.json` | archived `owner/repo` + migration note | GitHub API `/repos/{owner}/{repo}` `archived` flag, verified 2026-12-22 |

Initial advisory entries: `tj-actions/changed-files` (CVE-2025-30066,
v1–v45.0.7 compromised, fixed 46.0.1), `reviewdog/action-setup`
(CVE-2025-30154, the `v1` tag was retargeted; malicious commit
`f0d342d…`), `dawidd6/action-download-artifact` (GHSA-5xr6-xhww-33m4,
fixed in v6).

**Update procedure:** re-check the sources above, add/remove entries, and
set `checked` to the review date. `checked` older than `max_age_days`
(90 for advisories, 180 for the other two) produces a report `warnings`
entry; an invalid/missing dataset produces a non-scored `PW-DATA-*`
coverage-gap finding instead. Data is capped at 256 KiB per file, 500
entries per dataset, and 100 list items per advisory entry.

### Rule semantics

- **Typosquat:** `owner/repo` is lowercased and whitespace-stripped
  (separators are preserved: `actions/check-out` is a different repository,
  while `Actions/Checkout` is the same one) and compared with a banded
  Levenshtein distance. Threshold: 1 edit for short names, 2 for names of
  at least 10 characters. An exact popular name is never flagged, even if
  it is near another popular name; subdirectory actions compare by
  repository (`actions/cache/save` → `actions/cache`). Severity HIGH; the
  finding names the intended target.
- **Known-vulnerable:** match by repository, then ref:
  - semver-ish `vN`, `vN.M`, `vN.M.P` become intervals (`v45` is all of
    45.x), flagged when the interval intersects `[introduced, fixed)`.
    This is deliberately conservative for partial refs: `v46` intersects
    `[1, 46.0.1)` even though only 46.0.0 is affected.
  - exact `vulnerable_refs` entries match tag-based compromises (`v1`),
    and `compromised_shas` matches full malicious commit SHAs.
  - branch refs (`main`) and SHA pins otherwise cannot be version-resolved
    offline and are skipped rather than guessed. Severity comes from the
    advisory entry (HIGH/CRITICAL); the evidence carries the advisory id
    and source URL.
- **Scope:** every GitHub-hosted `uses:` ref in workflow files, including
  job-level reusable-workflow refs (`jobs.<id>.uses`, located as
  `path::job::reusable-workflow`). Local `./...` refs and `docker://` OCI
  images are out of scope here (the pin audit still covers OCI tags).
- **Archived:** offline list hit is MEDIUM (`dependency-stale`). With
  `--token` only, `fetch_archived_flags()` in `pipewatch_verify.py`
  queries `GET /repos/{owner}/{repo}` for up to 25 deduplicated
  repositories (10 s timeout) and reports MEDIUM for archived ones. Owner/
  repository names are validated (`[A-Za-z0-9_.-]`, never `.`/`..`) and
  URL-quoted before the request. API errors, 404s, rate limits and the cap
  overflow become report warnings; the check never crashes the run.
  Offline-archived repositories are not queried again, and repository
  grouping is case-insensitive. If `pipewatch_verify.py` is absent, the
  check degrades to a warning (and `--verify-shas` to a clean exit-2 tool
  error) instead of a traceback.
- **Dataset validation:** dataset keys must be exactly `owner/repo` (a
  subdirectory key could never match, since matching strips the subdir);
  invalid advisory and archived entries are skipped with a warning.
  A `checked` date in the future is warned about, like an overdue one.
- **Dedupe with the pin audit:** if a ref produced any `PW-ACT-*` finding,
  its generic `PW-PIN-*` mutable-pin finding is suppressed and the pin
  state is folded into the ACT evidence (`SHA-pinned` /
  `unpinned/mutable` / mixed). `--verify-shas` `PW-SHA-*` findings are kept
  because they are a distinct network-verified fact. Within the family,
  one finding per (rule, ref); multiple advisories for one ref merge into
  one finding with the highest severity.
- **Stable fingerprints:** `_STEP_FIELDS` and `hash_step()` are untouched,
  so baseline step fingerprints do not change. ACT finding IDs are
  assigned after a deterministic sort (rule, then ref).

### Bounds and isolation

- `pipewatch.py` has no network imports; the archived API call lives in
  `pipewatch_verify.py` and is lazy-imported only when `--token` is passed
  (same isolation as `--verify-shas`).
- Typosquat distance is banded (`O(len × max_distance)`), names over 120
  chars are skipped, version strings are capped at 40 chars, dataset files
  at 256 KiB and entries at fixed caps; JSON parse failures (including
  `RecursionError`) become warnings.
- The `--token` archived lookup is gated on the explicit flag only (not
  `GITHUB_TOKEN`), so an ambient token cannot silently cause network
  access; `--verify-shas` keeps its existing flag-or-env behavior.

### Residual risks

- Data is a point-in-time snapshot: staleness only warns, it does not fail
  the run.
- SHA-pinned vulnerable versions cannot be resolved offline; only exact
  malicious SHAs listed in the dataset match (e.g. tj-actions
  `0e58ed8671d6b60d0890c21b07f8835ace038e67`).
- Partial refs over-approximate: `v46` intersects the tj-actions range
  although only 46.0.0 was affected.
- Homoglyph owners/repos (non-ASCII lookalikes) are not normalized and are
  silently ignored by the typosquat check; only ASCII edit distance is
  measured.
- The typosquat heuristic can false-positive on legitimately similar names
  and false-negative on squats beyond the edit threshold.
- Dedupe intentionally hides `PW-PIN-*` for ACT-flagged refs; consumers
  filtering only `mutable-pin` will not see them (the evidence records the
  pin state).
- Dataset files are trusted local inputs (no signature), the same trust
  boundary as the code itself.

### Verified

`python3 -m pytest -q` (full suite: typosquat positive/negative,
vulnerable hit/miss incl. partial refs and compromised SHA, archived
offline hit, stale-dataset warning, missing-dataset coverage gap,
bounded hostile name, `--token` path mocked, no-token-no-network,
offline-vs-API dedupe, pin-audit dedupe, schema-valid envelope +
registered categories), `pipewatch audit --json .` + gate on this repo,
and a wheel build confirming `pipewatch_data/*.json` is included and
loads from the installed wheel layout (wheel unzipped outside the repo).

---

## Addendum 9 (Dec 22 2026) — PW-I3: impostor commits / ref confusion

Two ref-confusion checks over the same `uses:` walk the pin audit and
action intelligence already share (`_iter_uses_refs` /
`collect_action_refs`): an offline structural check (`PW-CONF-*`) that
runs on the default path, and an opt-in network confirmation
(`PW-IMP-*`) isolated in `pipewatch_verify.py`.

### Categories (taxonomy is controller-owned)

Both rules reuse the registered `invalid-pin` slug ("Pinned reference
does not exist upstream."), which already lists `pipewatch` in
`used_by`. The vendored `categories.json` was **not** edited. If the
controller prefers a distinct slug for impostor commits, that is a
taxonomy proposal, not a code dependency.

### Offline rule semantics (`PW-CONF-*`)

- Every GitHub-hosted `uses:` ref (step-level and job-level reusable
  workflows) with a full 40/64-hex pin is collected. Repository identity
  is `owner/repo` lowercased; subdirectory actions share their
  repository's identity.
- The only offline-provable confusion is flagged: **one commit SHA
  pinned for two or more different repository identities anywhere in the
  repo**. A commit belongs to one repository history, so at least one pin
  cannot be the action it claims to be. Severity HIGH; one finding per
  SHA, all refs/locations grouped in its evidence.
- The same-file sub-case (one file pinning the SHA for two different
  actions) is annotated inside that same finding (`same-file=...`) rather
  than emitted as a second finding for the same SHA.
- Deliberately **not** flagged: `@v4` vs `@v4.2.2` (normal alias),
  different SHAs for one action, `actions/cache` vs `actions/cache/save`
  (same repo), and case variants of one owner/repo. Tag/branch renames
  and "same tag, different repo" cannot be decided without resolving
  refs, i.e. without the network, so they are left to the network rule.
- Deterministic: SHA groups are sorted, refs inside a group sorted by
  (path, job, step index, ref), IDs assigned after the sort. `hash_step`
  and `_STEP_FIELDS` are untouched, so baseline step fingerprints do not
  change.
- Bounds: grouping is linear in refs; evidence is capped at 10 refs,
  500 instances per SHA and 100 findings, with a "truncated" note.

### Network rule semantics (`PW-IMP-*`, opt-in)

- Gate: only when `--token` or `--verify-shas` was passed. An ambient
  `GITHUB_TOKEN` alone never triggers it (same rule as the archived
  lookup); under `--verify-shas` the env token is used for auth exactly
  as before.
- For each unique, case-insensitive `owner/repo` + SHA pair:
  `GET /repos/{owner}/{repo}/commits/{sha}` with the token in the
  `Authorization` header only. A 404 is an impostor commit: `PW-IMP-*`,
  HIGH, `invalid-pin`, one finding per SHA grouping every affected ref.
- 403/429/5xx, refused redirects and network failures are report
  `warnings`; this check never crashes and never turns "couldn't check"
  into a clean result. The existing `--verify-shas` `PW-SHA-*` path
  keeps its documented fail-loud behavior, unchanged.
- Deduplicated lookups, capped at 25 per run (overflow warning), 10 s
  timeout. Redirects are only followed to the same HTTPS host (urllib
  forwards `Authorization` across hosts, so a cross-host redirect is
  refused). owner/repo are validated (`[A-Za-z0-9_.-]`, never `.`/`..`)
  and URL-quoted; the SHA must be full hex before interpolation. The
  token is never included in a finding or warning.
- Lazy import: `pipewatch.py` still has no network imports; the module
  is imported inside `_run_impostor_commits` only. A checkout without
  `pipewatch_verify.py` degrades to a warning.

### Dedupe

- `PW-PIN-*` can never collide: it only covers refs that are *not*
  SHA-pinned, while both confusion rules only consider SHA pins.
- `PW-ACT-*` findings are kept alongside `PW-CONF-*`/`PW-IMP-*`: they are
  distinct facts (reputation vs. structural identity), the same
  precedent as keeping `PW-SHA-*` next to ACT. Within each rule there is
  at most one finding per SHA, and every ref appears in at most one
  finding of that rule.

### Residual risks

- A fork shares the commit object with its upstream, so the offline rule
  can flag a legitimate fork pin; a human must check the owner. It can
  also miss a swapped ref when the two actions are pinned to *different*
  SHAs (nothing is provable offline then).
- Tag/branch aliases and repo renames are not resolved offline.
- GitHub returns 404 for private repositories the token cannot see, so
  the network rule can flag a pin that is actually valid but inaccessible.
- Rate limiting or an outage downgrades the network rule to warnings: the
  report then says the check did not run, but nothing is verified.
- Lookups beyond the 25 cap are not checked (warning emitted).
- SHA-1 collision resistance is assumed; a full 40-hex pin is treated as
  an identity, like everywhere else in the tool.

### Version

Stays 0.9.0: the repo convention (PW-I2) keeps further features in the
same unreleased version until the release cut.

### Verified

`python3 -m pytest -q` (full suite; new tests cover offline positive and
negatives -- same SHA one repo, different SHAs, tag aliases -- same-file
annotation, grouping/dedupe, deterministic ordering, mocked network
200/404/403/429/500/network error, redirect refusal, path-traversal
rejection, lookup cap, token opt-in gating, token never in output,
schema-valid envelope and registered category), `pipewatch audit --json .`
+ `scripts/gate_report.py` on this repo.

---

## Addendum 10 (Dec 22 2026) — PW-I3 review follow-up (CONCERNS)

An independent review of Addendum 9 returned CONCERNS. All items are
fixed in the working tree; this addendum supersedes the conflicting
sentences in Addendum 9 (they are left in place as history).

### 1. One lookup, one HIGH finding for PW-SHA + PW-IMP

`pipewatch_verify.CommitLookup` is now the single bounded,
deduplicated presence session. `pin-audit --verify-shas` and
`audit --verify-shas` create **one** instance and pass it to both
`verify_impostor_commits` and `verify_pinned_shas`:

- one HTTP request per (owner/repo lowercased, SHA lowercased) -- the
  PW-SHA path no longer calls a second endpoint for a pin PW-IMP already
  queried (both now use `GET /repos/{owner}/{repo}/commits/{sha}`);
- PW-IMP runs first and owns the 404 finding; `verify_pinned_shas` gets
  `skip_keys=lookup.missing`, so the same pin is never also a PW-SHA
  HIGH. `PW-SHA` still reports pins the impostor check did not cover.
- `verify_pinned_shas` is bounded too: called without a shared lookup it
  creates its own `CommitLookup` (25 lookups by default), so the old
  uncapped path no longer exists. Cap/time-budget refusals are skipped
  with a warning (never a silent clean result); real network errors
  still fail loudly as documented.
- Both `_audit_uses` and `cmd_audit` merge `lookup.warnings` into the
  report. Addendum 9's "kept alongside ... like PW-SHA" sentence applies
  only to ACT; PW-SHA and PW-IMP are now deduplicated.

### 2. Audit wiring is now tested end-to-end

`test_audit_end_to_end_conf_and_imp` runs `cmd_audit --json` against a
baselined repo where a step-less reusable-workflow file gets both a
PW-CONF and a PW-IMP finding (plus a 403 warning). It asserts both
findings, the warning, and the absence of a `pipeline-file-change`
fallback for that file. Mutation-checked: removing `+ confusion`,
removing `+ impostor`, dropping `impostor_warnings`, or dropping the
explained-set contribution each makes the test fail.

### 3. Ambient GITHUB_TOKEN is locked out of the network

`test_ambient_github_token_does_not_trigger_network` sets
`GITHUB_TOKEN` and installs a raising stub for both network checks; it
exercises `_audit_uses` **and** `cmd_audit` and asserts neither touches
the network. Mutation-checked: adding the env token to `cmd_audit`'s
gate makes it fail.

### 4. Redirect-guard wiring is tested

`test_opener_installs_redirect_guard` asserts the handler is in
`_OPENER.handlers`; `test_open_request_uses_the_guarded_opener` makes
raw `urllib.request.urlopen` raise and verifies `_open_request` goes
through the guarded opener. Mutation-checked: `build_opener()` alone and
`_open_request` -> `urlopen` both fail.

### 5-10. Cheap notes

- **5. Trailing newlines:** `_REPO_PART_RE`/`_SHA_PIN_RE` are now used
  with `fullmatch` everywhere (`$` in Python also matches before a final
  newline). Tests cover `"acme\n"` and `<sha>\n`.
- **6. Non-200 2xx:** only 200 means exists and only 404 means missing;
  any other status (e.g. 204) is unknown -> warning, never a HIGH
  impostor finding. Tested.
- **7. Finding cap:** the 100-finding cap now appends
  "(finding cap 100 reached: N more SHA group(s) not reported)" to the
  last finding's evidence, like the per-SHA instance cap. Tested with
  101 groups.
- **8. Evidence URLs:** a grouped PW-IMP finding now lists one valid
  `GET /repos/{owner}/{repo}/commits/{sha}` per repository instead of
  one malformed comma-joined URL. Tested.
- **9. Redirect origin:** the guard compares (scheme, host, port) with
  default ports normalized, not just the hostname, so a port change or
  an http downgrade is refused. Tested.
- **10. Overall deadline:** `CommitLookup` has a 60 s total budget
  checked before each request (documented worst case: budget + one 10 s
  request timeout). Tested with a zero budget.

### Verified

`python3 -m pytest -q`, `pipewatch audit --json .` and
`scripts/gate_report.py` on this repo; the seven wiring mutations above
were each confirmed to turn a test red in a throwaway copy.

---

## Addendum 11 (Dec 22 2026) — PW-I4: cache poisoning across workflows

New static check `_check_cache_poisoning`, emitted as `PW-CACHE-NNN`,
severity `HIGH`, category `artifact-integrity`.

### Category (taxonomy is controller-owned)

`artifact-integrity` is registered, but its `used_by` lists only `molt`
(same state PW-I1 recorded). The vendored `categories.json` was **not**
edited; the upstream change to request is adding `pipewatch` to that
slug's `used_by`. A separate slug for cache poisoning would be a taxonomy
proposal, not a code dependency.

### Rule semantics

A finding requires a **write** from an untrusted trigger and a **read**
in a privileged context that can restore the same entry.

- **Writers:** `actions/cache` (saves in its post step; `lookup-only:
  true` makes it a pure read), `actions/cache/save`, and `actions/setup-*`
  with a cache input enabled.
- **Readers:** `actions/cache`, `actions/cache/restore`, and the same
  `actions/setup-*` cache.
- **Untrusted write triggers:** `pull_request_target`, `workflow_run`,
  `issue_comment`, `issues`, `discussion`, `discussion_comment`. These run
  in the base repository context, so their caches share the base scope
  with release/deploy runs.
- **cache-mode:** read at job level, then workflow level. An explicit
  `read` or `none` makes the default-branch cache read-only for the run,
  so it is not counted as a writer; `write`/`write-only` counts.
  **Absence still counts as write-capable**, deliberately: pipewatch
  cannot see the repository's cache settings or the Actions cache service
  version, the platform default was historically writable, and a scanner
  must not go silent just because a control is not spelled out in the
  workflow. An unresolved expression (`${{ inputs.mode }}`) is treated
  like absence (conservative). This is a static approximation: whether
  the hosted service would accept the write is not knowable offline.
- **Privileged read:** any of a release/publish/deploy-like job or
  workflow name, an `environment:`-gated job, a `release` trigger, a tag
  push, a push that can hit the default/release branch, or effective
  (job-over-workflow) write permissions. Job-level `permissions:`
  overrides workflow-level, as in GitHub.

### Judgment calls

- **`pull_request` is not an untrusted writer.** GitHub scopes a fork
  PR's cache to the PR merge ref; it cannot write the base branch's
  cache. It can still *read* base caches, so it could appear as a reader
  only if the job is also privileged.
- **`workflow_dispatch` is trusted.** Only users with repository write
  access can dispatch it. The same applies to `push`, `schedule`,
  `repository_dispatch` and `release`.
- **Missing `permissions:` is not treated as privileged.** The effective
  token then depends on repository settings; that condition is already a
  `permission-misconfig` finding. Explicit write scopes are required.
- **`setup-*` keys are implicit.** The real key hashes the dependency
  file, which is not statically knowable. The identity used is
  `setup-cache:<action>:<cache value>`, so only the same setup action with
  the same package-manager input can match on both sides. An explicit
  `actions/cache` key never matches an implicit setup key.
- **Key matching:** exact normalized key; reader-prefix-of-writer
  (`deps-` as the reader restores `deps-linux-<hash>`); and reader
  `restore-keys` as a prefix of the writer's saved key. A restore tries the
  exact key, then cached keys that START WITH the requested key, then
  restore-keys -- so the writer-shorter direction (`deps-` cached,
  `deps-linux-x64` requested) is not restorable and is not flagged. The
  writer's own `restore-keys` are ignored: they affect what it restored,
  not what it saved.
- **Cache version (paths):** `actions/cache` derives the version from the
  path set (and compression), so equal keys with different paths cannot
  restore each other. When both sides' `with.path` entries are fully
  static, disjoint path identities suppress the match; any expression
  `_path_kind` cannot classify leaves the identity unknown and the key
  match stands. `${{ github.workspace }}/x` and `x` are the same identity
  (the workspace root is the working directory); home/absolute/runner-temp
  paths stay distinct. A partial overlap is treated as restorable
  (conservative) even though the literal version hash could still differ.
- **Expression normalization:** `${{ ... }}` bodies are whitespace-
  collapsed and otherwise compared verbatim. Contexts are not lowercased
  and `hashFiles` arguments are not rewritten, so differing text never
  matches. A fully dynamic key (`${{ github.ref }}`) therefore only matches
  the same expression text; a cut inside an expression is never a usable
  prefix.
- **Ordering:** in the same job, the read must come after the write
  (`actions/cache`'s post-step save is approximated by step order). Across
  jobs or workflows nothing is ordered -- a write in one workflow can
  poison a later run of another.
- **Same-workflow:** kept, but secondary. A write and a read in one
  untrusted workflow are reported when the reader is privileged and the
  read runs after the write (or in another job).
- **Dedupe:** one finding per (writer step, reader step), merging every
  matching key/restore-key reason. `PW-ART-*` and `PW-CACHE-*` are distinct
  facts (credential capture vs. trust-boundary crossing) and can both
  reference the same cache step.
- **Deterministic and bounded:** documents are walked sorted by path;
  matches are sorted by (reader file/job/step, writer file/job/step) before
  IDs are assigned. Caps: 500 cache operations -- reaching the cap emits a
  non-scored `coverage-gap` finding (`PW-CACHE-000`) so truncation is
  never a silent clean result -- 100 findings (with a truncation note),
  512-char keys (GitHub's own limit; longer keys are skipped, not
  truncated), 20 restore-keys per step. There is no separate pair cap:
  500 operations bound the comparison at 62,500 writer/reader pairs. The
  `_STEP_FIELDS`/`hash_step()` fingerprint inputs are untouched.

### Residual risks

- GitHub cache scoping is approximated by trigger name; repository or
  organization settings and future platform changes are not modeled.
  cache-mode is read only from the workflow/job YAML, not from repository
  settings, and absence is assumed writable.
- Cross-workflow ordering is unknowable statically: a write that happens
  after the read is still reported (except within one job).
- Prefix matching is deliberately loose (`deps` matches `deps-linux`), so
  a generic prefix on one side can produce a false positive; a key split
  across expressions with different-but-equivalent text can produce a
  false negative. Restricting to the restorable direction removes the
  opposite false positive at the cost of missing a poisoned entry consumed
  through an unusual restore-key chain.
- Path identity is a normalized approximation (globs, brace patterns and
  symlinked paths are not resolved); disjoint static sets suppress, but a
  partial overlap may still differ in the literal version hash.
- `setup-*` matching cannot see the real hash-derived key, so a poisoned
  setup cache is only linked to the same setup action/package manager.
- Other cache writers are not modeled: reusable workflows called from an
  untrusted trigger, composite actions, Docker-layer caching
  (`docker/build-push-action` gha cache), and `sccache`.
- A privileged reader with `if:` conditions or manual approvals is still
  reported; the rule does not evaluate runtime conditions beyond a static
  `if: false`.

### Version

Stays 0.9.0, following the same convention as PW-I2/PW-I3: features stay
in the unreleased version until the release cut.

### Verified

`python3 -m pytest -q` (full suite: cross-workflow positive, different
keys, both trusted, `pull_request` writer, read-before-write, same job and
same workflow cross-job, each of the six untrusted triggers and six trusted
ones, reader-prefix directions incl. the non-restorable one, restore-key
string and list shapes, cut-inside-expression guard, dynamic keys
same/different, key case sensitivity, path-version same/different/unknown,
cache-mode read/none/write/write-only/unresolved and job-over-workflow,
setup-cache same/different, lookup-only, `if: false`, privilege components
isolated (permission, tag push, release trigger, publish name,
push-to-main, environment) and job-permission override, restore-key and key
length caps, findings cap, ops-cap coverage gap, deterministic ordering,
schema-valid envelope + registered category), `static --help` listing the
cache-poisoning check, `python3 pipewatch.py audit --json .`
(0 findings, exit 0) and `python3 scripts/gate_report.py <report.json>`
(0 blocking) on this repo.

---

## Addendum 12 (Dec 22 2026) — PW-I5: secrets handling (inherit, overprovisioned, unredacted fromJSON)

New static check `_check_secret_exposure`, one rule family `PW-SEC-*`
emitted by `static` and `audit`. Three groups: `secrets: inherit`,
overprovisioned secret `env:`, and unredacted `fromJSON`/direct secrets
reaching a `run:` block.

### Category (taxonomy is controller-owned)

`secret-exposure` is already registered (currently `used_by:
["tokenwatch"]`). The vendored `categories.json` was **not** edited; the
upstream change to request from the controller is adding `pipewatch` to
that slug's `used_by`.

### Rule semantics

- **`secrets: inherit`** on a job: every caller secret is handed to the
  callee. `HIGH` when the callee is not a local workflow, `MEDIUM` when it
  is `./.github/workflows/...` (still overprovisioned, but the blast radius
  is this repository's own workflow code). An unresolved callee
  (`uses: ${{ inputs.workflow }}`) or a missing `uses:` is treated as
  remote (conservative). The finding names the job and the callee.
- **Overprovisioned secrets** (provable cases only):
  - a workflow- or job-level `env:` value that reads `secrets.*` is
    exported to every step in scope, including third-party actions;
  - a step `env:` secret handed to a third-party action.
- **Unredacted `fromJSON`**: `fromJSON(secrets.X)` or
  `fromJSON(needs.*.outputs.*)` interpolated into `run:` directly, or
  assigned to an env var that the shell expands (`$VAR` / `${VAR}`).
  Severity: `HIGH` when secret-derived (`fromJSON(secrets.*)` or a direct
  `${{ secrets.X }}` in `run:`), `MEDIUM` for `fromJSON(needs.*.outputs.*)`
  (an output is not necessarily secret, but when it carries secret JSON its
  individual values are not individually masked). One merged finding per
  step, with the step name and the expressions in the evidence.

### Judgment calls

- **`secrets: inherit` moved out of `_check_permissions`.** It used to be a
  `PW-PERM`/`permission-misconfig` MEDIUM finding; it is now owned by
  `PW-SEC` so the same condition is never reported twice. `_check_permissions`
  is otherwise unchanged.
- **Job-level env is included** alongside workflow-level env: it is
  exposed to every step in the job exactly like workflow-level env is to
  every step in the workflow. Both are `MEDIUM`; the location distinguishes
  them (`path` vs `path::job`).
- **Third-party action** = a non-local `uses:` outside the GitHub-owned
  `actions/` and `github/` owners (case-insensitive). `docker://` images
  are third-party. `actions/setup-*` and `actions/upload-*` are covered by
  the `actions/` owner, so the "known setup/upload action" exemption needs
  no version-dependent allowlist. Local `./...` refs and unresolved
  `uses:` expressions are not flagged (ownership cannot be proven).
- **`with:` mappings are deliberately out of scope** for the third-party
  rule. Many legitimate actions take a token as an input; the `env:` case
  is the one where the whole process environment is readable by the action.
- **Env values must actually reach the shell.** A `fromJSON` env var that
  the step's `run:` never references is not reported. Effective env
  precedence is workflow < job < step, like GitHub, and the evidence says
  which scope supplied the variable.
- **`fromJSON` in `with:` or in a non-`run` step is not reported** -- it is
  an action input, not a shell expansion.
- **Dedupe with PW-09**: `static_analysis` passes the step locations already
  reported by `_check_script_injection` into `_check_secret_exposure`; a
  step with an injection finding is never also a secret-exposure finding.
  Called on its own (tests), the check takes an empty suppression set.
- **Deterministic and bounded**: findings are sorted by
  (path, job, step index, rule group) before IDs are assigned, so dict
  order cannot change the output. Expressions are scanned linearly
  (`${{` ... `}}` by `find`, `fromJSON(` arguments by balanced-paren scan),
  the secret-access and needs-output patterns are bounded and
  backtracking-free, the displayed expression is capped at 300 chars, at
  most 5 expressions appear per finding, and findings are capped at 100
  with a truncation note on the last one. `_STEP_FIELDS`/`hash_step()` are
  untouched, so baseline fingerprints do not change.

### Residual risks

- Static only: whether a secret is actually set, what a `fromJSON` blob
  contains, and whether an action is malicious at run time are not
  knowable offline.
- `secrets: inherit` is flagged even when the callee is trusted; the
  severity split is the only differentiation.
- A third-party action receiving a secret through `with:` rather than
  `env:` is not reported by this rule.
- Masking is best-effort: a direct secret in `run:` is still reported even
  though GitHub masks the exact value, because transformed/partial values
  are not masked.
- `env:` indirection through a file (`$GITHUB_ENV`) or a composite action's
  internals is not followed.
- The suppression with PW-09 means a step that is both injectable and
  secret-exposing is reported once, as injection; the secret context is
  visible in that finding's evidence only if the injection expression
  itself includes it.

### Version

Stays 0.9.0, following the same convention as PW-I2/PW-I3/PW-I4.

### Verified

`python3 -m pytest -q` (full suite; new tests cover inherit remote
(HIGH)/local (MEDIUM)/unresolved, workflow- and job-level secret env,
third-party step env secret incl. `docker://`, first-party setup and local
action safe cases, fromJSON secret (HIGH) and needs output (MEDIUM) in
`run:`, fromJSON through step/workflow env, env unused in run, fromJSON in
`with:`, nested fromJSON arguments, direct and bracket secret access,
merged direct+fromJSON finding, checkout `with:` token safe, plain masked
env-secret safe, needs output without fromJSON safe, PW-09 dedupe,
deterministic ordering, hostile unclosed scalar, schema-valid envelope +
registered category), `python3 pipewatch.py audit --json .` (0 findings,
exit 0) and `python3 scripts/gate_report.py <report.json>` (0 blocking) on
this repo.

---

## Addendum 13 (Dec 23 2026) — PW-I5 review follow-up (CONCERNS)

An independent review of Addendum 12 returned CONCERNS. All items are
fixed in the working tree; this addendum supersedes the conflicting
sentences in Addendum 12 (they are left in place as history).

### 1. Dedupe narrowed to the same vector

The old dedupe suppressed every `PW-SEC` step finding when `PW-09` had any
finding on that step, so a step with a tainted `TITLE` env lost a distinct
`TOKEN` secret env (third-party action) or a distinct `fromJSON` in `run:`.
`_check_secret_exposure` no longer takes a suppressed-location set. It
computes PW-09's vectors for the step itself -- run expressions containing a
dangerous context, and tainted step env var names -- and suppresses only:

- a run expression that is the *same* expression (whitespace-collapsed,
  lowercased), and
- a step-scope env var that is the *same* tainted var.

A distinct vector in the same step is always kept. Regression tests cover
both review repros plus the same-expression dedupe case.

### 2. Near-linear hostile cost

`_run_references_var` rescanned the whole `run:` string per env var
(env-vars x run-length). Replaced by `_shell_var_refs(text)`, one pass per
shell syntax over `run:`, then a set lookup per var. A work-counter test
asserts `_shell_var_refs` is called once per step, not once per env var.
Measured with the review's shape (`"${" * 100000` and 5000
`fromJSON(secrets.C)` env vars): 18.7 s before, 0.036 s after.

### 3. Bracket access for needs outputs

`_NEEDS_OUTPUT_RE` now accepts `.name` or `['name']` for every component:
`needs['build'].outputs.matrix`, `needs.build.outputs['matrix']` and the
fully bracketed form all match, consistent with `secrets[...]`. Tested.

### 4. Windows shell expansions

A fromJSON env var is now also considered reached when `run:` expands it as
`$env:CFG` (PowerShell) or `%CFG%` (cmd). All three syntaxes (plus
`$VAR`/`${VAR}`) are collected in the same single pass. Tested.

### 5. `${{ env.CFG }}` interpolation

`env.CFG` inside a `run:` expression now counts as a reference to `CFG`, so
a fromJSON-secret env var interpolated by GitHub (not just expanded by the
shell) is flagged. Tested.

### 6. Every category per expression

Classification no longer uses an `elif` chain. One expression can be
recorded as direct-secret, fromJSON-secret and fromJSON-needs at once, so
`${{ secrets.A || fromJSON(needs.b.outputs.c) }}` stays HIGH and its
evidence lists both facts. Tested.

### 7. Expression cap naming

The constant is `_MAX_SECRET_EXPRS_PER_GROUP` (was
`..._PER_FINDING`): the cap is 5 per evidence group, and a finding has up
to three groups (direct, fromJSON secret, fromJSON needs), so up to 15
expressions can appear. The Addendum 12 sentence saying "at most 5
expressions appear per finding" is superseded by this one.

### 8. Non-string env values shadow

Any env value now shadows the outer scope; non-strings are stored as an
empty string for scanning. `job env CFG: 123` therefore hides a
workflow-level `CFG`, matching GitHub's stringification, instead of
producing a HIGH that cites the shadowed workflow value. Tested.

### 9. Quote-aware expression scan

`_iter_expressions` uses `_expr_close`, a quote-aware forward scan: a
`}}` inside a quoted expression string (`${{ format('}}', secrets.X) }}`)
no longer truncates the expression. `''` is treated as an escaped quote
inside a single-quoted string. Still one linear pass. Tested.

### 10. Cap/truncation test

A test builds `_MAX_SECRET_FINDINGS + 1` findings and asserts the cap and
the truncation note on the last finding.

### 11. Taxonomy

The controller owns `categories.json`; gossamer-suite and its taxonomy
were left untouched.

### Residual risks (updated)

- The Windows forms are heuristics: `%Y%` inside a bash `date` format or
  `printf` string could be read as a cmd env reference when an env var of
  that name is a fromJSON secret. Env var names are matched case-
  sensitively, while PowerShell env vars are case-insensitive.
- Everything else from Addendum 12 stands.

### Version

Stays 0.9.0.

### Verified

`python3 -m pytest -q` (425 passed: both review repros, same-expression
dedupe, work counter, bracket needs access x4, Windows forms x2, env
context interpolation, direct-secret-stays-HIGH, non-string shadow, quoted
close, finding cap), the measured hostile-input timing above,
`python3 pipewatch.py audit --json .` (0 findings, exit 0) and
`python3 scripts/gate_report.py <report.json>` (0 blocking) on this repo.



## Addendum 14 (Dec 23 2026) — PW-I6: unsound conditions (contains / ternary / always / ==)

New static check `_check_unsound_conditions`, one rule family `PW-COND-*`
emitted by `static` and `audit`. It owns the `if:` sink: a condition that
decides whether privileged work runs is a security decision, and several
common shapes are not sound gates.

### Category (taxonomy is controller-owned)

The registered `script-injection` slug was chosen over `pull-request-target`.
The failure is the same trust failure as script injection: an
attacker-influenced value reaches executable logic (the runner evaluates the
condition expression), and the attacker can influence which privileged work
runs. `pull-request-target` is narrower -- it is specifically about
`pull_request_target` checking out PR head code -- while an unsound condition
can gate privileged work under any trigger. `script-injection` already lists
`pipewatch` in `used_by`, so no taxonomy change is needed; the vendored
`categories.json` was **not** edited.

### Rule semantics

One finding per condition location (job `if:` -> `path::job`, step `if:` ->
`path::job::step[n]`, workflow-level value ternary -> `path`). Every rule
that fires is merged into that one finding; the severity is the highest
merged reason. IDs are assigned after a deterministic sort by (path, job,
step index), so dict order cannot change the output.

1. **Substring/prefix/suffix gate (HIGH privileged, MEDIUM otherwise).**
   `contains()`, `startsWith()` or `endsWith()` applied to attacker-controlled
   context: `github.event.*`, `github.head_ref`, `github.ref_name` and
   `inputs.*`. A substring test is bypassable -- `contains(head_ref,
   'release')` also matches `release-evil` -- so it must not decide whether a
   deploy/publish/release-like step, a step using `secrets.*`, or a job with
   write permissions or an `environment:` runs.
2. **Ternary precedence bug (MEDIUM).** `cond && a || b` at the same paren
   depth: GitHub expressions have no ternary operator, so when `a` is falsy
   the `|| b` fallback wins even if `cond` is true. Also applied to
   `env:`/`with:` values only when the expression reads a secret or an
   attacker-controlled context, i.e. when the fallback can change a
   security-relevant value rather than just a string.
3. **`always()` / `!cancelled()` after failures (MEDIUM).** On a step that
   uses secrets or uploads artifacts (`actions/upload-artifact`): the step
   runs after earlier failures, which may leave untrusted state behind.
4. **`==` as a privilege gate (MEDIUM).** Comparing an attacker-controlled
   value (`github.head_ref == 'main'`) decides privilege. Only reported when
   the gated work is privileged; environment-gated jobs are exempt because
   the environment's protection rules are the real gate, not the comparison.

### Judgment calls

- **Privilege is per gated thing.** A step condition is privileged when the
  job has effective write permissions (job over workflow, like GitHub), an
  `environment:`, a release trigger, a tag push, or a release/publish/deploy-
  like job or step name, or when the step uses secrets. A job condition is
  privileged on the same job facts plus whatever its steps need (the job
  condition gates them too). The name heuristic is shared with the
  cache-poisoning check (`release|publish|deploy|deployment|production`).
- **`github.ref_name` is treated as untrusted unconditionally.** It is the
  branch/tag name for push-like events and attacker-influenced wherever a
  fork can choose the name; deciding per-trigger was not worth a false
  negative. `github.ref` is deliberately *not* untrusted, so the recommended
  `github.ref == 'refs/heads/main'` protected-branch check stays clean.
- **`github.event.*` is broad on purpose**, per the roadmap requirement. Some
  event fields (e.g. `github.event.repository.full_name`) are not attacker
  shaped; the rule prefers a false positive over missing a real one.
- **`inputs.*` is included** even though `workflow_dispatch` requires write
  access: reusable-workflow callers and downstream dispatch can still feed
  attacker-influenced input.
- **Dedupe.** Within the family a vector is keyed by (rule, context) and
  counted once -- two `contains()` on the same context are one reason, and a
  context matched by both the substring and the equality rule keeps both
  reasons because they are distinct facts. Across families, PW-09 owns
  dangerous contexts in `run:`/`env:` and PW-I5 owns secret exposure; the
  condition family owns `if:`. A step can legitimately carry one finding from
  each (three distinct sinks), but no fact is repeated twice within PW-COND.
  The secret/context classifiers are the same helpers those checks use.
- **Bounded and linear.** Conditions are capped at 4096 chars; calls are
  scanned once with a quote-aware stack; operators are split in one
  quote-aware pass; a ternary needs `&&` then `||` at the same depth, so a
  parenthesized `(a && b) || c` is not flagged; context tokens are capped at
  200 chars; at most 100 findings are emitted with a truncation note on the
  last one; descriptions are capped at 1200 chars. `_STEP_FIELDS` and
  `hash_step()` are untouched, so baseline fingerprints do not change.

### Residual risks

- Static text only: whether a condition is actually attacker-reachable at run
  time depends on triggers, branch protection and GitHub's evaluation, which
  are not modeled beyond the privilege heuristics above.
- `env.*` indirection is not followed: `env: {BRANCH: ${{ github.head_ref}}}`
  then `if: contains(env.BRANCH, 'release')` is not detected.
- `needs.*.outputs.*`, `steps.*.outputs.*` and `github.event.pull_request.labels`
  style maintainer-controlled fields are treated as trusted or untrusted only
  as listed; labels are currently untrusted through `github.event.*`.
- The ternary rule is syntactic: `a && b || c` can be intentional, and a
  parenthesized grouping is the only way to prove intent statically.
- `always()` is only paired with secrets/artifact uploads; other
  after-failure hazards (cleanup deleting paths, posting comments) are out of
  scope.
- The `==` rule does not evaluate whether the compared literal is actually a
  protected branch name.

### Version

Stays 0.9.0, following the same convention as PW-I2/PW-I3/PW-I4/PW-I5.

### Verified

`python3 -m pytest -q` (full suite; new tests cover each rule's positive and
negative, privileged vs unprivileged gating, the safe `github.ref ==
'refs/heads/main'` with an environment, `startsWith` on static values,
ternary and parenthesized-ternary, `always()` with/without secrets and with an
artifact upload, `!cancelled()`, merged reasons for one condition, no repeated
vector, coexistence with PW-09/PW-I5 without duplication, separate job/step
conditions, `${{ }}` unwrapping, env-value ternaries with/without a secret,
the finding cap, deterministic ordering, hostile-scalar bounding, and a
schema-valid envelope with the registered category),
`python3 pipewatch.py audit --json .` (0 findings, exit 0) and
`python3 scripts/gate_report.py <report.json>` (0 blocking) on this repo.

## Addendum 15 (Dec 23 2026) — PW-I6 review follow-up (CONCERNS)

An independent review of Addendum 14 found the work sound, linear and
deterministic but raised concerns. All are fixed in the working tree; this
addendum supersedes the conflicting sentences in Addendum 14.

### 1. Bracket-index context spellings (false negative, fixed)

`github['head_ref']`, `github['ref_name']`, `github['event']['issue']['title']`
and `inputs['version']` bypassed every context rule while the dotted form was
flagged. `_normalize_context_access` now rewrites literal bracket keys to dot
access before matching -- the same bracket/dot equivalence the needs-output
matching (`_CTX_PART`) already uses -- and is quote-aware, so a bracket inside
a string literal is never rewritten. Parametrized tests cover all four forms
against a privileged step.

### 2. Test gaps (mutation-surviving, now killed)

Added tests that fail when each of these is removed: `github.ref_name` from
the untrusted prefixes; the environment privilege reason; the release and
tag-push privilege reasons; the job/workflow name heuristic; workflow-level
env ternary collection; job-level env ternary collection; step `with:`
ternary collection. Each mutation was applied in a throwaway copy and
confirmed to turn a test red.

### 3. Reusable-workflow `with:`/`secrets:` ternaries

Job-level `with:` and `secrets:` mappings are now scanned like `env:` (a
reusable-workflow job has no steps). `secrets: inherit` is a string and is
ignored by the mapping walk. Tested for both fields.

### 4. Ternary detection requires the real association

`_ternary_bug` now builds the precedence tree for each paren depth
(comparisons > `&&` > `||`, left-associative) and only reports a `||` whose
left operand is a `&&` node. `a || b && c || d` parses as
`(a || (b && c)) || d` and an all-literal `'x' && 'y' || 'z'` selects no
runtime value -- neither is flagged. `cond && a || b` still is.

### 5. Quote-aware context scan

`_untrusted_condition_contexts` scans only unquoted spans, so
`contains('github.event.issue.title', github.head_ref)` yields one reason
(`github.head_ref`) instead of a bogus context with a trailing quote.

### 6. Non-dict documents

`_check_unsound_conditions` goes through `_as_dict` for each document, so
`{"wf.yml": "scalar"}` returns `[]` like the other checks instead of raising
`AttributeError`. Tested.

### 7. Bounded labels

Job names, step names, action refs and env/with labels are clipped to 120
chars (`_clip`) in titles, locations and evidence; reason keys in evidence are
clipped to 300. A 100k-char `deploy...` job name produces a finding whose
title and evidence stay short. Tested.

### 8. After-failure conditions normalized

Rule 3 now evaluates the condition at after-failure time instead of matching
the literal text `always()`/`!cancelled()`:

- `always()`, `failure()`, `!cancelled()`, `cancelled() == false`,
  `cancelled() != true` and `if: true` are after-failure-capable;
- `always() == false`, `always() != true`, `cancelled()`, `success()` and
  `if: false` are not;
- an unknown result counts only when the condition mentions a status
  function, so `always() && github.ref == ...` is flagged while a plain
  `github.ref == ...` condition is not.

The evaluation models `always()`=true, `failure()`=true, `success()`=false
and `cancelled()`=false when an earlier step failed and the run was not
cancelled. Edge forms are parametrized in the tests.

**id-token design call:** `id-token: write` is deliberately not counted as a
write privilege for condition gating, consistent with Addendum 6 (it grants
no repository write access). It can mint an OIDC token, but exchanging that
token for cloud credentials normally also involves `secrets` or an
`environment`, both of which are privilege reasons here; a job with only
`id-token: write` is treated as unprivileged for PW-COND and can still get a
MEDIUM substring finding.

### 9. CLI help

`pipewatch static --help` now lists secret exposure and unsound `if:`
conditions alongside the other checks.

### Version

Stays 0.9.0.

### Verified

`python3 -m pytest -q` (479 passed), the seven mutation checks above,
`python3 pipewatch.py audit --json .` (0 findings, exit 0) and
`python3 scripts/gate_report.py <report.json>` (0 blocking) on this repo.

## Addendum 16 (Dec 23 2026) — PW-I6 second review follow-up

The re-review accepted every round-1 fix (all mutations killed) but found a
crash introduced by the ternary rewrite plus a logic bug. All are fixed in
the working tree; this addendum supersedes the conflicting sentences in
Addendum 15.

### 1. Recursion on hostile operator chains (crash, fixed)

``a && && ... `` (2000 operators, under the 4096 cap) builds a left-deep
tree thousands of levels deep; the recursive tree walks raised
``RecursionError`` and crashed ``pipewatch static --json``. ``_tree_has_ternary``,
``_tree_literals_only`` and ``_eval_status_tree`` (plus the new
``_tree_leaf_texts``/``_iter_ternary_nodes``) are now iterative explicit-stack
walks. Hostile-chain tests cover ``&&`` and ``||`` through both ``if:`` and
``env:`` values, and an ``always() && ...`` chain through the status
evaluator.

### 2. Prefix `!` inserted a spurious operand

``_build_expr_tree`` pushed the (usually empty) chunk before a prefix ``!`` as
an operand, so ``a && b || !c`` produced ``||(<empty>, !c)`` and lost the
``&&`` -- no ternary finding -- and double negation evaluated wrongly
(``!!cancelled()`` looked after-failure-capable, ``!!always()`` did not). The
chunk before ``!`` is now skipped; ``!`` applies to the next operand.
Tested with ``a && b || !c``, a realistic ``... || !cancelled()`` (both
reasons merged), and ``!!cancelled()``/``!!always()``.

### 3. Parenthesized comparisons in the after-failure evaluator

``(always() == false)`` was flagged because only depth-0 operators were
evaluated and the parenthesized comparison became an unknown atom. The body
is now unwrapped with ``_strip_outer_parens`` before evaluation:
``(always() == false)`` is not flagged, ``(cancelled() == false)`` is.

### 4. Parenthesized literals in the ternary rule

``_is_literal_operand`` strips enclosing parentheses, so
``('x') && ('y') || ('z')`` is recognized as all-literal and not flagged.

### 5. Boolean `if:` values

Unquoted YAML ``if: true`` parses as a boolean and was dropped by
``_condition_body``. Booleans are coerced to ``true``/``false``, so
``if: true`` on a secrets step is after-failure-capable (and
``if: false`` is not).

### 6. Value ternaries must select something meaningful

``_collect_value_ternaries`` checked the whole value, so a secret in only the
condition (``secrets.COND && 'a' || 'b'``) flagged although the fallback
selects plain strings. It now extracts the middle and fallback operands of
the actual ternary node (``_ternary_selected_text``) and requires a secret or
attacker-controlled context there. ``inputs.p && 'a' || secrets.B`` still
flags; ``secrets.COND && 'a' || 'b'`` does not.

### 7. Spaced access spellings

``_normalize_context_access`` also drops whitespace around ``.``/``[``/``]``
outside quotes, so ``github [ 'head_ref' ]`` and ``github . head_ref``
normalize like ``github.head_ref``. Whether GitHub's own parser accepts
that whitespace is unverified; normalization only affects matching, never
evaluation.

### 8. Count corrected

Addendum 15 said 478 tests; the suite at that point was 479. Corrected.

### 9. Linear parenthesis stripping

``_strip_outer_parens`` rescanned the whole text per stripped pair (O(n²):
~0.2 s for 2035 nested pairs). It now indexes matching pairs once with a
quote-aware stack and consumes the outer pairs from the outside in -- the
same 4078-char input takes under a millisecond. A deep-nesting correctness
test is included.

### Residual risks (added)

- The after-failure evaluator models one scenario (an earlier step failed,
  run not cancelled). Combinations with runtime contexts stay unknown and
  are only flagged when a status function is mentioned.
- `!` on malformed input (an operator with no following operand) is treated
  as applying to the next operand; the tree builder is defensive rather than
  a full expression parser.
- Spaced access normalization is a matching convenience, not evidence that
  GitHub evaluates it the same way.

### Version

Stays 0.9.0.

### Verified

`python3 -m pytest -q` (495 passed),
`python3 pipewatch.py audit --json .` (0 findings, exit 0) and
`python3 scripts/gate_report.py <report.json>` (0 blocking) on this repo.

## Addendum 17 (Dec 23 2026) — PW-I6 third review follow-up

The round-3 re-review confirmed every round-2 fix but found one ternary
regression plus three notes. All are addressed; this addendum supersedes the
conflicting sentences in Addendum 16.

### 1. Parenthesized ternaries were lost (regression, fixed)

`_condition_operands` attributed the final chunk to the depth *after* the
trailing closers, so `(a && b || c)` produced a depth-1 sequence ending in
`||` with no right operand; the tree reduced to `||(<empty>, (&& ...))` and
the `&&`-is-the-left-operand check missed it. `_condition_levels` replaces
that bookkeeping for the ternary rule: each parenthesized group is one
opaque operand at its outer level and is parsed as its own sequence inside,
so a group's trailing operand stays attached to its operator. Covered forms:
`(a && b || c)`, `d && (a && b || c)`, `(a && b || c) && d`,
`((a && b || c))`, and the env-value form
`${{ (inputs.p && 'a' || secrets.B) }}`. The old depth-0 operand splitter is
still used for the `==` rule.

### 2. Dynamic bracket keys (residual, documented)

`github[format('head_ref')]` is not normalized: the key is computed, and
pipewatch does not evaluate expressions. Static literal keys
(`github['head_ref']`) are normalized; computed ones are a residual false
negative.

### 3. Spaced status calls

`_status_atom` normalizes `always ( )` to `always()` (whitespace between the
name and empty parentheses), so `! ( always ( ) )` evaluates to false at
after-failure time instead of being flagged. The after-failure evaluator now
walks `_condition_levels`' outermost sequence, which also keeps a group as
one operand.

### 4. Non-string `if:` values

Booleans and numbers are coerced to their expression spelling, and
`_status_atom` applies GitHub truthiness to literals: numbers are truthy when
non-zero, `null` is falsy, and quoted strings are truthy when non-empty.
`if: 1` on a secrets step is therefore after-failure-capable; `if: 0` is not.
`_step_if_false` still skips statically false steps for the other checks.

### Residual risks (added)

- Computed bracket keys are not normalized (item 2).
- Truthiness of non-literal operands is unknown by design; only literals are
  evaluated.

### Version

Stays 0.9.0.

### Verified

`python3 -m pytest -q` (505 passed),
`python3 pipewatch.py audit --json .` (0 findings, exit 0) and
`python3 scripts/gate_report.py <report.json>` (0 blocking) on this repo.

## Addendum 18 (Dec 23 2026) — PW-I7: workflow command file injection ($GITHUB_ENV / $GITHUB_OUTPUT)

New static check `_check_workflow_command_injection`, one rule family
`PW-WCMD-*` emitted by `static` and `audit`. A `run:` block that writes to the
runner's per-step command files turns part of its own text into runner state
for every later step; GitHub substitutes `${{ ... }}` before the shell runs, so
a newline in an attacker-controlled value becomes an extra `NAME=value` line.
The check owns that write sink.

### Category (taxonomy is controller-owned)

The registered `script-injection` slug was chosen. The write is a shell
command receiving unsanitized user-controlled input, and the injected content
is then executed or trusted by later steps; the same trust failure as PW-09.
`script-injection` already lists `pipewatch` in `used_by`, so no taxonomy
change is needed and the vendored `categories.json` was **not** edited.

### Prefix (deviation from the roadmap's suggested family)

The roadmap sketch named the family `PW-ENV-*`, but `PW-ENV-*` is already the
runner environment drift family (`env-diff`, category `runner-drift`, README
finding-ID table). Two families emitting the same prefix would make ID
filtering ambiguous for consumers, so this family uses `PW-WCMD-*`
(workflow command). The roadmap intent -- a dedicated family for
`$GITHUB_ENV`/`$GITHUB_OUTPUT` injection -- is unchanged.

### Rule semantics

One finding per (step, write target), where a target is `$GITHUB_ENV`,
`$GITHUB_OUTPUT`, `$GITHUB_PATH`, `::set-env::` or `::set-output::`. Every
reason that fires is merged into that finding; the severity is the highest
merged reason. IDs are assigned after a deterministic sort by (path, job,
step index, target order), so dict order cannot change the output.

1. **Direct interpolation (HIGH for env/path, MEDIUM for output without a
   privileged consumer).** The written value contains an attacker-controlled
   context: `github.event.*`, `github.head_ref`, `github.ref_name`,
   `inputs.*` (the same `_dangerous_contexts` classifier PW-09 uses).
   `$GITHUB_ENV`/`$GITHUB_PATH` are HIGH unconditionally: a newline sets
   arbitrary variables (`NODE_OPTIONS`, `LD_PRELOAD`, `PATH`, ...) for every
   later step in the job. `$GITHUB_OUTPUT` is only as dangerous as its
   consumer, so it is MEDIUM until rule 3 proves privilege.
2. **Indirect through a shell variable (MEDIUM).** The value expands `$T`,
   `${T}`, `$env:T`, `%T%` or `${{ env.T }}` where `T` was populated from an
   untrusted expression -- step/job/workflow `env:`, or an in-run assignment
   `T="${{ ... }}"` earlier in the same block (`_shell_var_refs` plus the
   existing `_tainted_env` propagation, one pass per line). A multiline value
   can still inject through the expansion; the safe form is a heredoc with a
   random delimiter, not merely env indirection.
3. **Privileged output consumer (HIGH).** An `$GITHUB_OUTPUT` (or
   `::set-output::`) value is consumed by work with elevated privilege:
   `needs.<job>.outputs.<name>` or `steps.<id>.outputs.<name>` read by a job or
   step that is release/publish/deploy-like, environment-gated, or has
   effective write permissions. The producer's `outputs:` remapping is
   resolved, so `outputs: {ver: steps.meta.outputs.version}` matched against
   `needs.build.outputs.ver` still finds the write of `version`. Without a
   privileged consumer the finding stays MEDIUM.
4. **Deprecated workflow commands.** `::set-env::` is MEDIUM (the env
   poisoning channel still works on old/self-hosted runners) and
   `::set-output::` is LOW, raised to MEDIUM when a privileged consumer reads
   the named output. GitHub removed both commands for exactly this injection.

Not targets: `$GITHUB_STEP_SUMMARY` (display-only, no later step reads it as
privilege), and plain reads such as `cat $GITHUB_ENV`.

### Judgment calls

- **Write, not mention.** A target is only a vector when the reference follows
  a redirection (`>`/`>>`, quote-aware, so `>> "$GITHUB_ENV"` and
  `>> ${GITHUB_ENV}` count but `[[ a > b ]]`-style comparisons and `cat
  $GITHUB_ENV` reads do not) or is an argument to `tee`. `$env:GITHUB_ENV`
  (PowerShell) and `%GITHUB_ENV%` (cmd) are accepted; matching is
  case-insensitive because the Windows runner's env names are.
- **Heredoc handling.** `<<DELIM`, `<<-DELIM` and quoted delimiters are parsed
  line by line and their bodies are treated as data, not as commands. A quoted
  delimiter means the shell does not expand `$VAR` in the body, so only
  `${{ ... }}` (substituted by GitHub before the shell) can inject; an
  unquoted body is scanned for both. A constant body with no interpolation is
  not flagged, which is the documented safe form.
- **Comments are stripped** (quote-aware `#`), so a commented-out write is not
  a finding.
- **Dedupe.** Within the family, reasons are keyed by (kind, vector): the same
  context written twice is one reason, and direct + indirect in one write is
  one finding with both reasons and the highest severity. Across families,
  PW-09 owns generic `run:`/`env:` interpolation, PW-I5 owns secret exposure,
  PW-COND owns `if:`, and PW-WCMD owns command-file writes -- each family
  reports its own sink exactly once, the same policy as PW-COND (a step can
  carry one finding from each, no family repeats another's reason).
- **Privilege heuristics are shared** with the cache-poisoning and condition
  checks (`_job_privilege_reasons`, `_step_privilege_reasons`,
  `_CACHE_PRIVILEGED_NAME_RE`), so "deploy/publish/release-like" means the
  same thing everywhere.
- **Bounded and linear.** Each command group is split once; target matches
  are jumped between with the regex engine (bounded 64-char lookback for the
  redirect/tee operand), at most 8 writes are analysed per group, value text
  is capped at 4096 chars per write, reasons at 20 per vector, and brace
  accumulation at 8192 chars. Heredoc bodies are consumed once; variable/
  context tokens are capped at 200 chars; reasons are clipped at 800 chars
  in evidence and descriptions at 1200; at most 100 findings are emitted with
  a truncation note on the last one. `_STEP_FIELDS` and `hash_step()` are
  untouched, so baseline fingerprints do not change. See Addendum 19 for the
  measured 1 MiB adversarial timings.

### Residual risks

- Static text only: whether a value is truly attacker-reachable depends on
  the trigger and GitHub's evaluation, which are not modeled beyond the
  shared privilege heuristics.
- The write target must be the literal `$GITHUB_ENV` (or siblings). An alias
  (`F=$GITHUB_ENV; echo ... >> $F`) or a non-standard mechanism (`dd
  of=$GITHUB_ENV`, `sed -i $GITHUB_ENV`) is not recognized.
- Output names are extracted from `name=value` / `name<<delim` text. A
  computed name, or a job output produced outside a step's `$GITHUB_OUTPUT`,
  can only be matched conservatively (unknown name -> all consumers of that
  step are considered).
- Shell semantics are approximated: quote-aware splitting handles the common
  POSIX forms but is not a full parser (command substitution, functions,
  `eval`, and `xargs`-style indirect writes are not followed).
- A heredoc delimiter that never appears consumes the rest of the block as
  body (as the shell would); writes after it are not seen.

### Version

Stays 0.9.0, following the same convention as PW-I2/PW-I3/PW-I4/PW-I5/PW-I6.

### Verified

`python3 -m pytest -q` (565 passed; new tests cover direct writes in every
shell spelling, env-indirect via `env:` and in-run assignment, `${{ env.T }}`,
privileged vs unprivileged output consumers, remapped job outputs, step-level
privilege, safe/quoted/unquoted heredocs, constant values, summary not
flagged, reads and commented writes not flagged, deprecated commands with and
without privilege, merged direct+indirect reasons, repeated writes, separate
targets in deterministic order, the finding cap, hostile input bounding, and a
schema-valid envelope with the registered category),
`python3 pipewatch.py audit --json .` (0 findings, exit 0) and
`python3 scripts/gate_report.py <report.json>` (0 blocking) on this repo.

## Addendum 19 (Dec 23 2026) — PW-I7 review follow-up (CONCERNS)

An independent review found the core semantics real but raised two must-fix
warnings and nine notes. All are fixed in the working tree; this addendum
supersedes the conflicting boundedness sentence and test count in
Addendum 18.

### 1. Quadratic CPU blowup (availability/DoS, fixed)

`_wcmd_writes` rescanned the growing prefix for every `$GITHUB_*` match and
`consider` rescanned the growing value for every write. `_wcmd_writes` now
jumps between target matches with the regex engine, inspects a bounded
64-char window for the redirect/tee operand, and finds the first `tee` once
per stage. The collector caps writes per command group (8), reasons per
vector (20), value text analysed per write (4096 chars) and brace
accumulation (8192 chars), so a hostile block is linear with a small
constant. Measured here: the 1 MiB `">> $GITHUB_ENV " * n` line takes
~0.06 s (it was 0.82 s at 2000 tokens and scaled quadratically), a 1 MiB
`$GITHUB_ENV ` ref-spam line ~0.11 s, and a plain 1 MiB line ~0.04 s.
Regression tests assert both < 1 s wall time and the work counter (at most
8 dangerous-context scans for the whole 1 MiB redirect-spam line).

### 2. Heredoc bodies attached to every write on the line (fixed)

Heredoc bodies are attributed to the command group that owns the opener
(tracked by the opener's offset). `echo "v=1" >> $GITHUB_OUTPUT && cat
<<EOF ... EOF` no longer reports the fabricated output, and the same shape
for `$GITHUB_ENV` is clean; a body written by its own `cat >> $GITHUB_ENV`
still flags.

### 3. Content after the redirect target (fixed)

The write value is now the whole simple command with the target ref removed,
so `echo >> $GITHUB_ENV "X=${{ ... }}"` and
`tee -a $GITHUB_ENV <<< "${{ ... }}"` are analysed.

### 4. Continuations and brace groups (fixed)

Backslash-newline continuations are joined before analysis (shell
semantics: the pair disappears), and brace-group text is accumulated across
lines, so `{ echo "X=${{ ... }}"; } >> $GITHUB_ENV` and its multiline form
carry the grouped value into the write.

### 5. Single-quoted variables (fixed)

Shell-variable and env-ref extraction runs on text with single-quoted spans
removed (`_strip_single_quoted`); double-quoted spans are kept because the
shell expands inside them. `echo 'X=$T' >> $GITHUB_ENV` with a tainted `T`
is clean.

### 6. `env.T` outside `${{ }}` (fixed)

`env.<name>` refs are collected from expression bodies only
(`_iter_expressions`), so the literal text `env.T` is not treated as an
expansion.

### 7. Stale taint (fixed)

A shell assignment always replaces the local taint state: `T="safe"` clears
an earlier taint and shadows outer env taint, while `T=$U` re-taints from
`U`.

### 8. Path suffix (fixed)

`$GITHUB_ENV.tmp`, `${GITHUB_ENV}.tmp` and `$GITHUB_ENV/extra` name different
files and are no longer treated as the command file.

### 9. Job display names (fixed)

`_job_privilege_reasons` now considers `jobs.<id>.name` alongside the
workflow name and the job key, so `name: Deploy to production` grants
privilege in PW-WCMD (and in the other families that share the helper).

### 10. printf output names (fixed)

Literal `\n`/`\r`/`\t` escapes are treated as line boundaries when extracting
output names, so `printf "ver1=...\nver2=...\n"` yields both names.

### 11. Self-inconsistent remediation (fixed)

The documented random-delimiter multiline pattern is now actually safe: a
tainted variable expanded only between a `NAME<<DELIM` opener and a matching
closing line is not reported when the delimiter is dynamic (a shell variable
or command substitution that is not itself tainted) or a long literal with a
digit. A constant delimiter (`EOF`) stays MEDIUM because the value can
contain it, which is exactly why GitHub recommends a random one.

### 12. Docs

The Addendum 18 boundedness sentence and test count are corrected, and this
addendum records the per-issue fixes.

### Residual risks (added)

- The 64-char lookback before a target ref is a heuristic: a redirect
  separated from its operand by more than 64 chars would be missed (not
  realistic shell).
- Values longer than 4096 chars are analysed only up to the cap.
- A `$GITHUB_ENV` reference inside single quotes is still treated as a
  target (pre-existing edge; the shell would not expand it).
- The path-suffix check is textual: an alias variable holding the same path
  is not resolved.

### Version

Stays 0.9.0.

### Verified

`python3 -m pytest -q` (565 passed; 60 new collected tests over the 505
baseline -- 59 static + 1 schema), `python3 pipewatch.py audit --json .`
(0 findings, exit 0) and `python3 scripts/gate_report.py <report.json>`
(0 blocking) on this repo.

---

## Addendum 20 (Dec 23 2026) — PW-I8: shell-check of `run:` blocks

New static check `_check_shell_hygiene`, one rule family `PW-SH-*` emitted by
`static` and `audit`. It inspects each GitHub Actions `run:` block for shell
constructs that execute or destroy without needing a `${{ ... }}`
interpolation, and an optional external `shellcheck` backend can be requested
with `--shellcheck` (or `PIPEWATCH_SHELLCHECK=1`). The backend never runs by
default.

### Category (taxonomy is controller-owned)

`script-injection` is the registered slug for every reason except sudo-only
findings, which use `permission-misconfig`: "user-controlled input reaches a
shell command unsanitized" describes remote-code pipes, eval, unquoted
destructive expansion and cd injection, while sudo is a privilege-scope
surface, not an injection. A merged finding takes `script-injection` as soon
as it carries any non-sudo reason. Both slugs already list `pipewatch` in
`used_by`, so the vendored `categories.json` was **not** edited.

### Rule semantics

One finding per step, merging every reason by `(kind, vector)`; the severity
is the highest merged reason and the evidence lists them all. Findings are
sorted by (path, job, step index) before IDs are assigned.

1. **Remote-code pipe (HIGH).** A download command (`curl`, `wget`, `fetch`,
   `http`, `iwr`/`irm`/`Invoke-WebRequest`/`Invoke-RestMethod`,
   `Start-BitsTransfer`) in one pipeline stage followed by an interpreter
   stage (`bash`, `sh`, `zsh`, `dash`, `ksh`, `fish`, `python*`, `perl`,
   `ruby`, `node`, `php`, `iex`/`Invoke-Expression`, `powershell`, `pwsh`).
   `curl ... -o - | sh` is the same pipeline. Prefix commands (`sudo`,
   `env`, `xargs`, ...) are skipped, so `curl x | sudo bash` is caught. A
   download inside `<( )`, `$( )`, `( )` or a backtick argument of an
   interpreter is the same vector (`bash <(curl ...)`,
   `iex (irm ...)`, `bash -c "$(curl ...)"`). The reason names the pipe
   (`pipe: curl | bash`).
2. **eval (MEDIUM, HIGH when untrusted).** `eval`/`iex`/`Invoke-Expression`
   whose argument expands a variable (outside single quotes), contains a
   command substitution, or interpolates an expression. HIGH when the
   expanded variable is tainted (env scope or an earlier in-run assignment),
   when the expression is a dangerous context, or when the substitution
   contains a download command.
3. **Unquoted expansion in a destructive command (MEDIUM).**
   `rm`, `rmdir`, `mv`, `cp`, `chmod`, `chown`, `shred`, `dd`, `truncate`,
   and `find` with `-delete`/`-exec rm`: any argument with `$VAR`, `${VAR}`,
   `$@`/`$*`/`$1` outside quoting. `"$VAR"` and `'$VAR'` are not flagged
   (quoted expansion does not word-split or glob).
4. **sudo (LOW).** `sudo`/`doas` at command position (after assignments,
   keywords and prefixes). On self-hosted runners it is a privilege
   escalation surface; on hosted runners it mostly widens the blast radius.
5. **cd injection (HIGH), deduped against PW-09.** `cd`/`pushd` into a
   directory that is tainted *within the run block*
   (`DIR="${{ github.event... }}"; cd "$DIR"`). The exact expression or
   tainted env var already reported by PW-09 is skipped: PW-09 owns direct
   `${{ }}` interpolation and tainted env scopes, so a plain
   `cd ${{ ... }}` produces one finding, from PW-09.
6. **Optional shellcheck backend (MEDIUM).** With `--shellcheck` (or the env
   var), `shellcheck -f json -s bash -S error -` runs once per `run:` block
   when the binary exists; only `level == "error"` rows are mapped, capped
   at 20 reasons per block and 100 rows per invocation. A missing binary is a
   report warning ("built-in shell checks still ran"), never a crash and
   never a silent clean. Timeouts (5 s per block, 30 s total), OSError,
   non-JSON output and oversized blocks (> 64 KiB) are warnings too.

### Judgment calls

- **Heredoc bodies are data.** The check iterates `_iter_heredoc_lines`, so a
  heredoc body is never read as commands. `bash <<EOF ... EOF` is therefore
  not analyzed as shell (documented residual risk).
- **Expressions are masked before shell parsing.** GitHub substitutes
  `${{ ... }}` before the shell runs, so each becomes one opaque word
  (`__PWEXPRn__`); rules that need the body look it up by index. This keeps
  `cd ${{ a.b }}` from being split into four words.
- **Quote-aware splitting, not a shell parser.** Groups are split on
  `&&`/`||`/`;`/`&`, stages on `|`/`|&`, words on unquoted whitespace. `&`
  split also cuts `2>&1` redirects, which is harmless for these rules.
- **Pipeline heuristics.** Any interpreter stage after a download stage in
  the same group counts, even with an intervening filter (`curl x | jq . |
  bash`). This is deliberately conservative; treating it as remote code is
  the safe direction.
- **Merged findings stay bounded.** Reasons are capped at 20 per step,
  texts at 5 per reason, analyzed stage text at 4096 chars, eval argument at
  2048 chars, words at 200 per stage, arguments at 40 per command, and
  findings at 100 with a truncation note. `_STEP_FIELDS`/`hash_step()` are
  untouched, so baseline fingerprints do not change.

### Residual risks

- Static, textual shell understanding: functions, aliases, `source` of a
  downloaded file, obfuscated commands (`c""url`, base64), and indirect
  download-to-exec (`curl -o x; chmod +x x; ./x`) are not detected.
- Taint is local to one `run:` block plus the step/job/workflow env scopes;
  values produced by earlier steps (`$GITHUB_OUTPUT`, files) are not
  followed.
- The unquoted-expansion rule flags any unquoted var in a destructive
  command, even a harmless `rm -f $KNOWN_FILE`; MEDIUM is intentional.
- sudo is reported from the text, not from whether the runner actually
  allows passwordless sudo.
- Shellcheck analyzes the script with expressions masked; it cannot know
  what an expression expands to, and only error-level rows are used.

### Version

Stays 0.9.0, following the same convention as PW-I2 through PW-I7.

### Verified

`python3 -m pytest -q` (638 passed, 1 skipped -- the real-shellcheck test is
skipped when the binary is absent; 74 new collected tests over the 565
baseline: 73 in tests/test_shell_checks.py (72 passed + that conditional
skip) and 1 schema-envelope test), `python3 pipewatch.py audit
--json .` (0 findings, exit 0) and `python3 scripts/gate_report.py
<report.json>` (0 blocking) on this repo.

---

## Addendum 21 (Dec 23 2026) — PW-I8 review follow-up (CONCERNS)

An independent review of Addendum 20 found the family real and bounded but
raised six warnings and four notes. All are fixed in the working tree; this
addendum supersedes the conflicting sentences in Addendum 20 (left in place
as history).

### 1. `|&` and `2>&1` (fixed)

Command groups were split on `&&`/`||`/`;`/`&` before stages were split on
`|`/`|&`, so the `&` in `|&` or `2>&1` cut the line first and the interpreter
was never seen as a pipeline stage. Groups are now split on `&&`/`||`/`;`
only; stages split on `|&`/`|`. A bare `&` (backgrounding) is no longer a
command separator -- background commands on one line are analyzed as one
stage, a deliberate tradeoff for correct pipe/redirect handling. Tests cover
`curl x |& bash` and `curl x 2>&1 | bash`.

### 2. Prefix options (fixed)

`_sh_command` stopped at the first non-prefix word, so `sudo -E bash`,
`xargs -0 bash`, `env -i bash` and `sudo -u root bash` resolved the command
to an option (or its value). Prefix options are now skipped, and
`_SH_PREFIX_ARG_OPTS` lists the per-prefix options that consume the next
word (`sudo -u root`, `nice -n 5`, ...). Evidence now names the real command
(`sudo: bash`, not `sudo: -e`). All four forms are tested as HIGH pipes.

### 3. Multiline pipeline continuation (fixed)

A line ending in a bare `|`, `|&`, `||` or `&&` continues on the next line
in the shell, but only backslash-newline was joined. `_sh_logical_lines`
joins a trailing unquoted continuation operator across lines (heredoc bodies
stay attached to their opener). Tested with `curl ... |` + newline + `bash`.

### 4. Download in a subshell/substitution source (fixed)

`_sh_stage_download` recognizes a download behind `(`, `$(`, `` ` `` and
`<(` markers anywhere in a stage, and the pipeline-source state is carried
across `;` only while a `{`/`(` group is still open (`_sh_unclosed_group`).
`(curl x) | bash`, `$(curl x) | bash`, `{ curl x; } | bash` and
`echo $(curl x) | bash` are HIGH; `echo curl | bash` and
`curl x; bash script.sh` stay clean.

### 5. Cross-process determinism (fixed)

`_shell_var_refs` returns a set, and the first tainted source was taken from
set order, so evidence flipped between sources under different
`PYTHONHASHSEED` values. Refs are sorted before selection. A subprocess test
runs the CLI with six seeds and asserts one distinct evidence string.

### 6. In-run taint gaps (fixed)

- `export CMD=...`, `local CMD=...`, `declare -x CMD=...` are now tracked:
  declaration keywords and their options are skipped before assignments.
- An assignment from a download substitution (`X=$(curl ...)`) taints the
  variable, so `eval "$X"` is HIGH, not MEDIUM.
- `eval "$@"` / `eval "$1"` are eval of a variable (`_shell_param_refs`
  includes `$@`/`$*`/`$1`-`$9`), MEDIUM, instead of CLEAN.

### 7. Evidence cosmetics (fixed)

Special parameters are rendered once (`rm -rf $@`, not `$$@`), `$(` and
backticks render as `$(...)`/`` `...` ``, sudo evidence names the resolved
command, and substitution evidence keeps the written marker
(`iex (irm ...)`, `bash <(curl ...)`, `bash $(curl ...)`).

### 8. find / destructive judgment calls (judged)

- Fixed the false positive: `find $DIR -name '-delete'` is no longer a
  delete action -- `-name` and the other value-taking predicates skip their
  value.
- Fixed the false negative within this rule's scope: `-exec` now recognizes a
  destructive binary and an interpreter running `rm`
  (`find $DIR -exec sh -c 'rm -f {}' \;` is flagged because `$DIR` is
  unquoted).
- `find ... -exec rm {} +` with no unquoted expansion is still not flagged:
  the rule is about unsafe expansion, not about deletion being present at
  all (a deliberate workflow-authored delete is not a vulnerability signal),
  so the `-exec` recognition only matters when a variable is also unquoted.
- `rm -rf $(cat list)` and backtick forms are now flagged as unquoted command
  substitution in a destructive command.

### 9. Dead constant (fixed)

`_MAX_SH_TEXT_CHARS` was unused and is removed.

### 10. Non-dict shellcheck rows (fixed)

`_shellcheck_reasons` skips rows that are not dicts, so a mocked or future
backend row can never raise `AttributeError`; a test feeds strings, `None`,
an int and one valid row.

### Residual risks (added)

- Bare `&` backgrounding on one line is not split into separate commands.
- Continuation joining is operator-based (`|`, `|&`, `||`, `&&`); a line
  ending in a lone `\` is already handled by the heredoc iterator.
- Prefix option handling is a per-prefix allowlist: an unknown option that
  takes a value can still hide the command behind it.
- `-exec` recognition is a bounded 12-word lookahead.

### Version

Stays 0.9.0.

### Verified

`python3 -m pytest -q` (667 passed, 1 skipped -- the real-shellcheck test;
103 new collected tests over the 565 baseline: 102 in
tests/test_shell_checks.py and 1 schema-envelope test), `python3
pipewatch.py audit --json .` (0 findings, exit 0) and `python3
scripts/gate_report.py <report.json>` (0 blocking) on this repo.

---

## Addendum 22 (Dec 23 2026) — PW-I8 round-2 re-review (three narrow items)

The round-2 re-review verified all ten Addendum 21 fixes except a narrow part
of the multiline item, plus two related cases. Fixed in the working tree.

1. **`|&` continuation.** `_sh_continues` joined a line ending in `|`, `||`
   or `&&` but not `|&` (its last char is `&`). It now treats a trailing
   unquoted `|&` like `|`, so `curl x |&` + newline + `bash` is HIGH.
2. **Standalone `&`.** Round 1 dropped `&` as a separator to protect `|&`
   and `2>&1`, which lost `sleep 5 & curl x | bash`. Groups are now split by
   `_sh_group_spans`, a quote-aware scanner where `&` is a separator only
   when it is not part of `|&`, `&&`, `>&` or `&>`/`&>>`. Background commands
   on one line are separate groups again, and `curl x & bash script.sh`
   stays clean (no fake pipe). `curl x | bash & echo done` stays HIGH.
3. **Backtick evidence.** The substitution reason always closed with `)`,
   producing ``substitution: bash `curl ...)``. A backtick match now closes
   with a backtick (``substitution: bash `curl ...` ``); `<(`, `$(` and `(`
   forms keep the `)`.

### Version

Stays 0.9.0.

### Verified

`python3 -m pytest -q` (673 passed, 1 skipped -- the real-shellcheck test; 6
new tests: `|&` continuation, three background-separator pipe cases, the
background non-pipe, and backtick evidence), `python3 pipewatch.py audit
--json .` (0 findings, exit 0) and `python3 scripts/gate_report.py
<report.json>` (0 blocking) on this repo.

---

## Addendum 23 (Dec 23 2026) — PW-I9: Ed25519 baseline signatures

Detached OpenSSH signatures for `.pipewatch_baseline` (`.pipewatch_baseline.sig`,
namespace `file`), verified with `ssh-keygen -Y verify` against an
allowed-signers anchor. `ssh-keygen` is the crypto backend, so no Python
dependency is added. This is the in-tool check the suite's baseline-trust
policy (Ed25519 primary, HMAC legacy) reserved as PW-I9.

### Policy (fail closed)

- Signature present + anchor configured: it must verify, else exit 2.
- Signature present + no anchor: exit 2 (a signature that cannot be checked
  is not evidence).
- No signature + anchor: warning; `--require-signature` turns it into exit 2.
- No signature + no anchor: behavior unchanged (HMAC/plain-text rules as
  before).
- Anchor resolution: `--allowed-signers`, then `PIPEWATCH_ALLOWED_SIGNERS`,
  then `<repo>/.github/allowed_signers` when it exists. An explicitly
  configured but missing anchor is a loud refusal, not a silent disable.
  Identity: `--signer-identity`, default the first principal in the anchor.
- `ssh-keygen` missing while a signature needs checking: explicit refusal
  (only then -- no signature means no crypto backend needed).
- The signature path is inspected with `lstat`: a broken symlink, directory
  or FIFO is refused (a FIFO never blocks because it is refused before open).

### Single read, no TOCTOU

The baseline is read once through `_read_bounded_regular` (lstat ->
`O_NOFOLLOW`/`O_NONBLOCK` open -> fstat dev+inode comparison -> bounded read;
64 KiB cap, 16 KiB for the signature, 256 KiB for the anchor). The exact bytes
that `ssh-keygen` verifies (via stdin for the baseline, private temp files for
the signature and anchor) are the bytes decoded and parsed afterwards --
there is no second read an attacker could race.

### HMAC interaction

Without a verified Ed25519 signature, HMAC handling is exactly as before
(v2 whole-document, v1 deprecated, plain-text refused when the key is set).
Once Ed25519 verifies, HMAC is advisory: a legacy HMAC that cannot be checked
because `PIPEWATCH_HMAC_KEY` is unset only warns. A present HMAC that is
*wrong* while the key is set still exits 2 -- the signature does not excuse a
failed HMAC. A plain-text baseline with the key set but a verified signature
warns instead of refusing.

### CLI

`--allowed-signers`, `--signer-identity` and `--require-signature` are on
`scan`/`audit` (which load the baseline) and accepted on
`pin-audit`/`static`/`env-diff` for a uniform interface. `pipewatch sign
FILE [--key PATH]` creates `FILE.sig` with `ssh-keygen -Y sign`; the key path
defaults to `PIPEWATCH_SIGNING_KEY` then `~/.ssh/id_ed25519`, and key material
is never read or printed by pipewatch. `save_baseline` removes a stale `.sig`
(after writing new baseline bytes it can never verify) and says so.

### Known limits

- A signature proves the baseline was signed by an allowed key; it does not
  add monotonic state, so an older *signed* baseline from an ancestor commit
  is still replayable by design (same as HMAC). The existing ancestor check
  and review of baseline changes remain the defense.
- `ssh-keygen` must be installed where verification runs (it is in the
  suite's CI image).

### Version

Stays 0.9.0.

### Verified

`python3 -m pytest -q` (703 passed, 1 skipped -- the real-shellcheck test;
30 new tests in tests/test_baseline_signatures.py covering round-trip,
tampered file/signature, wrong identity/namespace, replay from another
baseline, missing anchor, anchor precedence (CLI > env > repo default),
unsigned-with-anchor warn/require, HMAC v2 and legacy v1, wrong-HMAC,
Ed25519+HMAC-without-key warning, stale-signature removal on `baseline`,
missing ssh-keygen, non-regular signature paths, oversized
baseline/signature, a mid-flight file swap, and no key material in output),
`python3 pipewatch.py audit --json .` (0 findings, exit 0) and
`python3 scripts/gate_report.py <report.json>` (0 blocking) on this repo.
