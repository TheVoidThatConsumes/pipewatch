# pipewatch — design decisions

Locked, enforced behaviors for pipewatch. Each entry states the behavior
and names the enforcing site; a change to the behavior and its site ship
together.

## Offline-first

`pipewatch audit` is fully offline. Network access (the opt-in GitHub-API
pin verification behind `--verify-shas`) is isolated in a separate module,
lazy-imported, and never reachable via the registered `gossamer audit` path.

## Schema conformance

Findings follow the shared finding-envelope schema: a `schema_version`, a
registered category slug, `PW-` finding ids, and a conformant envelope in
every output mode.

## Baseline trust

The baseline resolves to a verified full commit SHA that must be an ancestor
of HEAD. Its content is HMAC-signed (v2 whole-document; v1 accepted with a
deprecation warning) with optional detached Ed25519 signatures. A missing
baseline emits a `coverage-gap` envelope (marked `non_scored`) so an
unevaluated repository can never pass the gate as clean.

## Fallback-only `pipeline-file-change`

`pipeline-file-change` fires only when a changed pipeline file has no other
finding referencing it in the same run.

## Bounded parsing and snapshots

Pipeline files are read through bounded, non-symlink, regular-file checks.
Snapshot output redacts secret-looking values and writes 0600 atomically.

## Licensing

Apache-2.0 (code) / CC BY 4.0 (docs), matching the suite standard.
