# R1 workflow run report

- Plan: `docs/IMPLEMENTATION_PLAN.md`
- Release: R1 (`v0.1.0`, contract `assay/v0.1`)
- Branch: `release/r1` (same commit as `main`, `6e3fb71`)
- Commit state: acceptance headers are filled. The demo smoke test passed on 2026-11-25. The commits below are the release record. The merge and tag run after the last commit. Nothing is pushed.
- Owner gate: acceptance headers filled by Zahid Patel on 2026-11-25; demo smoke test passed on 2026-11-25

`docs/ARCHITECTURE_DESIGN.md`, `docs/solution-architecture.md`, and `docs/IMPLEMENTATION_PLAN.md` are included in the LLD-01 commit.

## Decisions for owner review

Taken recommendations are recorded in `docs/r1-workflow-progress.md`. They stayed inside the accepted packets. No new error code, readback executor, sandbox, operation id, or injection regex was added.

Still open, and not done by this workflow:

- PEP 541 transfer of the PyPI name `assay`. The recommendation is to request the transfer and, if it is not granted, pick another distribution name while keeping `import assay` and the `assay` command.
- PyPI Trusted Publishing. The merge to `main` and the annotated tag `v0.1.0` are the release-close commands below. They do not upload the package.
- Credentialed checks (Anthropic, OpenAI-compatible, keyring, container, live GitHub) stay **Not run, needs credentials**.
- The Gates 0–1 benchmark specifies a 2-vCPU Linux runner. This workspace is darwin. The reference runner was not used, and no p95 is claimed.
- R2 is blocked pending access. The Hermes adapter is not implemented.
- `report_checker` leaves leak, gap, evaluation, injection, and reassessment counts at their defaults. Filling them would invent criterion ids the packet does not name.
- `uv run mypy src packages` cannot succeed until R2 adds `packages/`. `uv run mypy src` passed.

## Acceptance headers

These headers are already pasted into the packets. Zahid Patel accepted them on 2026-11-25.

### LLD-01

> **Status:** Accepted
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-01 review r1 and r2, gpt-5.6-sol-xhigh, 2026-11-14

### LLD-02

> **Status:** Accepted
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-02 review r1 and r2, claude-opus-5-5-high, 2026-11-15

### LLD-03

> **Status:** Accepted
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-03 review r1 and r2, claude-opus-5-5-high, 2026-11-15

### LLD-04

> **Status:** Accepted
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-04 review r1 and r2, grok-4.7-xhigh, 2026-11-15

### LLD-05

> **Status:** Accepted
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-05 review r1 and r2, grok-4.7-xhigh, 2026-11-15

### LLD-06

> **Status:** Accepted
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-06 review r1 and r2, grok-4.7-xhigh, 2026-11-16

### LLD-07

> **Status:** Accepted
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-07 review r1 and confirmation, grok-4.7-xhigh, 2026-11-17

### LLD-08

> **Status:** Accepted
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-08 review r1 and r2, grok-4.7-xhigh, 2026-11-17

### LLD-09

> **Status:** Accepted
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-09 review r1 and r2, grok-4.7-xhigh, 2026-11-16

## Unit and integration results

| Packet or task | Narrow command | Result | Credentialed checks |
|---|---|---|---|
| LLD-01 | `uv run pytest -q -m "not live" tests/unit/test_errors.py tests/unit/test_actors.py tests/unit/test_results.py tests/unit/test_package_skeleton.py tests/unit/test_public_imports.py tests/unit/test_import_boundaries.py` | Passed: 295 passed in 5.38s | Not run, needs credentials |
| LLD-02 | `uv run pytest -q -m "not live" tests/unit/test_primitives.py tests/unit/test_entities.py tests/unit/test_config.py tests/integration/test_contract_primitives.py` | Passed: 320 passed in 3.71s | Not run, needs credentials |
| LLD-03 | `uv run pytest -q -m "not live" tests/unit/test_ci_secret.py tests/unit/test_signer_conformance.py` | Passed: 11 passed in 0.57s | Not run, needs credentials |
| LLD-04 | `uv run pytest -q -m "not live" tests/unit/test_store.py tests/integration/test_sqlite_store.py` | Passed: 89 passed in 14.14s | Not run, needs credentials |
| LLD-05 | `uv run pytest -q -m "not live" tests/unit/test_evidence.py tests/integration/test_evidence_resolution.py` | Passed: 169 passed in 13.62s | Not run, needs credentials |
| LLD-06 | `uv run pytest -q -m "not live" tests/unit/test_gate0.py tests/integration/test_gate0.py tests/unit/test_context.py tests/integration/test_context_resolution.py` | Passed: 37 passed in 1.23s | Not run, needs credentials |
| LLD-07 | `uv run pytest -q -m "not live" tests/unit/test_judge.py tests/unit/test_providers.py` | Passed: 79 passed in 0.76s | Not run, needs credentials |
| LLD-08 | `uv run pytest -q -m "not live" tests/unit/test_sweep.py tests/unit/test_cancellation.py tests/unit/test_gate3.py` | Passed: 29 passed in 0.74s | Not run, needs credentials |
| LLD-09 | `uv run pytest -q -m "not live" tests/unit/test_scorecard_rank.py tests/unit/test_scorecard_metrics.py tests/unit/test_scorecard_reports.py tests/unit/test_signals.py tests/unit/test_audit_selection.py tests/unit/test_audit_verify.py tests/integration/test_audit_verify.py tests/integration/test_scorecard_rank.py` | Passed: 52 passed in 2.30s | Not run, needs credentials |
| R1-56 through R1-63 | `uv run pytest -q -m "not live" tests/integration/test_r1_56_commands.py tests/integration/test_r1_57_packs.py tests/integration/test_r1_58_reference_host.py tests/integration/test_r1_59_experiment.py tests/integration/test_r1_60_ci_recipe.py tests/integration/test_r1_61_guide.py tests/integration/test_r1_62_hermes_note.py tests/integration/test_r1_63_release_notes.py` | Passed: 27 passed in 3.46s | Not run, needs credentials |

Per-task commands and review notes are in `docs/r1-workflow-progress.md`.

## Full non-live suite

Ran once after every LLD was implemented.

- Command: `uv run ruff check .`; `uv run ruff format --check .`; `uv run mypy src`; `uv run pytest -m "not live"`; `uv run pytest tests/conformance/test_schema_golden.py`; `uv run python scripts/check_dependency_licenses.py`; `uv build`
- Result: ruff check passed, ruff format passed, `mypy src` passed (103 files). `mypy src packages` was not run because `packages/` does not exist. Pytest: 1784 passed in 308.65s. Schema golden: 8 passed in 9.93s. Licence script: 44 runtime packages allowed. `uv build` succeeded. `dist/` was removed. An earlier suite attempt failed while an isolated install was compiling `cryptography` because the disk was full. That was not an assertion failure. The green run is the one above.

## Shared files

| Path | Commit |
|---|---|
| `pyproject.toml`, `uv.lock` | LLD-01 |
| `src/` | LLD-01 |
| `schemas/` | LLD-01 |
| `scripts/` | LLD-01 |
| `tests/conftest.py`, `tests/support/`, `tests/fixtures/`, and the test modules other than the four document tests below | LLD-01 |
| `docs/implementation-design/README.md` | LLD-01 |

`src/` is one import graph. `assay/__init__.py` loads the public package, so a later packet cannot own a module the earlier package already imports. Those modules are staged once, with LLD-01.

## Slice check

Each cumulative commit group passed its narrow non-live tests in `/tmp/assay-r1-prefix`, created with `git archive main` and a copy of the working tree. The copy is outside the repo. The full non-live suite ran once in the worktree and was not repeated per prefix.

The first copy left the new documents at the archive root. They were moved under `docs/` and the R1-56 through R1-63 tests were run again: 27 passed in 3.46s. The LLD-01 through LLD-09 commands in the table above passed on that tree before the move. Those tests do not read the new documents.

A later cumulative run on the same outside tree, with the product source on `PYTHONPATH`, passed through every group: LLD-01 684, LLD-02 1012, LLD-03 1082, LLD-04 1171, LLD-05 1358, LLD-06 1538, LLD-07 1641, LLD-08 1705, LLD-09 1764, and R1-57 through R1-63 1784 passed in 284.42s. The file set was the full working tree from the first group, because `src/` is shared and is staged with LLD-01.

## Packets implemented

| Packet | Path | Status | Tasks whose first packet is this one |
|---|---|---|---|
| LLD-01 | `docs/implementation-design/00-conventions-public-api.md` | Reviewed | R1-02 |
| LLD-02 | `docs/implementation-design/01-contract-config-dod.md` | Reviewed | R1-05 |
| LLD-03 | `docs/implementation-design/02-events-signing-keys.md` | Reviewed | R1-13, R1-27 |
| LLD-04 | `docs/implementation-design/03-store-projections-transactions.md` | Reviewed | R1-14 |
| LLD-05 | `docs/implementation-design/04-evidence-resolution-extraction.md` | Reviewed | R1-15 |
| LLD-06 | `docs/implementation-design/05-pipeline-verdict-failures.md` | Reviewed | R1-19 |
| LLD-07 | `docs/implementation-design/06-judge-rubric.md` | Reviewed | R1-35 |
| LLD-08 | `docs/implementation-design/07-identity-escalation-readback.md` | Reviewed | R1-25 |
| LLD-09 | `docs/implementation-design/08-scorecard-audit-ci.md` | Reviewed | R1-22, R1-23, R1-43 |

Acceptance headers are unfilled. This table is a record, not an approval.

## Code implemented

R1-01 through R1-63 are complete and uncommitted. The progress file has the path and test summary for each task. Phase 3 also changed:

- `src/assay/facades.py`: `Assessor.rank` rejects `last` together with `days` as `validation_failed` on `/last`.
- `src/assay/scorecard/rank.py`: event sequences come from `scorecard.updated` events. The module does not import `sqlite3`.
- `src/assay/pipeline/sweep.py`: a due row with no deadline is skipped.
- `src/assay/intake/shared_fetch.py`: shared-fetch entries pass their fields by name.
- Shipped-command and envelope tests match the closed operation list.
- Ruff format and the remaining lint fixes are in the test files the suite named.

The slice review of those fixes approved them. Bugbot and the Phase 3 security review had already run. Security found no medium or higher issue. Cross-slice review was skipped because the slice review returned no findings.

## Run by hand

### End-to-end demo smoke test

The only test command in this section. It covers the whole release after every design packet is implemented.

- Working directory: a new empty directory, for example `/tmp/assay-r1-demo`
- Command:

```bash
mkdir -p /tmp/assay-r1-demo
cd /tmp/assay-r1-demo
uv run --project /Users/admin/dev/assay assay init --mode persistent --tier co-located --as human:owner@example.com --json
```

- Output that means pass: one JSON object with `"schema":"assay/v0.1"`, `"operation":"init"`, `"status":"ok"`, `"mode":"persistent"`, and `"trust_tier":"co-located"`.
- Stop when that output is absent.

## Git commands

The acceptance headers are filled and the end-to-end demo smoke test passed on 2026-11-25.

Include the three accepted design documents in the LLD-01 commit.

### LLD-01

```bash
git add \
  docs/solution-architecture.md \
  docs/ARCHITECTURE_DESIGN.md \
  docs/IMPLEMENTATION_PLAN.md \
  docs/implementation-design/README.md \
  docs/implementation-design/00-conventions-public-api.md \
  pyproject.toml uv.lock src schemas scripts \
  tests/conftest.py tests/support tests/fixtures tests/unit tests/conformance \
  tests/integration \
  ':!tests/integration/test_r1_60_ci_recipe.py' \
  ':!tests/integration/test_r1_61_guide.py' \
  ':!tests/integration/test_r1_62_hermes_note.py' \
  ':!tests/integration/test_r1_63_release_notes.py'
git commit -m "$(cat <<'EOF'
Add the R1 package, shared source, and convention tests [LLD-01].

Accept the solution architecture, architecture design, and implementation plan.

EOF
)"
```

### LLD-02

```bash
git add docs/implementation-design/01-contract-config-dod.md
git commit -m "$(cat <<'EOF'
Record the contract, config, and definition-of-done packet [LLD-02].

EOF
)"
```

### LLD-03

```bash
git add docs/implementation-design/02-events-signing-keys.md
git commit -m "$(cat <<'EOF'
Record the event, signing, and key packet [LLD-03].

EOF
)"
```

### LLD-04

```bash
git add docs/implementation-design/03-store-projections-transactions.md
git commit -m "$(cat <<'EOF'
Record the store, projection, and transaction packet [LLD-04].

EOF
)"
```

### LLD-05

```bash
git add docs/implementation-design/04-evidence-resolution-extraction.md
git commit -m "$(cat <<'EOF'
Record the evidence resolution and extraction packet [LLD-05].

EOF
)"
```

### LLD-06

```bash
git add docs/implementation-design/05-pipeline-verdict-failures.md
git commit -m "$(cat <<'EOF'
Record the pipeline, verdict, and failure packet [LLD-06].

EOF
)"
```

### LLD-07

```bash
git add docs/implementation-design/06-judge-rubric.md
git commit -m "$(cat <<'EOF'
Record the judge and rubric packet [LLD-07].

EOF
)"
```

### LLD-08

```bash
git add docs/implementation-design/07-identity-escalation-readback.md
git commit -m "$(cat <<'EOF'
Record the identity, escalation, and readback packet [LLD-08].

EOF
)"
```

### LLD-09

```bash
git add docs/implementation-design/08-scorecard-audit-ci.md
git commit -m "$(cat <<'EOF'
Record the scorecard, audit, and CI packet [LLD-09].

EOF
)"
```

### R1-01, R1-04, R1-06 through R1-12, R1-16 through R1-18, R1-20, R1-21, R1-24, R1-26, R1-28 through R1-34, R1-36 through R1-42, R1-44 through R1-59

No remaining paths. Their source and tests are shared with LLD-01.

### R1-03

```bash
git add .github/workflows/ci.yml
git commit -m "$(cat <<'EOF'
Add the offline non-live CI workflow [R1-03].

EOF
)"
```

### R1-60

```bash
git add docs/r1-s1-ci-recipe.md tests/integration/test_r1_60_ci_recipe.py
git commit -m "$(cat <<'EOF'
Add the protected CI recipe without creating a repository [R1-60].

EOF
)"
```

### R1-61

```bash
git add docs/r1-guide.md tests/integration/test_r1_61_guide.py
git commit -m "$(cat <<'EOF'
Document the shipped commands and trust limits [R1-61].

EOF
)"
```

### R1-62

```bash
git add docs/r2-hermes-note.md tests/integration/test_r1_62_hermes_note.py
git commit -m "$(cat <<'EOF'
Record that the Hermes adapter is blocked pending access [R1-62].

EOF
)"
```

### R1-63

```bash
git add docs/r1-release-notes.md tests/integration/test_r1_63_release_notes.py
git commit -m "$(cat <<'EOF'
Record the unstable v0.1.0 notes without publishing [R1-63].

EOF
)"
```

### Release close

Run after every commit above.

```bash
git add docs/r1-workflow-progress.md docs/r1-workflow-report.md
git commit -m "$(cat <<'EOF'
Record the R1 workflow progress and run report.

EOF
)"
git checkout main
git merge --no-ff release/r1 -m "$(cat <<'EOF'
Merge release/r1 for v0.1.0.

EOF
)"
git tag -a v0.1.0 -m "assay v0.1.0 (assay/v0.1)"
```

## Commands for the owner

Publish, deploy, remote-repository, and paid commands the plan requires. The workflow did not run them.

- Request the PEP 541 transfer for the PyPI name `assay`.
- Configure PyPI Trusted Publishing for `v0.1.0` after the tag exists. Do not upload from this workspace until that transfer is decided.
- Live provider, keyring, container, and GitHub checks remain **Not run, needs credentials**.
