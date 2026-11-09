# Assay Implementation Plan

Based on:

- `/Users/admin/dev/assay/docs/ARCHITECTURE_DESIGN.md`
- `/Users/admin/dev/assay/docs/solution-architecture.md`

R2 and R3 are separately releasable but not independent: they consume the R1 engine. R1 also includes the unpackaged ephemeral CI gate; R3 packages that capability as a GitHub Action.

## Git and versioning model

- Create `release/r1` from current `main`.
- Implement each numbered task as one or more atomic, passing commits.
- Merge only the completed release branch to `main`; preserve individual commits.
- Tag:
  - R1: `v0.1.0`, contract `assay/v0.1`
  - R2: `v1.0.0`, contract freezes as `assay/v1`
  - R3: `v1.1.0`, contract remains `assay/v1`
- No R1 prerelease or early-tester publication.
- Start each next release branch from the previous release tag.
- No force-pushing or broken commits. TDD happens locally, but test and implementation are committed together once green.
- R2/R3 may fix core defects, but may not add engine capabilities.

Suggested layout:

```text
src/assay/
packages/assay-mcp/
packages/assay-hermes/
action/
packs/
examples/
schemas/
tests/
  unit/
  integration/
  conformance/
  scenarios/
  live/
docs/
```

Every release branch runs:

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src packages
uv run pytest -m "not live"
uv build
```

Live Anthropic, OpenAI-compatible, keyring, container, GitHub and Hermes tests run manually/nightly and are mandatory before the relevant release.

# R1 — Engine, library and CLI (`v0.1.0`)

## R1-A — Foundation

### R1-01: Repository and packaging baseline

- Configure Python 3.11+, Hatchling, `uv`, source layout, optional extras and CLI entry point.
- Add Ruff, mypy, pytest, coverage and dependency-license checks.
- Define extras: `anthropic`, `openai`, `container`, `keyring`, `otel`.
- Acceptance: wheel and sdist build; clean virtual environment imports `assay`; `pipx` installs the CLI.

### R1-02: CI and test architecture

- Add Linux x86_64/aarch64 and macOS arm64 validation appropriate to dependency availability.
- Separate unit, integration, conformance, scenario and live markers.
- Add schema-golden, packaging and offline-install jobs.
- Acceptance: deterministic tests require no credentials or outbound services.

### R1-03: CEL compatibility spike

- Prove `cel-expr-python` compilation/type-checking on supported platforms.
- Implement the `CheckRunner` boundary and `cel-python` fallback.
- Pin conformance cases for nulls, missing fields, name collisions and `has()`.
- Acceptance: both evaluators pass the same fixture suite and report their name/version.

## R1-B — Contract

### R1-04: Shared primitives and domain models

- Implement schema versions, ULIDs, UTC timestamps, decimal strings and basis-point scores.
- Add Task, DoD, Criterion, Outcome, Evidence, Verdict, AssessmentRecord, Escalation, Signal, AuditReview, Followup, Key and Event models.
- Reserve the nullable `sealed` event section without encryption.
- Acceptance: invalid states and floating-point signed fields are rejected.

### R1-05: Configuration and effective policy

- Implement the complete configuration model from §7.16.
- Apply precedence: CLI → environment → task override → config file → defaults.
- Reject unknown or mistyped settings.
- Produce the effective configuration snapshot included in assessment records.
- Acceptance: precedence and every documented default have tests.

### R1-06: Actor identity and authorization

- Resolve actor from explicit call override, constructor default, environment and config.
- Implement the selected Python API: constructor default actor plus per-call override.
- Enforce worker/orchestrator/owner restrictions and strict mode.
- Add SSH-signed human command verification.
- Acceptance: forbidden commands fail without writing an event.

### R1-07: DoD loading and standard identity

- Support canonical and shorthand YAML.
- Assign version, author and timestamp during registration.
- Resolve built-in and entry-point packs; expand `extends`.
- Calculate immutable body and standard hashes.
- Validate declared evidence, readback requirements and ephemeral-mode restrictions.
- Acceptance: all architecture scenario YAML and malformed counterexamples behave as specified.

### R1-08: Assertion compilation

- Build the declared CEL environment and identifier rewriting.
- Compile `assert`, `when` and readback expressions at registration.
- Implement `--sample-evidence` dry-run evaluation.
- Acceptance: reserved-name collisions and typed expression errors fail before any event is written.

### R1-09: Schema generation and initialization

- Export JSON Schema 2020-12, OpenAPI and MCP tool schemas.
- Implement `assay init`, fully commented config, key setup and `.assay/.gitignore`.
- Scaffold task/template files for work type and pack.
- Acceptance: generated schemas match committed golden files.

### Contract checkpoint

- All models and examples validate.
- CLI starts and initializes a workspace.
- No storage or assessment behavior is implied by schema-only tests.

## R1-C — Storage, signing and the first vertical slice

### R1-10: Canonicalization and signing

- Implement RFC 8785 canonicalization, SHA-256 and Ed25519.
- Add file-backed keys, permissions, key IDs and create/retire events.
- Add canonicalization and cross-process signature fixtures.

### R1-11: SQLite event store

- Add migrations, WAL, timeout and append-only events.
- Implement the hash chain and genesis rules.
- Make events the source of truth.
- Acceptance: mutation, removal or reordering is detected.

### R1-12: Projections and upcasters

- Add initial projections for tasks, standards, outcomes, evidence, verdicts, escalations, keys and scorecard facts.
- Implement replay, `rebuild` and payload upcasters.
- Acceptance: deleting projections and rebuilding produces equivalent query results.

### R1-13: Atomic verdict commit

- Implement `BEGIN IMMEDIATE`, compare-and-append and preconditions.
- Sign only after reading the transaction’s chain head.
- Commit verdict, escalation, scorecard and audit events atomically.
- Acceptance: concurrent assessment fixture produces one record verdict and one escalation.

### R1-14: Evidence reference and plugin foundations

- Implement plugin discovery and conformance tests.
- Normalize and match source references safely.
- Enforce HTTPS host restrictions, redirect rules, path normalization and file-workspace containment.
- Add credential scoping and intake redaction hooks.

### R1-15: Built-in resolvers and extractors

- Resolvers: file, HTTPS, git and GitHub artifact.
- Extractors: JSON, YAML, JUnit, SARIF, CSV and text.
- Record producer and attested timestamp metadata.
- Implement extractor size limits and XML hardening.
- Acceptance: SSRF, traversal, redirect and oversized-input fixtures fail safely.

### R1-16: Task registration and cancellation

- Register tasks, DoD versions and standards.
- Check author/worker independence and judge-budget feasibility.
- Cancel tasks atomically with escalation closure and outcome withdrawal.
- Acceptance: cancellation cannot alter issued verdicts or scorecard facts.

### R1-17: Outcome intake

- Validate outcome manifests and task state.
- Implement source matching, hashing, mutable-source snapshots, redaction and idempotency conflict detection.
- Add `--assess` single-fetch path.
- Acceptance: identical replay is idempotent; changed content under the same outcome ID is refused.

### R1-18: Gates 0 and 1

- Implement all integrity, provenance, state, timestamp and budget checks.
- Resolve static/HTTP context after extraction.
- Evaluate deterministic criteria and classify evaluation errors.
- Distinguish criterion failure from Assay dependency failure.
- Acceptance: changed mutable evidence is judged from its snapshot and reports drift.

### R1-19: Signed verdict path

- Implement gate ordering, skip rules, decision derivation and assessment records.
- Include subject, effective time, chain position, trust tier and effective policy.
- Add minimal scorecard fact/rank path.
- Acceptance: one S2 fixture runs register → submit → assess → signed verdict → rank.

### R1-20: Initial export and verification

- Export the vertical-slice chain, standards, DoDs, keys and verdicts.
- Verify chain, signatures and trusted keys offline.
- Acceptance: the S2 result can be verified with the source workspace unavailable.

### Vertical-slice checkpoint

This is the architecture’s required early proof, but it is not published:

- Mutable S2 evidence and context work end-to-end.
- Gates 0–1 are reproducible.
- Signed verdict, scorecard, export and verification work.

## R1-D — Complete pipeline

### R1-21: Custom runners and sandboxing

- Implement SHA-pinned subprocess and container runners.
- Use clean environments, timeouts and supported resource limits.
- Refuse unisolated runners unless explicitly enabled.
- Record isolation level in the assessment.

### R1-22: Judge contract and provider adapters

- Define provider-neutral request/result models.
- Implement Anthropic and OpenAI-compatible extras.
- Enforce structured output and record actual sampling parameters.
- Use deterministic fakes for normal CI.

### R1-23: Gate 2 rubric behavior

- Implement presentation variants, clause scoring and confidence.
- Add truncation, token budgets, injection pre-scan and provider retries.
- Make suspected injection `open` by default.
- Acceptance: a judge instruction embedded in evidence never silently passes.

### R1-24: Gate 3 and escalation lifecycle

- Open human, policy, binding and open-rubric escalations.
- Resolve from stored results without re-running gates.
- Apply signed human identity where configured.
- Implement lazy deadline sweeps and `hold` reopening.
- Acceptance: worker/actorless reads cannot trigger signed writes.

### R1-25: Assessment failure handling

- Add bounded retries and `assessment.failed`.
- Open infrastructure escalation after configured consecutive failures.
- Preserve submitted state and avoid scorecard mutation.
- Pin first-fetch missing evidence versus later dependency loss behavior.

### R1-26: Re-assessment and verdict reissue

- Preserve the submission-time record verdict.
- Reuse unchanged context values unless `--context-live`.
- Skip executed binding outcomes and never alter scorecards.
- Open no escalations from re-assessments.

### R1-27: Verdict import

- Verify signatures against pinned keys and optional chain segments.
- Enforce idempotency and exclusivity with local record verdicts.
- Build imported scorecard facts from the signed subject.
- Acceptance: ephemeral CI verdict imports produce the same facts as local verdicts.

## R1-E — Scorecards, discovery and calibration

### R1-28: Complete scorecards

- Add delivery and discovery dimensions, count/time windows and standard segmentation.
- Calculate Wilson confidence for rates.
- Separate deadline-default outcomes and imported/local origins.
- Implement ranking and `next` hint policy.

### R1-29: Outcome signals and audit sampling

- Implement all signal kinds, withdrawal and criterion/gap attribution.
- Add deterministic audit sampling, floors and flagged/new-agent oversampling.
- Record audit reviews without changing verdicts.

### R1-30: Checker and calibration reports

- Add acceptance precision, disagreement, criterion leaks, gaps and reassessment comparisons.
- Add rubric calibration examples and agreement reports.
- Add layer-mix reporting.
- Acceptance: a reopened outcome changes post-acceptance metrics but not first-pass acceptance.

### R1-31: Discovery workflow

- Implement non-gating KPI handling, discovery scorecards and followup proposals.
- Add `followup ack`.
- Acceptance: S3 misses its KPI, is accepted on learning criteria and emits a followup.

## R1-F — Audit, provenance and binding readback

### R1-32: Production audit bundles

- Add deterministic tar ordering and incremental exports.
- Implement `verify --against` and previous-head continuity.
- Verify key validity at verdict issue time and DoD/standard hashes.

### R1-33: Retained provenance

- Resolve, redact, validate and store bounded OTLP JSON spans.
- Check trace consistency and record hash, size and span count.
- Export and verify spans after the original source is deleted.

### R1-34: Binding readback

- Evaluate committed evidence against the accepted proposal.
- Detect early, mismatched, duplicate and missing readbacks.
- Implement `not_executed` and cancellation closure.
- Attribute leaks to the surface, not the worker.

### R1-35: Operational commands

- Complete key rotation, backup, rebuild and pending-work commands.
- Ensure every CLI command supports `--json` and `--as`.
- Enforce exit codes `0`, `10`, `20`, `2`, and `1`.

### R1-36: Telemetry and optional backends

- Add structured JSON logging and optional OTel assessment spans.
- Finish keyring signing and container-runner conformance.
- Confirm core remains offline-capable with no optional extras.

## R1-G — Scenarios and release

### R1-37: Domain packs and scenario fixtures

- Ship minimal software, business-operations and applied-science packs.
- Keep domain behavior in templates/resolvers rather than core branches.
- Run S1, S2 and S3 through one pipeline.

### R1-38: S2 reference host

- Run the worker as a subprocess without `.assay` access.
- Submit using the worker actor override.
- Demonstrate binding approval, readback and `not_executed`.
- Verify records say `trust_tier: separated`.

### R1-39: S3 experiment runner

- Provide a CLI-based experiment example.
- Demonstrate accepted learning from a failed KPI and followup acknowledgement.

### R1-40: S1 ephemeral CI recipe

- Read config/template from the protected base ref.
- Run evidence-producing commands in the protected workflow.
- Prove unpinned PR-workflow evidence is worker-grade.
- Import the signed verdict into a persistent host.

### R1-41: Release hardening

- Run performance checks for Gates 0–1.
- Audit dependency licences and secret handling.
- Test clean `pipx` installation and every walkthrough.
- Publish through PyPI Trusted Publishing with attestations.
- Merge `release/r1`, tag `v0.1.0`, and publish release notes covering the unstable `assay/v0.1` contract.

# R2 — MCP and Hermes (`v1.0.0`)

## R2-01: Release branch and compatibility baseline

- Branch `release/r2` from `v0.1.0`.
- Require the complete R1 suite on every change.
- Establish a “no new engine feature” review check.

## R2-02: MCP package scaffold

- Create separate `assay-mcp` distribution using only public `assay` interfaces.
- Generate tool input/output contracts from R1 schemas.

## R2-03: MCP stdio server

- Implement all nine tools from §9.3.
- Filter exposed tools by owner/orchestrator/worker role.
- Propagate actor identity and decision-bearing errors.
- Verify worker role exposes only submit and verdict retrieval.

## R2-04: MCP streamable HTTP

- Bind to localhost by default.
- Require role-specific bearer tokens.
- Add token redaction, startup validation and restart-based rotation.
- Test authorization and role isolation.

## R2-05: MCP behavior conformance

- Test deadline sweep eligibility, idempotency and typed responses.
- Run S3 from representative MCP clients.
- Confirm MCP imports no private core modules.

## R2-06: Hermes integration spike

- Obtain and pin the target Hermes source/version.
- Identify review-transition, comment/status and assignment-ranking hooks.
- Record the result in a design note before adapter coding.
- Block Hermes implementation if no stable hook can enforce handoff blocking.

## R2-07: Hermes adapter

- Build outcomes from cards and linked artifacts.
- Assess on review transition.
- Map accepted to done, rejected to changes requested and escalated to blocked/pending-human.
- Attach failed criteria and expose rank during assignment.

## R2-08: Hermes conformance and live scenario

- Test with a pinned Hermes fixture/harness.
- Run S1 on a real board.
- Verify the core has no Hermes dependency and adapter failures do not corrupt engine state.

## R2-09: Contract freeze

- Exercise all public models through CLI, library, MCP and Hermes.
- Resolve necessary contract corrections while still `v0`.
- Add upcasters and fixtures for every R1 record shape.
- Generate and commit `assay/v1` golden schemas.
- Enforce additive-only schema checks from this point onward.

## R2-10: Release

- Publish lockstep `1.0.0` packages for core, MCP and Hermes.
- Verify old R1 bundles still rebuild and verify.
- Merge `release/r2`, tag `v1.0.0`, and document the frozen compatibility policy.

# R3 — GitHub Action (`v1.1.0`)

## R3-01: Action contract

- Create `action.yml`, documented inputs and deterministic output fields.
- Specify precedence for agent identity: explicit input → label → commit trailer → `unknown`.
- Reject unsafe or ambiguous input combinations.

## R3-02: Container image

- Build a pinned Linux/amd64 image around the R2 CLI.
- Run as a non-root user where GitHub runner behavior permits.
- Generate SBOM and dependency provenance.
- Smoke-test the published image digest.

## R3-03: Protected-ref workspace bootstrap

- Fetch template and config from the PR base/protected ref.
- Set `workspace.mode: ephemeral` and `dod.trusted_ref`.
- Record repository, base commit, workflow ref/SHA and run ID.

## R3-04: Protected evidence production

- Run template-declared evidence commands from protected configuration.
- Upload and resolve gate-produced artifacts.
- Verify workflow producer identity and cap unpinned evidence at `modeled`.

## R3-05: Assessment and signing

- Derive task ID as `<owner>/<repo>#<number>`.
- Use the CI-secret signing backend.
- Refuse human or binding criteria.
- Distinguish accepted/rejected decisions from assessment errors.

## R3-06: GitHub reporting

- Create or update one check run idempotently.
- Include failed criteria and observed/expected values.
- Update one PR comment rather than creating duplicates.
- Upload verdict and chain segment artifacts.

## R3-07: Persistent-host import workflow

- Document trusted CI key setup and artifact retention.
- Provide an import example that updates the persistent scorecard.
- Verify imported/local verdict exclusivity.

## R3-08: Security and adversarial tests

- Test PR attempts to modify workflow, template, config and evidence.
- Test fork PRs, missing permissions, token absence and artifact expiry.
- Confirm secrets never appear in logs, verdicts or artifacts.

## R3-09: Live GitHub proof

- Use a dedicated test repository with branch protection/required workflow.
- Prove a rejected PR is blocked and passes after rework.
- Prove imported verdicts rank the identified agent.

## R3-10: Release

- Run all R1/R2 tests plus live GitHub validation.
- Publish immutable image digest and major-version Action reference.
- Merge `release/r3`, tag `v1.1.0`, and publish setup/rollback documentation.

# Later — ordered epics

## 1. Sealed personal data and erasure

- Entry criterion: any deployment intends to process real personal data.
- Implement per-task data keys, authenticated encryption, key backup and `task erase`.
- Must ship before such deployment, independently of other Later work.

## 2. HTTP/server surface

- Entry criterion: demonstrated demand for remote intake and assessment.
- Implement the already-published interface schema, authentication, rate limits and deployment packaging.

## 3. Multi-team store and hosted operation

- Entry criterion: SQLite single-writer or workspace isolation is insufficient.
- Add a new `StateStore`, tenant isolation and multi-team scorecard controls without changing core semantics.

## 4. External chain anchoring / Attested tier

- Entry criterion: users require proof of when a chain head existed.
- Add transparency-log or timestamp anchoring and offline verification receipts.

## 5. Followup yield

- Entry criterion: enough acknowledged followups exist to produce meaningful metrics.
- Link accepted followup tasks back into discovery scorecards.

## 6. A2A extension proposal

- Entry criterion: the `assay/v1` contract has remained stable through R3.
- Publish interoperability mappings without adding an agent-framework dependency.

## 7. Optional domain integrations

- Certified-measure resolver and agentic-analytics fixtures remain external pack/plugin work unless repeated demand proves they belong in the main repository.
