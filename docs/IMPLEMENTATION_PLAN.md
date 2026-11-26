# Assay Implementation Plan

> **Status:** Accepted v0.7 on 2026-11-25 by Zahid Patel, after review. Prior status: Revised draft v0.7, 8 Nov 2026. v0.7 hands portable CEL artifacts, presence-aware task policy, staged evidence merging, and event-complete readback closure to the existing R1 tasks; scope and ordering remain unchanged.
> **Sources:** `ARCHITECTURE_DESIGN.md` v0.12 (AD) and `solution-architecture.md` v0.16 (SA)
> **Authority:** The architecture documents govern product behavior. This plan governs implementation order and git checkpoints.
> **Delivery decision:** There is no external early-tester or prerelease build before R1. The SA step-3 point is an internal, fully tested checkpoint. The corresponding upstream delivery and risk text is updated with this plan.

R1 contains the complete engine, Python library, CLI, ephemeral CI mode, and all engine behavior used by later surfaces. R2 adds MCP and Hermes without adding engine capabilities. R3 packages the existing R1 CI behavior as a GitHub Action.

## 1. Agent handoff contract

Every numbered task is independently implementable and must be green before the next dependent task starts.

Each task states:

- **Refs:** controlling architecture sections, requirements, and technical decisions.
- **Depends:** tasks that must already be complete.
- **Build:** the exact implementation scope.
- **Acceptance:** observable completion conditions.
- **Verify:** focused checks to run before committing.

Coding rules:

1. Write the focused test first, see it fail, implement, then commit the passing test and code together.
2. No task may silently implement behavior assigned to a later task.
3. Public contracts, event payloads, signed bytes, projection rules, and error mappings require an accepted low-level design packet before coding.
4. Each commit message includes the task ID, for example `feat(store): append hash-chained events [R1-13]`.
5. Every commit passes its focused checks plus all previously passing non-live tests.
6. The package remains importable and the CLI remains runnable at every checkpoint.

## 2. Low-level design packets

Low-level design is produced just in time, not as one speculative R1 document. Each packet lives under `docs/implementation-design/`, has `Draft`, `Ready for owner review`, `In review`, `Accepted`, or `Superseded` status, and records its controlling AD/SA references. `Ready for owner review` is not acceptance.

The project owner accepts each packet only after an independent fresh-context review confirms that it:

- resolves exact types, APIs, algorithms, state transitions, storage structures, errors, concurrency, security, and test fixtures needed by its consumers;
- introduces no behavior outside the architecture or consuming tasks;
- names superseded decisions and downstream tasks affected by later changes.

An implementing agent may draft a packet but may not self-accept it. Acceptance is recorded in the packet header with date and review reference.

| Packet | File | Scope | Must be accepted before |
|---|---|---|---|
| **LLD-01** | `00-conventions-public-api.md` | Module boundaries, public protocols/facades, actor override, result/error taxonomy, CLI/JSON/exit mapping | `release/r1` creation and R1-02 |
| **LLD-02** | `01-contract-config-dod.md` | Contract primitives/entities, config types, DoD normalization, CEL environment, schema generation | `release/r1` creation and R1-05 |
| **LLD-03** | `02-events-signing-keys.md` | Event envelope/payload versions, JCS/signature bytes, hash input, key creation/rotation/retirement | R1-13 |
| **LLD-04** | `03-store-projections-transactions.md` | SQLite DDL, migrations, reducers, upcasters, locks, compare-and-append, rebuild/backup | R1-14 |
| **LLD-05** | `04-evidence-resolution-extraction.md` | Source normalization, resolver/extractor contracts, snapshots, redaction, SSRF and size controls | R1-15 |
| **LLD-06** | `05-pipeline-verdict-failures.md` | Gate inputs/results, context timing, decision table, assessment failure taxonomy, verdict assembly/commit | R1-19 |
| **LLD-07** | `06-judge-rubric.md` | Prompt contract, budget calculation, provider adapters, variants, confidence, injection and retries | R1-35 |
| **LLD-08** | `07-identity-escalation-readback.md` | Trust/identity enforcement, SSH requests, escalation/deadline state machines, binding/readback lifecycle | R1-25 |
| **LLD-09** | `08-scorecard-audit-ci.md` | Facts/windows/ranking, signals/audit/calibration, bundles/import, ephemeral CI state and producer trust | R1-22 |

LLD-01 and LLD-02 are committed to `main` with this plan before `release/r1` is created. LLD-03 through LLD-09 are authored and accepted on `release/r1` immediately before their first consuming task. A packet change after acceptance requires owner re-acceptance and an impact check against completed consumers.

## 3. Git, releases, and maintenance

- Commit this approved plan and the first LLD packets to `main` before creating `release/r1`.
- Use one implementation branch per release: `release/r1`, `release/r2`, and `release/r3`.
- Preserve atomic task commits when merging a completed release branch to `main`.
- Release tags and contract versions:
  - R1: repository and Python package `v0.1.0`; contract `assay/v0.1`.
  - R2: repository and Python distributions `v1.0.0`; contract freezes as `assay/v1`.
  - R3: lockstep repository, Python distributions, and Action `v1.1.0`; contract stays `assay/v1`. The Python packages add no engine feature in this release.
- A production fix for the current release uses `hotfix/vX.Y.Z`, is tagged as a patch release, and is merged into `main` and any active later release branch. A core fix discovered during R2 must not wait for `v1.0.0` if R1 users need it; release `v0.1.x`.
- R2 and R3 may contain compatibility-preserving defect fixes, but no new engine capability.
- No force pushes to shared release branches.

Repository layout:

```text
src/assay/
packages/assay-mcp/src/assay_mcp/
packages/assay-hermes/src/assay_hermes/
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
  implementation-design/
  adr/
```

The monorepo path may use `packages/assay-mcp`; the import package remains `assay_mcp`, matching AD §10.

Baseline verification after the relevant tooling exists:

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src packages
uv run pytest -m "not live"
uv run pytest tests/conformance/test_schema_golden.py
uv run python scripts/check_dependency_licenses.py
uv build
```

Live Anthropic, OpenAI-compatible, keyring, container, GitHub, MCP-client, and Hermes tests run on their scheduled workflow and are mandatory before the release that uses them.

# 4. R1 — Complete engine, library, and CLI (`v0.1.0`)

## R1-A — Engineering foundation

### R1-01: Python workspace and package skeleton

- **Refs:** AD §10; TD-01, TD-28; SA NFR-9, NFR-10.
- **Depends:** None.
- **Build:** Configure Python 3.11+, Hatchling, `uv`, `src/assay`, extras, test dependencies, and the `assay` entry point.
- **Acceptance:** A wheel and sdist build; a clean environment imports `assay`; `pipx` installs and runs `assay --help`.
- **Verify:** `uv sync --all-extras --dev`, `uv build`, and clean-environment import/install smoke tests.

### R1-02: Public error, actor, and CLI conventions

- **Refs:** AD §7.14.2, §9.1–§9.2; TD-02, TD-13; SA FR-H1, FR-H2.
- **Depends:** LLD-01, R1-01.
- **Build:** Define typed usage/runtime/decision errors, actor syntax, JSON result envelope, constructor-default actor with per-call override, `--as`, `--json`, and exit-code mapping `0/10/20/2/1`.
- **Acceptance:** A skeleton command and library call return the same typed result; JSON output and exit codes are tested before feature commands are added.
- **Verify:** CLI contract tests and public import tests.

### R1-03: Test taxonomy and continuous integration

- **Refs:** AD §14; SA §8, risk 1; TD-28.
- **Depends:** R1-01, R1-02.
- **Build:** Add unit, integration, conformance, scenario, and live markers; Linux/macOS jobs; package, schema-golden, license, and offline-core jobs.
- **Acceptance:** Pull-request CI runs without credentials or outbound services and fails on lint, typing, tests, schema drift, packaging, or disallowed licences.
- **Verify:** Run the complete local non-live command set and validate workflow syntax.

### R1-04: CEL platform spike and runner seam

- **Refs:** AD §7.2; TD-04, TD-44; SA FR-C2, FR-C7, NFR-5.
- **Depends:** R1-01, R1-03.
- **Build:** Use `cel-expr-python` as the only built-in engine behind the `CheckRunner` protocol; prove that it produces and consumes the versioned portable checked-expression artifact, type environment and direct-root activation; exercise explicit compare-before-execute with a test runner that recompiles.
- **Acceptance:** The built-in engine emits byte-identical canonical artifact bytes/digests against committed goldens, passes null/missing/collision/`has()`/timestamp/duration/multiline/macro fixtures, and fails closed on unsupported artifacts and on a divergent recompile from the test runner before execution starts.
- **Verify:** Run artifact-byte and execution goldens locally on macOS x86_64 (this machine); configure CI for Linux x86_64 (`ubuntu-latest`) and standard GitHub-hosted arm runners (`ubuntu-24.04-arm`, `macos-latest`). Do not add a paid or self-hosted runner.

## R1-B — Contract step

### R1-05: Contract primitives and signed-number rules

- **Refs:** AD §5.1, §7.1, §7.8; TD-09, TD-14.
- **Depends:** LLD-02, R1-01.
- **Build:** Add schema identifiers, ULIDs, UTC RFC3339 timestamps, decimal strings, basis-point scores, JSON value types, and canonical field validators.
- **Acceptance:** Signed models reject floats and invalid timestamps/IDs; decimal text is preserved.
- **Verify:** Primitive model and serialization tests.

### R1-06: Entity models and event envelope

- **Refs:** AD §5.1, §7.2, §7.9; TD-44; SA FR-B1–B7, FR-D1–D5, FR-F1.
- **Depends:** R1-05.
- **Build:** Model Task, DoD, portable CEL artifact/type environment, Criterion, Outcome, Artifact, EvidenceItem/readback manifest, Verdict, AssessmentRecord, Escalation, Signal/result with ordered escalations, every readback leak/closure payload, AuditReview, Followup, Key, Scorecard, and Event; reserve nullable `sealed`.
- **Acceptance:** Every entity carries its required identity/schema fields; portable artifact/closure signal-id invariants and all other invalid state combinations fail validation.
- **Verify:** Valid/invalid model fixtures, portable-artifact canonical-byte/schema goldens, every readback closure reason, duplicate+mismatch ordered-result fixture, and schema generation smoke tests.

### R1-07: Configuration contract

- **Refs:** AD §7.16; TD-44; SA NFR-6, NFR-7.
- **Depends:** R1-05.
- **Build:** Model every documented configuration key/default/enum, presence-aware canonical task override, environment name, workspace mode, trust tier, and signing backend without implementing runtime side effects.
- **Acceptance:** Unknown/mistyped/explicit-null task policy fails; omitted task policy remains absent; generated defaults match AD §7.16 exactly.
- **Verify:** Configuration schema/default goldens and leaf-level precedence cases proving configured audit survives omission and explicit task audit overrides it.

### R1-08: Pure DoD normalization and standard identity

- **Refs:** AD §5.2, §6.1, §7.1, §7.16; TD-05, TD-06, TD-32, TD-44; SA FR-A1–A7, FR-A9, FR-A11.
- **Depends:** R1-04, R1-05, R1-06.
- **Build:** Parse canonical/shorthand YAML without policy defaults, preserve task-policy presence, resolve built-in/entry-point templates, normalize evidence identifiers, resolve configuration leaves, and calculate body/standard hashes. Registration-owned version/author fields remain service inputs, not file fields.
- **Acceptance:** Architecture examples normalize deterministically; omitted policy does not override config; template versions are immutable; reserved/normalized-name collisions fail.
- **Verify:** DoD/standard-hash goldens plus omitted/empty/explicit policy precedence fixtures.

### R1-09: Assertion environment and compilation

- **Refs:** AD §7.2; TD-04, TD-06, TD-07, TD-44; SA FR-A5, FR-C1, FR-C2.
- **Depends:** R1-04, R1-08.
- **Build:** Define the pinned CEL profile/descriptor, canonical typed environments, direct-root activation, deterministic checked-expression normalization/protobuf bytes, domain-separated artifact/aggregate digests, guard plans, startup compatibility and fail-closed load/execute behavior for `assert`, `when`, and readback expressions without I/O. The startup set is open-task current DoDs, submitted/unassessed outcome DoDs, and every non-cancelled readback-expectation DoD, including terminal expectations that can receive duplicate signals; an explicit reassessment target outside that set receives the same preflight before work begins.
- **Acceptance:** Persisted artifacts are executable without hidden state; artifact bytes match the committed golden and execute on cel-expr-python; every member of that startup set and every explicit reassessment target is checked before its write/work path; syntax/unknown/reserved/collision/typed-part, corruption, unsupported-version/profile/overload and recompile-mismatch faults are deterministic and never source-fallback.
- **Verify:** Artifact preimage/protobuf/type-environment/activation goldens, cel-expr-python load/execute suite and the recompile-spy suite, active/submitted/pending/terminal/cancelled readback startup compatibility matrix, reassessment-target preflight, and mutation tests; sample-evidence execution remains R1-33.

### R1-10: Published interface schemas

- **Refs:** AD §7.1, §9.3; TD-09, TD-20; SA FR-F1.
- **Depends:** R1-06, R1-07, R1-08, R1-09.
- **Build:** Generate JSON Schema 2020-12, OpenAPI, and MCP tool schemas from the contract models.
- **Acceptance:** Generated files are deterministic, committed as goldens, and cover every FR-F1 entity/tool.
- **Verify:** Schema regeneration produces no diff; validate representative documents with an independent JSON Schema validator.

### R1-11: Minimal `assay init` and pack scaffolding

- **Refs:** AD §5.2, §7.16, §9.2; TD-05, TD-15, TD-33; SA FR-A9.
- **Depends:** R1-02, R1-07, R1-08.
- **Build:** Scaffold `.assay/`, commented config, `.gitignore`, a task/template, and initial pack data. Signing-key/store bootstrap follows in R1-14; full tier and ephemeral guidance follows in R1-25 and R1-45.
- **Acceptance:** Contract-only initialization is idempotent, creates no key yet, and creates no secret in a tracked path.
- **Verify:** Filesystem fixture tests for each work type and initial pack.

### Checkpoint C — Contract

- [ ] Every AD §5 YAML shape and the article shorthand validates.
- [ ] JSON, OpenAPI, and MCP schemas regenerate without drift.
- [ ] CEL conformance passes on the built-in cel-expr-python runner, and a divergent recompile fails closed.
- [ ] `assay init` creates a usable skeleton.
- [ ] Baseline lint, typing, tests, licences, and package build pass.

## R1-C — Thin S2 vertical slice

Only the capabilities needed by one reduced S2 fixture are implemented here: file-backed signing, SQLite, file/HTTPS JSON evidence, one mutable snapshot, static/HTTPS context, Gates 0–1, a record verdict, minimal rank, export, and verify. Git/GitHub evidence, SSH identities, rubric/human gates, cancellation, and full projections remain out of scope until R1-D.

### R1-12: Runtime config subset and basic actor resolution

- **Refs:** AD §7.14.2, §7.16; TD-13.
- **Depends:** R1-02, R1-07.
- **Build:** Load config, environment, and explicit overrides for the vertical-slice keys; resolve constructor actor plus per-call override.
- **Acceptance:** Missing actors refuse writes through the typed usage error; precedence for implemented keys is deterministic.
- **Verify:** Runtime-config and actor-precedence tests.

### R1-13: Canonicalization and file-backed signing

- **Refs:** AD §7.8, §7.9; TD-14, TD-15.
- **Depends:** LLD-03, R1-05, R1-06.
- **Build:** Implement RFC 8785, SHA-256, Ed25519, strict canonical Base64UrlNoPad codecs, secure file keys, key IDs, key-created event payloads, and LLD-03 chain/key/signature report models.
- **Acceptance:** Golden vectors verify across processes; changing any signed field invalidates the signature; padded/alternate/non-canonical or wrong-length key/signature encodings fail; private key mode is restricted.
- **Verify:** Canonicalization/signature, malformed Base64UrlNoPad, chain/timeline/report golden, and permission tests.

### R1-14: Minimal SQLite event store

- **Refs:** AD §7.9; TD-16, TD-17.
- **Depends:** LLD-04, R1-06, R1-11, R1-13.
- **Build:** Add migrations, WAL, timeout, append-only events, hash chaining, minimal task/outcome/verdict/key/scorecard projections, and workspace bootstrap that creates/loads the signing key and appends the genesis `key.created` event exactly once.
- **Acceptance:** Append assigns sequence/head correctly; mutation, removal, or reorder is detected; repeated initialization neither replaces the key nor duplicates its creation event.
- **Verify:** Store integration tests and chain-tamper fixtures.

### R1-15: Minimal evidence resolution and extraction

- **Refs:** AD §5.3, §7.3; TD-08, TD-19, TD-36.
- **Depends:** LLD-05, R1-07, R1-08, R1-14.
- **Build:** Implement declared-source matching for file/HTTPS, workspace-contained files, no redirects, JSON/YAML extraction, hashing, size limits, and mutable JSON snapshots.
- **Acceptance:** Declared references resolve; mismatches are not fetched; mutable evidence preserves its intake snapshot and later drift.
- **Verify:** Local HTTP/file integration tests including redirect, traversal, mismatch, snapshot, and drift cases.

### R1-16: Task registration service and command

- **Refs:** AD §6.1, §9.1–§9.2; FR-A1–A5, FR-A11; TD-05, TD-32.
- **Depends:** R1-08, R1-09, R1-12, R1-14.
- **Build:** Implement `Assessor.register_task` and `task register` for deterministic-only slice tasks; assign version, author, reason, timestamp, body hash, and standard in one event.
- **Acceptance:** A worker cannot register its assigned task; identical template use records one immutable standard; a failed registration writes no event.
- **Verify:** Registration service/CLI integration tests and chain assertions.

### R1-17: Outcome intake and snapshot service

- **Refs:** AD §6.2 step 1; TD-18, TD-19, TD-36; SA FR-B1–B7.
- **Depends:** R1-12, R1-14, R1-15, R1-16.
- **Build:** Implement `Assessor.submit_outcome`, `Intake.submit_outcome`, and CLI submission with hashing, mutable snapshots, redaction seam, manifest hash and idempotency. For `submit --assess`, create the request-scoped LLD-05 `SharedFetch`, retain immutable bytes and manifest-keyed mutable snapshots/content failures under its canonical source/material keys, and hand ownership through R1-21 without recording it.
- **Acceptance:** Identical replay returns the stored result; changed content under the same IDs returns `idempotency_conflict`; outcome worker cannot be a DoD author; standalone submit retains no cache, while submit+assess exposes one open operation-owned cache and no global/cross-assessment state.
- **Verify:** Real file/HTTP intake integration plus shared-fetch key, retained-byte/snapshot, deterministic-failure, dependency-non-cache and close/zeroization/spool-cleanup tests.

### R1-18: Static and HTTPS context resolution

- **Refs:** AD §6.2 steps 2–3, §7.7; TD-07, TD-44; SA FR-A5, FR-C1.
- **Depends:** R1-09, R1-15, R1-17.
- **Build:** Implement the staged context port for static/caller/HTTPS JSON bindings: consume the persisted topological order, safely interpolate the supplied extracted-evidence map, carry prior Stage-A context into Stage B, apply JMESPath selection, and record source/hash.
- **Acceptance:** Evidence cannot alter the configured host; Stage B receives the caller-supplied collision-checked Stage-A+Stage-B extraction and prior context; a dependency error is typed separately from a missing caller value.
- **Verify:** Local-server/caller context tests for Stage-A transitive dependencies, Stage-B interpolation from Stage-A evidence, stable order, and duplicate-key rejection.

### R1-19: Gate 0 integrity for the slice

- **Refs:** AD §6.2 steps 2–3; TD-08, TD-19, TD-36, TD-44; SA FR-C1, FR-C7.
- **Depends:** LLD-06, R1-04, R1-15, R1-17, R1-18.
- **Build:** Execute the persisted two-stage plan: prepare/check/extract Stage A, resolve guard context, run the portable guard once, skip without Stage B when false, otherwise prepare Stage B and resolve its context over the collision-checked merged extraction. Check required presence, source, immutable rehash, mutable snapshot/drift, timestamp window, and state in the owning stage.
- **Acceptance:** False guards make no Stage-B port call; true guards expose Stage-A extraction to Stage-B context; a first-fetch content fault becomes a criterion failure, dependency outage is an assessment failure input, and all applicable criteria receive results.
- **Verify:** Gate-0 reason-code plus staged call-order, false/true guard, transitive-context, Stage-B merge, collision, and fault-attribution conformance tests.

### R1-20: Gate 1 CEL evaluation

- **Refs:** AD §6.2 steps 2–4, §7.2; TD-04, TD-06, TD-44; SA FR-C1, FR-C2, FR-C7.
- **Depends:** R1-04, R1-09, R1-18, R1-19.
- **Build:** Evaluate deterministic assertions through the selected runner using only the Stage-A+Stage-B execution context prepared by R1-19; record observed/expected values, condition-false skips, and `evaluation_error` without re-resolving or re-merging dependencies.
- **Acceptance:** Identical evidence/context/DoD inputs produce byte-equivalent Gate-0/1 results and cel-expr-python consumes the persisted artifacts and direct-root activation.
- **Verify:** Deterministic-gate fixture suite on cel-expr-python, including assertions that consume evidence extracted in both stages.

### R1-21: Slice decision, assessment record, and signed commit

- **Refs:** AD §6.2 step 7, §7.4, §7.8–§7.9; TD-10, TD-14, TD-17, TD-31.
- **Depends:** R1-13, R1-14, R1-19, R1-20.
- **Build:** Derive accepted/rejected for Gates 0–1, assemble subject/context/assessment/effective configuration, sign with chain position, compare-and-append one record verdict plus minimal scorecard fact, and complete `outcome submit --assess` by passing the same explicit LLD-05 `SharedFetch` through LLD-06 pipeline ingress and every stage request.
- **Acceptance:** Rejection lists every failure; signed subject is self-contained; two concurrent slice assessments commit one record verdict; `--assess` uses the same immutable bytes/mutable snapshot entries for intake and assessment; standalone assessments create distinct caches; all paths join workers and close the operation-owned cache; evidence resolution and Gates 0–1 complete before the write transaction begins.
- **Verify:** Verdict golden, signature, concurrent-assess, rollback-on-precondition, stage-cache identity/single-flight, no-cross-assessment reuse, and success/failure cleanup tests.

### R1-22: Minimal scorecard rank

- **Refs:** AD §7.10; TD-26, TD-40; SA FR-E1, FR-E5, FR-E7.
- **Depends:** LLD-09, R1-21.
- **Build:** Derive one delivery fact from the verdict subject and return JSON rank with `n`; defer full windows/confidence to R1-47.
- **Acceptance:** The S2 worker appears in rank after its record verdict and a reassessment-like test fact cannot enter the projection.
- **Verify:** Projection and CLI/library rank tests.

### R1-23: Initial export and offline verification

- **Refs:** AD §6.8, §7.13; TD-14–TD-16.
- **Depends:** LLD-09, R1-13, R1-14, R1-16, R1-21.
- **Build:** Export the slice events, DoD, standard, verdict, keys, and head; verify chain/signature/DoD hashes with bundle keys or pinned keys; expose `assay.audit.verify` returning LLD-02 `VerifyReport` composed from LLD-03 `ChainReport`, `KeyTimeline`, ordered `SignatureReport` values and optional `TrustedKeySet`.
- **Acceptance:** A clean process with no workspace/store verifies the S2 bundle, enforces chain-position key validity, and reports nested chain/signature/timeline detail plus whether keys were pinned.
- **Verify:** Bundle golden, chain-position/retired-key, malformed trusted-key/Base64UrlNoPad, tamper, nested-report invariant, and importable-verifier tests.

### Checkpoint V — Thin vertical slice

- [ ] A reduced S2 task registers with a standard, one mutable declared source, and structured context.
- [ ] Submission stores a snapshot; a changed source is judged from that snapshot and reports drift.
- [ ] Gates 0–1 issue a signed verdict with subject, chain position, and effective time.
- [ ] Minimal rank is derived from the signed subject.
- [ ] Export verifies with bundle-only keys and separately with pinned keys.
- [ ] No GitHub resolver, rubric, human gate, cancellation, SSH identity, or full report code was pulled forward.
- [ ] Baseline verification passes.

## R1-D — Complete core pipeline and R1 CI engine

### R1-24: Full configuration precedence and effective policy

- **Refs:** AD §7.16; SA NFR-6.
- **Depends:** R1-07, R1-12, R1-21.
- **Build:** Implement every config key, CLI/environment/task precedence, secret-by-environment handling, and assessment effective-policy snapshot.
- **Acceptance:** Every documented key/default has a precedence test and secrets never enter events/verdicts.
- **Verify:** Full configuration matrix and secret-redaction tests.

### R1-25: Trust-tier setup and runtime diagnostics

- **Refs:** AD §7.14.1; TD-33; SA FR-G1, FR-G2, FR-G5.
- **Depends:** LLD-08, R1-11, R1-17, R1-24.
- **Build:** Add `init --tier`, separated-tier setup output, trust-tier recording, and submission warnings when a declared Separated process can write protected paths.
- **Acceptance:** Co-located/Separated records state their tier; setup guidance is actionable; the writable-path warning is deterministic.
- **Verify:** Tier initialization, assessment-record, and permission-probe tests.

### R1-26: Strict actors and signed human requests

- **Refs:** AD §7.14.2; TD-13, TD-33; SA FR-A4, FR-G1–G3, FR-I2.
- **Depends:** R1-02, R1-12, R1-24.
- **Build:** Enforce complete role command limits and verify configured SSH-signed register/cancel/resolve/audit requests.
- **Acceptance:** Forbidden operations and bad signatures write no events; accepted human events state asserted or signed identity.
- **Verify:** Role matrix and SSH-signature conformance tests.

### R1-27: Complete projections, upcasters, rebuild, and backup

- **Refs:** AD §6.4, §7.1, §7.9; TD-09, TD-15, TD-17, TD-44.
- **Depends:** LLD-03, LLD-04, R1-14.
- **Build:** Add all projection tables/reducers, payload-version upcasters, deterministic rebuild, SQLite online backup, and key rotation that appends `key.created` and `key.retired` without removing old public keys. Readback reducers implement LLD-08's exact transition/companion matrix, including `committed|not_executed → leaked`, fact-only already-leaked paths, and non-null duplicate `first_signal_id`.
- **Acceptance:** Deleting projections and rebuilding reproduces query-visible state; closure occurs exactly on readback state change and leaked rows can never emit missing; backup taken during writes opens consistently; pre- and post-rotation verdicts verify against the key active when each was issued.
- **Verify:** Replay equivalence, every readback reason/pre-state/companion and late-signal vector, null/FK rejection, old-payload, concurrent-backup, and key-rotation tests.

### R1-28: Generic atomic compare-and-append

- **Refs:** AD §6.2 step 7, §7.9; TD-17, TD-31, TD-38.
- **Depends:** R1-21, R1-27.
- **Build:** Generalize transaction preconditions/build callbacks for pipeline verdicts, reassessments, reissues, imports, escalations, scorecard, and audit events.
- **Acceptance:** Precondition failure appends nothing and returns the existing committed result.
- **Verify:** Transaction atomicity and fault-injection tests.

### R1-29: Plugin registry and `assay.testing`

- **Refs:** AD §8; TD-03; SA NFR-3, NFR-4, NFR-11.
- **Depends:** R1-01, R1-04, R1-15.
- **Build:** Discover all protocol entry points and publish reusable contract fixtures in `assay.testing`.
- **Acceptance:** A third-party fake plugin passes without importing Assay internals; duplicate/malformed plugins fail clearly.
- **Verify:** Build and test a fixture plugin distribution.

### R1-30: Secure source matching and file/HTTPS/git resolvers

- **Refs:** AD §7.3; TD-08, TD-19; SA FR-B7, NFR-7.
- **Depends:** R1-15, R1-24, R1-29.
- **Build:** Complete URI normalization, wildcard semantics, private-host policy, credentials, attested timestamps, immutable git blobs, and hardened error attribution.
- **Acceptance:** SSRF, userinfo, redirect, symlink, traversal, encoding, host, and credential-leak fixtures behave exactly as §7.3.
- **Verify:** Resolver conformance and adversarial suites.

### R1-31: GitHub artifact producer rules

- **Refs:** AD §7.3, §9.6; TD-39; SA FR-H9.
- **Depends:** R1-24, R1-29, R1-30.
- **Build:** Implement `gh-artifact`, producing run metadata, `workflow:` pin checks, ruleset-source detection, and ephemeral-mode `producer_unpinned`/`modeled` cap.
- **Acceptance:** An unpinned PR-workflow artifact cannot satisfy `computed`/`observed`; a pinned required-workflow artifact can.
- **Verify:** Fake GitHub API conformance tests and scheduled live GitHub resolver test.

### R1-32: Complete extractors and redaction

- **Refs:** AD §7.3; TD-06, TD-11, TD-19, TD-36.
- **Depends:** R1-15, R1-29.
- **Build:** Add JUnit, SARIF, CSV, and text extractors; parser hardening; byte/row limits; inline policy; configurable redaction.
- **Acceptance:** Each media type produces bounded documented JSON; malformed/untrusted content receives the correct criterion-versus-assessment attribution.
- **Verify:** Extractor conformance, malformed corpus, and redaction tests.

### R1-33: Sample-evidence registration path

- **Refs:** AD §6.1, §7.2; TD-04, TD-06.
- **Depends:** R1-09, R1-16, R1-32.
- **Build:** Implement `task register --sample-evidence` using real extractors and CEL evaluation without recording events.
- **Acceptance:** Missing fields and evaluation errors are reported before registration and the chain head is unchanged.
- **Verify:** CLI dry-run tests with valid and invalid sample directories.

### R1-34: Custom runners and sandbox policy

- **Refs:** AD §7.5; TD-11; SA FR-G4.
- **Depends:** R1-24, R1-29, R1-32.
- **Build:** Add runner hash pinning, subprocess isolation claims, container backend, clean environment, resource/time limits, and explicit unisolated opt-in.
- **Acceptance:** Changed runner bytes fail integrity; unisolated execution is refused by default and recorded when allowed.
- **Verify:** Subprocess/container conformance and timeout/resource fixtures.

### R1-35: Judge request, budget estimator, fake provider, and independence

- **Refs:** AD §6.1, §7.6, §7.14; TD-12, TD-13, TD-29; SA FR-G3, FR-J1, FR-J5.
- **Depends:** LLD-07, R1-16, R1-24, R1-29, R1-32.
- **Build:** Define provider-neutral request/result, prompt token estimator, registration worst-case budget check, deterministic fake, and worker/judge distinct-model warn/strict behavior.
- **Acceptance:** An over-budget rubric DoD fails registration without an event; the independence policy returns a typed assessment-failure input for a strict identical model and a recorded warning for an unknown model.
- **Verify:** Budget-boundary and judge-independence tests.

### R1-36: Anthropic and OpenAI-compatible providers

- **Refs:** AD §7.6; TD-12; SA FR-J2, FR-J3.
- **Depends:** R1-35.
- **Build:** Implement structured-output adapters, configurable base URL, accepted sampling parameters, usage capture, retryable response validation, and optional extras.
- **Acceptance:** Mocked provider contracts reject malformed/out-of-scale output and record actual request parameters.
- **Verify:** Deterministic provider tests on every PR; credentialed live tests on schedule and before R1.

### R1-37: Gate 2 rubric pipeline

- **Refs:** AD §6.2 step 5, §7.6; TD-10, TD-12, TD-29; SA FR-C3, FR-C4, FR-J4.
- **Depends:** R1-21, R1-32, R1-35, R1-36.
- **Build:** Add clause/item/chunk variants, confidence, unmeasured/truncation handling, injection pre-scan, token charging, skip/always-run behavior, and full rubric assessment records.
- **Acceptance:** Suspected injection is `open` by default regardless of score; automated Gate-0/1 failure cannot be overridden; strict worker/judge model equality ends as an assessment failure with no verdict.
- **Verify:** Rubric golden fixtures including injection, truncation, disagreement, low confidence, and budget faults.

### R1-38: Gate 3 and escalation resolution

- **Refs:** AD §6.2 steps 6–7, §6.4; TD-10, TD-23; SA FR-C5, FR-I1–I4.
- **Depends:** R1-26, R1-28, R1-37.
- **Build:** Create human/policy/binding/open-rubric escalations atomically and resolve from stored criterion results without rerunning checks.
- **Acceptance:** A binding outcome cannot become accepted without human resolution; reissued verdict supersedes the escalated verdict and preserves criterion results.
- **Verify:** Binding refund and signed-resolution scenario tests.

### R1-39: Deadline and eligible-read sweeps

- **Refs:** AD §7.11; TD-38; SA FR-C5.
- **Depends:** R1-26, R1-28, R1-38.
- **Build:** Sweep on eligible human/orchestrator opens, set deadline `effective_at`, apply reject/hold, reopen hold, and exclude worker/actorless/export/verify/backup paths.
- **Acceptance:** A worker read never signs; an eligible read applies the default once; deadline-default rejection is marked separately.
- **Verify:** Frozen-clock sweep race and role matrix tests.

### R1-40: Assessment failure and retry lifecycle

- **Refs:** AD §6.9; TD-29; SA FR-C8.
- **Depends:** R1-28, R1-30, R1-34, R1-36, R1-38.
- **Build:** Classify outcome/usage/dependency faults, retry transient faults, append `assessment.failed`, and open infrastructure escalation after the configured count.
- **Acceptance:** Assay dependency failure issues no verdict or scorecard fact and remains retryable.
- **Verify:** Fault matrix for each resolver, context resolver, runner, and judge.

### R1-41: Task cancellation

- **Refs:** AD §6.9; TD-30, TD-44; SA FR-I6.
- **Depends:** R1-26, R1-27, R1-28, R1-38.
- **Build:** In one ordered batch append `task.cancelled`; `escalation.cancelled` for open escalations by id; `readback.closed(reason=task_cancelled, signal_id=null)` for pending expectations by verdict id; then `outcome.withdrawn` for submitted/unassessed outcomes by submission/id; refuse future intake/assessment.
- **Acceptance:** The batch is atomic and replayable; issued verdicts and scorecard facts remain unchanged; no cancellation leak is recorded; worker cancellation is refused.
- **Verify:** Cancellation ordering, closure signal-id invariant, reducer replay, authorization, and injected-rollback transaction tests.

### R1-42: Record verdict and re-assessment

- **Refs:** AD §6.5; TD-07, TD-31; SA FR-C6.
- **Depends:** R1-28, R1-37, R1-38, R1-40.
- **Build:** Pin submission-time DoD, issue linked reassessments, reuse unchanged context unless live, skip executed binding outcomes, and open no reassessment escalations.
- **Acceptance:** Reassessment never supersedes the record verdict or changes scorecard facts.
- **Verify:** Changed-standard/context-reuse scenario tests.

### R1-43: Verdict import and trusted keys

- **Refs:** AD §9.2; TD-37, TD-40; SA FR-D3, FR-E1.
- **Depends:** LLD-09, R1-22, R1-23, R1-24, R1-27, R1-28.
- **Build:** Read `identity.trusted_keys`, verify pinned keys and optional chain segment, enforce signed-subject exclusivity, append `verdict.imported` without rewriting its signed bytes, derive facts from the signed subject, and derive a separate effective attempt as one more than held record verdicts when the exporter could not count it; store that effective value only in the local fact and import report.
- **Acceptance:** Import is idempotent, missing/untrusted keys are refused, signed attempt remains unchanged, effective attempt is deterministic, and races with local assessment yield exactly one record verdict/fact.
- **Verify:** Import, bad-key, bad-segment, and concurrent-local/import tests.

### R1-44: Discovery and followups

- **Refs:** AD §6.6, §7.8; SA FR-K1–K4.
- **Depends:** R1-21, R1-27, R1-37, R1-38.
- **Build:** Add discovery learning/non-gating semantics, accepted followup proposals, `followup.require_signoff` escalation, and acknowledgement links.
- **Acceptance:** A missed KPI can be informational while learning criteria accept; required followup signoff blocks acceptance until resolved; Assay never creates the followup task.
- **Verify:** S3 discovery fixture and `followup ack` tests.

### R1-45: Ephemeral workspace engine

- **Refs:** AD §5.2, §7.3, §7.16, §9.6; TD-22, TD-34, TD-37, TD-39, TD-40; SA FR-H9.
- **Depends:** R1-24, R1-25, R1-28, R1-31, R1-35, R1-43.
- **Build:** Implement `workspace.mode: ephemeral`, required `dod.trusted_ref`, `workspace.opened` workflow/run/base metadata, base-commit DoD author, `<owner>/<repo>#<number>` task ID, signed subject repository/template ref, CI-secret signer, refusal of human/binding criteria, zero scorecard facts, and `init --mode ephemeral` ruleset/fallback guidance.
- **Acceptance:** Direct CLI CI execution produces accepted/rejected or assessment-error only; no ephemeral scorecard fact exists; exported verdict/segment imports into a persistent host.
- **Verify:** Ephemeral conformance suite with fake GitHub metadata and CI key.

### R1-46: Core public library and pipeline commands

- **Refs:** AD §8, §9.1–§9.2; TD-02, TD-03; SA FR-H1, FR-H2.
- **Depends:** R1-24–R1-45.
- **Build:** Complete `Assessor`, restricted `Intake`, protocols, shared typed results, and the commands available through R1-D: `init`, `task register/cancel`, `outcome submit`, `assess`, `verdict show/import`, `resolve`, `escalation list`, `followup ack`, `scorecard rank`, `rebuild`, `schema export`, and the initial `export`/`verify`. Preserve the R1-02 `--json`, `--as`, and exit conventions.
- **Acceptance:** Each listed command/API operation has success, authorization, usage, and runtime contract tests; CLI is a thin adapter over public APIs. Commands introduced by R1-E/F are intentionally deferred to R1-56.
- **Verify:** Core CLI/library contract suite and public-import allowlist.

### Checkpoint P — Complete core pipeline

- [ ] Reduced S1, S2, and S3 fixtures accept and reject through one pipeline; complete pack/live fixtures follow in R1-G.
- [ ] Undeclared/mismatched evidence fails Gate 0; mutable CRM evidence uses its snapshot and records drift.
- [ ] Injection evidence yields `open`, never a silent pass.
- [ ] Binding refund cannot be accepted without a human; deadline default is recorded separately.
- [ ] Concurrent human-criterion assessments produce one record verdict and one escalation.
- [ ] Eligible reads sweep; worker/actorless reads do not.
- [ ] Reassessment reuses unchanged context and does not touch the record scorecard.
- [ ] Verdict import is idempotent and exclusive with local assessment.
- [ ] Unpinned GitHub evidence fails a `computed` criterion in ephemeral mode.
- [ ] Baseline verification passes.

## R1-E — Scorecards and checker calibration

### R1-47: Full scorecard facts, windows, confidence, and ranking

- **Refs:** AD §7.10; TD-26, TD-31, TD-38, TD-40; SA FR-E1–E9.
- **Depends:** R1-22, R1-27, R1-39, R1-42, R1-43, R1-44.
- **Build:** Add delivery/discovery dimensions, count/time windows, standard segmentation, Wilson confidence, human/deadline counts, origin, ranking, and transaction-time `next`.
- **Acceptance:** Rank changes after the second task; reassessment does not change rank; deadline-default rejection does not lower first-pass acceptance by default.
- **Verify:** Fixed-dataset scorecard and ranking goldens.

### R1-48: Outcome signals and attribution

- **Refs:** AD §6.7, §7.12; TD-25; SA FR-L1, FR-L5.
- **Depends:** R1-26, R1-27, R1-47.
- **Build:** Record signal kinds, withdrawal, criterion/gap attribution, and signal-window effects without altering verdicts.
- **Acceptance:** A reopened case raises post-acceptance failure rate but leaves first-pass acceptance unchanged.
- **Verify:** Signal lifecycle and metric projection tests.

### R1-49: Audit sampling and review

- **Refs:** AD §7.12; TD-24; SA FR-L2.
- **Depends:** R1-26, R1-28, R1-47.
- **Build:** Add seeded sampling, task-type floor, new-agent and flagged oversampling, pending list, and attributed signed/asserted review.
- **Acceptance:** Selection is reproducible; review disagreement leaves the verdict unchanged and counts against the checker.
- **Verify:** Sampling golden and audit-review tests.

### R1-50: Calibration sets, checker metrics, and layer mix

- **Refs:** AD §6.7, §7.6, §7.12; TD-12, TD-24, TD-25, TD-32; SA FR-A10, FR-J4, FR-L3, FR-L4.
- **Depends:** R1-37, R1-42, R1-48, R1-49.
- **Build:** Add calibration examples/runs, rubric-human agreement, precision/disagreement/leak/gap/reassessment reports, and criterion layer mix by standard.
- **Acceptance:** Reports reproduce the SA step-3 proofs and never edit a DoD or verdict.
- **Verify:** Fixed-history report goldens.

### Checkpoint S — Scorecard and calibration

- [ ] Rank returns a different order after a second task changes the facts.
- [ ] Reopened case lowers precision and raises post-acceptance failure without touching first-pass acceptance.
- [ ] Sampled audit review leaves the verdict unchanged.
- [ ] Reassessment against a newer standard leaves the scorecard unchanged.
- [ ] Layer mix and checker reports segment by standard.
- [ ] This is an internal checkpoint only; no build is distributed.

## R1-F — Audit, provenance, readback, and operations

### R1-51: Deterministic full and incremental audit bundles

- **Refs:** AD §6.8, §7.2, §7.13; TD-16, TD-44; SA FR-F3, FR-F4.
- **Depends:** R1-23, R1-27, R1-43, R1-50.
- **Build:** Export deterministic tar bundles, standards/DoDs with complete portable CEL artifacts, evidence/readback manifests, verdicts, keys, head and incremental previous head; verify artifact canonical bytes/type environments/domain digests and readback closure motifs without compiling or executing CEL; support `--against`.
- **Acceptance:** Full/incremental bundles close over every referenced DoD/artifact/manifest; verification states trust tier/key source and rejects missing/altered/source-only artifacts plus tampered, malformed-closure, truncated, rewritten, or discontinuous bundles.
- **Verify:** Byte-identical export, artifact mutation/missing-reference, readback terminal-batch, incremental-chain, pinned-key, and against-witness tests.

### R1-52: Retained provenance

- **Refs:** AD §5.3, §6.8; TD-41; SA FR-B3, FR-F5.
- **Depends:** R1-24, R1-30, R1-32, R1-51.
- **Build:** Resolve/redact/validate bounded OTLP JSON, enforce trace consistency, store spans/hash/size/count, link assessment, and export/verify.
- **Acceptance:** Trace ID without spans fails retained mode; accepted stored spans verify after source deletion and never reach the judge.
- **Verify:** OTLP valid/invalid/oversize/hash fixtures and bundle test.

### R1-53: Binding readback lifecycle

- **Refs:** AD §6.4, §7.2, §7.9, §7.11–§7.12; TD-23, TD-38, TD-44; SA FR-I5.
- **Depends:** R1-39, R1-41, R1-48, R1-51.
- **Build:** Resolve declared external committed evidence, execute the persisted portable readback artifact, choose at most one mismatch per signal with `early > evaluation_error > assertion_false`, and append the exact atomic signal/leak/escalation/`readback.closed` batches for success, mismatch, duplicate, duplicate+mismatch, missing, `not_executed`, and cancellation; return ordered escalation tuples.
- **Acceptance:** Every transition is event-complete/replayable with exact closure reason and signal-id nullability; mismatch/duplicate transitions to leaked and cannot later emit missing; one signal cannot record two mismatch reasons; duplicate+mismatch opens and returns two escalations in fixed order; `not_executed`/cancellation close without leak.
- **Verify:** Frozen-clock state-machine, mismatch-precedence, atomic rollback/race, closure replay, no-late-missing, signal-id invariant, portable-artifact digest, and ordered-escalation suites.

### R1-54: Structured logs and OpenTelemetry

- **Refs:** AD §7.15; TD-27; SA NFR-8.
- **Depends:** R1-40, R1-46, R1-52.
- **Build:** Add JSON logs and optional assessment span tree with worker trace links, criterion IDs, decision, usage, and no secrets.
- **Acceptance:** Core works without the extra; enabled telemetry emits the documented hierarchy with redacted attributes.
- **Verify:** Captured-log and in-memory OTel exporter tests.

### R1-55: Keyring and optional-backend conformance

- **Refs:** AD §7.5, §7.8, §7.9; TD-11, TD-15.
- **Depends:** R1-13, R1-28, R1-34.
- **Build:** Finish keyring unlock-before-transaction behavior and run conformance for file/keyring/CI-secret signers and subprocess/container runners.
- **Acceptance:** Every backend produces/verifies compatible signatures or runner results; no prompt occurs while a write lock is held.
- **Verify:** Backend contract suite plus scheduled keyring/container jobs.

### R1-56: Final public API and command matrix

- **Refs:** AD §8, §9.1–§9.2; TD-02, TD-03, TD-15; SA FR-H1, FR-H2.
- **Depends:** R1-27, R1-46, R1-48–R1-55.
- **Build:** Add `key rotate`, `signal`, `audit list/review`, `scorecard show`, `report checker/layer-mix`, `calibrate add/run`, `export --since`, `verify --against/--trusted-keys`, and `backup`; run one matrix over every R1 library method/CLI command for `--json`, `--as`, role limits, exit codes, and error envelopes.
- **Acceptance:** Every AD §9.2 command is implemented exactly once through a public API, appears in generated help/docs, and has success, authorization, usage, runtime, and JSON contract coverage.
- **Verify:** Generated command inventory diff plus full CLI/library contract suite.

### Checkpoint A — Audit and provenance

- [ ] Full/incremental bundles verify without a workspace and state pinned versus bundle-only keys.
- [ ] Retained provenance survives deletion of its source and verifies by hash.
- [ ] Different, duplicate, and missing readbacks are immediate surface leaks.
- [ ] `not_executed` and cancellation close expectations without leaks.
- [ ] OTel is optional and structured logs contain no secrets.
- [ ] The final command inventory matches AD §9.2.
- [ ] Baseline verification passes.

## R1-G — Live scenarios, documentation, and release

### R1-57: Domain packs and complete scenario fixtures

- **Refs:** AD §5.2, §10, §14; SA §5, FR-A9, FR-K1.
- **Depends:** R1-46, R1-50, R1-53, R1-56.
- **Build:** Ship minimal software, business-operations, and applied-science packs as data/plugins and complete deterministic S1/S2/S3 fixtures.
- **Acceptance:** All three domains use one core pipeline with no domain branch in core code.
- **Verify:** Pack discovery and scenario fixture suite.

### R1-58: S2 separated reference host

- **Refs:** AD §9.1, §14; TD-33; SA §5 S2.
- **Depends:** R1-25, R1-46, R1-53, R1-56, R1-57.
- **Build:** Run worker subprocess without `.assay` access, submit via worker actor override, withhold binding execution, and report committed/not-executed.
- **Acceptance:** Policy context is resolved, human acceptance gates refund, records state Separated, and deliberate non-execution creates no leak.
- **Verify:** End-to-end reference-host test with local fake services.

### R1-59: S3 experiment runner

- **Refs:** AD §6.6, §14; SA §5 S3, FR-K1–K4.
- **Depends:** R1-44, R1-47, R1-56, R1-57.
- **Build:** Provide CLI runner showing hypothesis/protocol/results/analysis/KPI/followup flow.
- **Acceptance:** KPI miss is accepted on learning criteria and the runner consumes `spawn_followup`.
- **Verify:** End-to-end S3 walkthrough test.

### R1-60: S1 protected CI recipe and test repository

- **Refs:** AD §9.6, §14; TD-22, TD-34, TD-37, TD-39; SA FR-H9.
- **Depends:** R1-31, R1-43, R1-45, R1-56, R1-57.
- **Build:** Configure a dedicated repository with required-workflow ruleset or documented protected-branch `workflow_run` fallback; run protected evidence; publish verdict/segment artifact; import to persistent host.
- **Acceptance:** Rejected PR blocks and passes after rework; PR-controlled report is worker-grade and fails `computed`; imported verdict ranks the agent.
- **Verify:** Scheduled/live GitHub scenario and preserved run evidence.

### R1-61: User, operator, and auditor documentation

- **Refs:** AD §7.14, §9, §14; TD-33; SA §8 R1 release.
- **Depends:** R1-51, R1-56, R1-58–R1-60.
- **Build:** Write installation, config, trust tiers, separated setup, CLI/library, packs, audit, troubleshooting, and S1/S2/S3 walkthroughs.
- **Acceptance:** Every documented command is tested or generated; trust limitations and CI ruleset costs/fallback are explicit.
- **Verify:** Documentation link/command checks and clean-user walkthrough.

### R1-62: R2 readiness research

- **Refs:** AD §9.4; TD-21; SA risk 6.
- **Depends:** None; may run as soon as the plan is accepted.
- **Build:** Identify the Hermes repository/version and confirm source/test access; do not implement the adapter.
- **Acceptance:** R2 starts with a named source/version or an explicit owner decision that R2 is blocked pending access.
- **Verify:** Record evidence in the R2 design-note stub.

### R1-63: R1 release hardening and publication

- **Refs:** AD §10, §14; TD-01, TD-04, TD-28; SA §8 R1 release, NFR-5.
- **Depends:** Checkpoints C, V, P, S, A and R1-56–R1-62.
- **Build:** Run platform, live-provider, package, licence, security, clean-install, walkthrough, and performance gates; benchmark Gates 0–1 over ten immutable local JSON evidence items totaling 10 MiB and twenty deterministic criteria on the documented 2-vCPU Linux CI reference runner, excluding remote resolver/context latency; publish via PyPI Trusted Publishing.
- **Acceptance:** Every SA §8 proof passes on a clean install; warm-process Gates 0–1 p95 is at most 2.0 seconds across 30 benchmark iterations; release notes identify `assay/v0.1` as unstable; artifacts carry attestations.
- **Verify:** Reproducible benchmark report with runner metadata, release workflow dry run, artifact install, checksum/attestation verification, then merge/tag `v0.1.0`.

# 5. R2 — MCP and Hermes reach (`v1.0.0`)

## R2-01: Release baseline and R1 compatibility

- **Refs:** AD §7.1, §14; TD-09; SA §8 R2.
- **Depends:** R1 tag `v0.1.0`.
- **Build:** Create `release/r2`, pin the R1 public API/schema baseline, and require the full R1 suite on every change.
- **Acceptance:** Unrelated engine-feature changes fail review; R1 bundles and histories remain readable.
- **Verify:** R1 regression and compatibility-golden suites.

## R2-02: `assay-mcp` package and generated contracts

- **Refs:** AD §9.3, §10; TD-20; SA FR-H5.
- **Depends:** R2-01, R1-10, R1-29, R1-56.
- **Build:** Create the separate distribution using only public `assay` APIs and generated tool schemas.
- **Acceptance:** Package dependency inspection finds no private core imports and schemas match R1 exports.
- **Verify:** Package build/import and boundary tests.

## R2-03: MCP stdio transport and role-filtered tools

- **Refs:** AD §9.3; TD-20; SA FR-H5, FR-H8.
- **Depends:** R2-02.
- **Build:** Implement all nine tools, owner/orchestrator/worker lists, actor propagation, typed results, and handoff blocking.
- **Acceptance:** Worker advertises only submit/get-verdict; every tool maps to the same result as its public library call.
- **Verify:** MCP protocol/role tests over stdio.

## R2-04: MCP streamable HTTP security

- **Refs:** AD §7.16, §9.3; TD-20.
- **Depends:** R2-03.
- **Build:** Add localhost default, per-role bearer token, startup validation, redaction, and restart rotation.
- **Acceptance:** Missing/wrong-role tokens cannot invoke tools and never appear in logs.
- **Verify:** HTTP authorization and redaction tests.

## R2-05: MCP conformance and live S3

- **Refs:** AD §7.11, §9.3; SA §8 R2.
- **Depends:** R2-03, R2-04.
- **Build:** Test idempotency, decision results, eligible sweeps, pending work, and a real representative MCP client.
- **Acceptance:** S3 completes from an MCP client without Python and worker-role reads cannot sweep.
- **Verify:** Client integration suite plus recorded live scenario.

## R2-06: Hermes source spike and binding decision

- **Refs:** AD §9.4; TD-21; SA FR-H3, risk 6.
- **Depends:** R1-62, R2-01.
- **Build:** Inspect the pinned Hermes source and document review, comment/status, artifact, assignment, and test hooks.
- **Acceptance:** A stable enforceable hook is identified. If not, R2 is blocked and requires an architecture decision; Hermes is not silently dropped and contract freeze does not proceed.
- **Verify:** Reviewed design note with source links/version and executable spike test.

## R2-07: `assay-hermes` adapter

- **Refs:** AD §9.4; TD-21; SA FR-H3, FR-H8.
- **Depends:** R2-06.
- **Build:** Build outcomes, assess at review, attach failures, map accepted/rejected/escalated to done/changes-requested/blocked, and expose rank at assignment.
- **Acceptance:** No review handoff completes without an accepted verdict and the adapter imports no private core modules.
- **Verify:** Pinned Hermes harness tests.

## R2-08: Live Hermes S1

- **Refs:** AD §14; SA §5 S1, §8 R2.
- **Depends:** R2-07.
- **Build:** Run the software scenario on a real/pinned Hermes board.
- **Acceptance:** Rejection returns actionable failures to the card; rework reaches done; rank is visible at assignment.
- **Verify:** Preserved board/run evidence and adapter logs without secrets.

## R2-09: `assay/v1` contract freeze

- **Refs:** AD §7.1, §14; TD-09; SA NFR-12.
- **Depends:** R2-05, R2-08.
- **Build:** Resolve v0 contract defects found by MCP/Hermes, add upcasters, publish v1 goldens, and enforce additive-only compatibility.
- **Acceptance:** Every R1 event/bundle rebuilds/verifies and schema compatibility rejects removal/retype after freeze.
- **Verify:** Historical-corpus and schema-diff gates.

## R2-10: R2 release

- **Refs:** AD §14; SA §8 R2.
- **Depends:** R2-09.
- **Build:** Publish lockstep `assay`, `assay-mcp`, and `assay-hermes` `1.0.0`, documentation, and compatibility policy.
- **Acceptance:** Clean installs complete MCP S3 and Hermes S1; R1 artifacts remain valid.
- **Verify:** Release workflow, attestations, clean installs, then merge/tag `v1.0.0`.

# 6. R3 — GitHub Action packaging (`v1.1.0`)

R3 does not implement ephemeral mode, source trust, CI signing, subject fields, or scorecard suppression. It wires GitHub inputs and outputs to the R1 engine that already implements them.

## R3-01: Action package and input/output contract

- **Refs:** AD §9.5; TD-22; SA FR-H4, FR-H8.
- **Depends:** R2 tag `v1.0.0`, R1-45.
- **Build:** Add `action.yml`, documented permissions, inputs, deterministic outputs, and agent-identity precedence: explicit input → label → commit trailer → `unknown`.
- **Acceptance:** Invalid inputs fail before engine invocation and generated documentation matches metadata.
- **Verify:** Action metadata and input-resolution tests.

## R3-02: Container image around the current CLI

- **Refs:** AD §9.5, §10; TD-04, TD-22.
- **Depends:** R3-01.
- **Build:** Build pinned Linux/amd64 image with the current `1.1.0` CLI code, non-root execution where feasible, SBOM, and provenance.
- **Acceptance:** Image digest runs the same CLI conformance suite as the wheel and contains no build credentials.
- **Verify:** Container smoke/conformance, SBOM, and secret scans.

## R3-03: Protected-ref orchestration adapter

- **Refs:** AD §9.5–§9.6; TD-22, TD-34.
- **Depends:** R3-02, R1-45.
- **Build:** Fetch base-ref config/template, collect GitHub metadata, and invoke the existing R1 ephemeral initialization/registration APIs. Do not duplicate validation in Action code.
- **Acceptance:** Direct R1 CI recipe and Action produce equivalent registered task/subject/workspace metadata for the same fixture.
- **Verify:** Adapter equivalence tests with fake GitHub context.

## R3-04: Evidence command and artifact wiring

- **Refs:** AD §7.3, §9.5; TD-39.
- **Depends:** R3-03, R1-31.
- **Build:** Run protected template-declared commands, upload/gather named artifacts, and pass references to the R1 resolver; producer trust remains engine-owned.
- **Acceptance:** The Action cannot promote evidence state and an unpinned artifact receives the same R1 failure as the CLI recipe.
- **Verify:** Action/CLI evidence equivalence tests.

## R3-05: Assessment, signing, and decision mapping

- **Refs:** AD §9.2, §9.5–§9.6; TD-22, TD-34.
- **Depends:** R3-03, R3-04.
- **Build:** Pass CI key/actor/outcome inputs to R1, run assessment, and map accepted/rejected/assessment-error. Ephemeral registration already prevents escalated outcomes.
- **Acceptance:** No Action-only engine branch exists; exit and JSON results match direct CLI execution.
- **Verify:** Accepted, rejected, invalid-DoD, and dependency-error integration tests.

## R3-06: Check run and PR comment

- **Refs:** AD §9.5; SA FR-H4, FR-H8.
- **Depends:** R3-05.
- **Build:** Idempotently create/update one check and one comment with decision, failed criteria, and observed/expected values.
- **Acceptance:** Reruns update rather than duplicate; rejection blocks through branch protection.
- **Verify:** Mock GitHub API tests and live rerun test.

## R3-07: Verdict artifact and persistent import handoff

- **Refs:** AD §9.5–§9.6; TD-37, TD-40.
- **Depends:** R3-05, R1-43.
- **Build:** Upload verdict and chain segment with documented retention/trusted-key/import workflow.
- **Acceptance:** Persistent import ranks the agent and local/import record-verdict exclusivity remains enforced.
- **Verify:** Artifact round-trip into a clean persistent workspace.

## R3-08: Adversarial GitHub validation

- **Refs:** AD §7.14, §9.6; TD-22, TD-39; SA risk 12, risk 15.
- **Depends:** R3-06, R3-07.
- **Build:** Test PR edits to workflow/template/config/evidence, fork PRs, permissions, missing token/key, artifact expiry, and log redaction.
- **Acceptance:** No PR-controlled input can lower the protected bar or forge computed/observed evidence.
- **Verify:** Adversarial fixture repository and scheduled workflow.

## R3-09: Live branch-protection proof

- **Refs:** AD §9.5; SA §8 R3.
- **Depends:** R3-08.
- **Build:** Run the Action in the dedicated ruleset/fallback test repository.
- **Acceptance:** Bad PR is blocked, corrected PR passes, check summary is actionable, and imported scorecard names the agent.
- **Verify:** Preserved live run URLs/artifacts and rollback drill.

## R3-10: R3 release

- **Refs:** AD §10, §14; SA §8 R3.
- **Depends:** R3-09.
- **Build:** Publish lockstep `1.1.0` Python distributions and immutable Action/image references; Python packages contain only compatible fixes/packaging changes.
- **Acceptance:** R1/R2 regression suites and R3 live proof pass; `assay/v1` schema diff is additive-only.
- **Verify:** Clean installs, image digest, Action major tag, attestations, then merge/tag `v1.1.0`.

# 7. Later — ordered epics

## L-01: Sealed personal data and erasure

- **Entry:** Any deployment intends to process real personal data.
- **Scope:** Per-task data keys, authenticated encryption, key backup, sealed-field access, and `task erase`.
- **Exit:** Erasure destroys plaintext access without breaking chain/signature verification.

## L-02: HTTP/server surface

- **Entry:** Demonstrated demand for remote intake and assessment.
- **Scope:** Implement the published interface schema, authentication, rate limits, deployment packaging, and operational security.
- **Exit:** Remote behavior passes the same public API conformance suite.

## L-03: Multi-team store and hosted operation

- **Entry:** SQLite single-writer or workspace isolation is insufficient.
- **Scope:** New `StateStore`, tenant isolation, migrations, and multi-team scorecard controls.
- **Exit:** Engine semantics and historical bundle verification remain unchanged.

## L-04: External anchoring / Attested tier

- **Entry:** Users require independent proof of when a chain head existed.
- **Scope:** Transparency-log or timestamp anchoring and offline receipt verification.
- **Exit:** Verifier distinguishes Separated from Attested evidence.

## L-05: Followup yield

- **Entry:** Enough acknowledged followups exist for meaningful measurement.
- **Scope:** Link accepted followup tasks into discovery scorecards.
- **Exit:** Yield is reproducible from append-only facts.

## L-06: A2A extension proposal

- **Entry:** `assay/v1` remains stable through R3.
- **Scope:** Publish interoperability mappings without adding a framework dependency to core.
- **Exit:** Proposal maps all required DoD/evidence/verdict fields and trust limitations.

## L-07: Optional domain integrations

- **Entry:** Repeated user demand proves value.
- **Scope:** Certified-measure resolver and agentic-analytics fixtures as packs/plugins.
- **Exit:** No domain-specific core branch or mandatory dependency is introduced.
