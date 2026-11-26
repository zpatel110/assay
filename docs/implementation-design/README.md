# Assay Implementation Design Packets

This directory contains the low-level implementation design required by `IMPLEMENTATION_PLAN.md` v0.7. Architecture authority remains:

1. [`../ARCHITECTURE_DESIGN.md`](../ARCHITECTURE_DESIGN.md) for design and implementation;
2. [`../solution-architecture.md`](../solution-architecture.md) for requirements and solution approach;
3. [`../IMPLEMENTATION_PLAN.md`](../IMPLEMENTATION_PLAN.md) for order and checkpoints.

No packet is self-accepted. Every packet requires project-owner acceptance after an independent fresh-context review. Acceptance is valid only when its header has reviewer reference, owner, date, and impact-check metadata completed.

## Packet index

| Packet | File | Status | First acceptance gate | Primary ownership |
|---|---|---|---|---|
| LLD-01 | [`00-conventions-public-api.md`](00-conventions-public-api.md) | Accepted | release/r1 creation and R1-02 | public API, actors, errors, protocols, CLI mapping |
| LLD-02 | [`01-contract-config-dod.md`](01-contract-config-dod.md) | Accepted | release/r1 creation and R1-05 | models, config, DoD normalization, CEL, schemas |
| LLD-03 | [`02-events-signing-keys.md`](02-events-signing-keys.md) | Accepted | R1-13 | event versions, exact bytes, signing, key lifecycle |
| LLD-04 | [`03-store-projections-transactions.md`](03-store-projections-transactions.md) | Accepted | R1-14 | DDL, projections, migrations, atomic append |
| LLD-05 | [`04-evidence-resolution-extraction.md`](04-evidence-resolution-extraction.md) | Accepted | R1-15 | source trust, resolvers, extractors, snapshots, redaction |
| LLD-06 | [`05-pipeline-verdict-failures.md`](05-pipeline-verdict-failures.md) | Accepted | R1-19 | gates, attribution, decisions, retries, verdict commit |
| LLD-07 | [`06-judge-rubric.md`](06-judge-rubric.md) | Accepted | R1-35 | prompt, budget, providers, variants, confidence |
| LLD-08 | [`07-identity-escalation-readback.md`](07-identity-escalation-readback.md) | Accepted | R1-25 | trust, SSH identity, escalation, deadlines, readback |
| LLD-09 | [`08-scorecard-audit-ci.md`](08-scorecard-audit-ci.md) | Accepted | R1-22 | facts/rank, calibration, bundles/import, ephemeral CI |

LLD-01 through LLD-09 are Accepted by Zahid Patel on 2026-11-25. Each header names the independent review.

## Dependency and acceptance map

```text
LLD-01 ─┬─> LLD-02
        ├─> LLD-03 ─> LLD-04
        └────────────> LLD-05
LLD-02 ──────────────> LLD-05
LLD-03 + LLD-04 + LLD-05 ─> LLD-06
LLD-01 + LLD-02 + LLD-05 + LLD-06 contracts ─> LLD-07
LLD-01 + LLD-02 + LLD-04 + LLD-05 + LLD-06 contracts ─> LLD-08
LLD-01..LLD-06 ─> LLD-09 minimal rules (accepted before R1-22)
LLD-07 + LLD-08 ─> later LLD-09 rubric/human projections
```

Acceptance order is not blanket pre-acceptance: accept LLD-01/02 before `release/r1`; then accept each Draft immediately before its first consumer. A post-acceptance change requires:

1. status returned to `In review`;
2. affected packet links and golden fixtures updated;
3. completed consumers identified from the task map below;
4. fresh-context independent review;
5. owner re-acceptance and completed impact metadata.

## Single-owner contract rules

- LLD-01 owns public interfaces and errors; packets may extend packet-specific models but not redefine actor/result conventions.
- LLD-02 owns primitive/entity/config/DoD fields and canonical content hashes.
- LLD-03 owns cryptographic and event bytes; LLD-04 stores those bytes unchanged.
- LLD-04 owns transaction semantics and projection persistence; domain packets supply preconditions/reducers.
- LLD-05 owns source/extraction errors; LLD-06 owns their criterion/assessment/usage attribution.
- LLD-06 owns integration contracts (`RubricPort`, `HumanGatePort`, result/fault shapes), gate order and decision without depending on LLD-07/08. LLD-07 and LLD-08 implement those contracts.
- LLD-09 derives facts from signed verdicts and owns ephemeral-CI engine behavior.
- R3 may map GitHub inputs/outputs and artifacts only. It must not implement source trust, task/subject construction, signing, assessment, import exclusivity, or scorecard suppression.
- Signed records contain no floats. JCS, signature, and event-chain bytes are controlled only by LLD-02/03 goldens.
- The Python actor API is constructor-default plus explicit per-call `actor=` override on every operation.
- Core imports no agent framework or surface package; plugins cross only public Protocol/model boundaries.

## All-task consistency map

The map covers all 83 numbered tasks: R1-01–R1-63, R2-01–R2-10, and R3-01–R3-10.

### R1 (63 tasks)

| Tasks | Packet control or consistency result |
|---|---|
| R1-01–R1-03 | LLD-01; package/test foundations preserve public boundary and CLI envelope |
| R1-04 | LLD-01/02; CEL runner seam and conformance, no behavior pulled forward |
| R1-05, R1-06, R1-07, R1-08, R1-09, R1-10 | LLD-02; exact primitives/entities, presence-aware config, portable CEL artifacts/activation, normalization and schemas |
| R1-11–R1-12 | LLD-01/02; contract-only init, runtime subset, actor precedence |
| R1-13 | LLD-03 acceptance gate |
| R1-14 | LLD-03/04 acceptance gate; minimal slice projections only |
| R1-15 | LLD-05 acceptance gate; file/HTTPS JSON/YAML and mutable snapshot only |
| R1-16–R1-18 | LLD-01/02/04/05; registration, intake, and context |
| R1-19–R1-21 | LLD-06 acceptance gate plus LLD-03/04/05; thin Gates 0–1 commit |
| R1-22–R1-23 | LLD-09 acceptance gate and minimal fact/export rules; no full scorecard pulled forward |
| R1-24 | LLD-02 effective-policy/config precedence |
| R1-25–R1-26 | LLD-08 acceptance gate; tier diagnostics, roles, SSH requests |
| R1-27–R1-28 | LLD-03/04; complete reducers/upcasters/rotation and generic atomic append |
| R1-29 | LLD-01/05; entry points and public conformance fixtures |
| R1-30, R1-31, R1-32 | LLD-05; secure resolvers, producer metadata, extractors/redaction |
| R1-33–R1-34 | LLD-02/05 and LLD-01 runner protocol; sample path and sandbox policy |
| R1-35, R1-36, R1-37 | LLD-07 acceptance gate plus LLD-06; judge, providers, Gate 2 |
| R1-38–R1-39 | LLD-06/08; Gate 3, resolution, eligible sweeps |
| R1-40–R1-42 | LLD-06/08; failure lifecycle, cancellation, record/reassessment |
| R1-43 | LLD-09 trusted-import section; exclusive record fact; acceptance required before implementation |
| R1-44 | LLD-02/06/09; discovery/followups, no task creation |
| R1-45 | LLD-05/08/09; complete ephemeral engine in R1, zero facts |
| R1-46 | LLD-01 and all behavior packets; core command/API matrix |
| R1-47–R1-50 | LLD-09; full facts/windows/rank/signals/audits/calibration |
| R1-51–R1-52 | LLD-02/05/09; deterministic bundles verify portable artifacts/manifests and retained provenance |
| R1-53 | LLD-02/03/04/08/09; event-complete readback lifecycle, ordered escalations and surface-leak metrics |
| R1-54–R1-55 | LLD-03/05/06; redacted telemetry and backend conformance |
| R1-56 | LLD-01; final public API/CLI matrix, behavior delegated to owner packets |
| R1-57, R1-58, R1-59, R1-60 | all packets as scenario/live conformance; same core pipeline |
| R1-61 | packet-derived operator/auditor documentation; no new behavior |
| R1-62 | no LLD behavior; Hermes research note only |
| R1-63 | requires all packet acceptances and golden/conformance suites; no early distribution |

### R2 (10 tasks)

| Task | Consistency result |
|---|---|
| R2-01 | LLD-01/02/03 compatibility baseline; all R1 histories readable |
| R2-02 | LLD-01 public-only adapter boundary and LLD-02 generated schemas |
| R2-03 | LLD-01 actor/results and LLD-08 role-filtered operations |
| R2-04 | transport security is adapter-owned; core error/redaction rules preserved |
| R2-05 | LLD-08 eligible sweeps and LLD-01 result equivalence |
| R2-06 | research/design note only; no engine change |
| R2-07 | LLD-01 public-only adapter; LLD-08 withholding contract |
| R2-08 | live use of unchanged R1 pipeline |
| R2-09 | LLD-02/03/04 upcasters and additive `assay/v1` freeze |
| R2-10 | packaging only; no engine capability addition |

### R3 (10 tasks)

| Task | Consistency result |
|---|---|
| R3-01 | Action input/identity precedence only; invokes LLD-09 engine |
| R3-02 | container packaging around current CLI |
| R3-03 | adapter fetches protected inputs and calls R1 ephemeral APIs; no validation duplication |
| R3-04 | command/artifact wiring only; LLD-05/09 own producer trust |
| R3-05 | passes key/actor/outcome and maps LLD-01 result/exit; R1 owns signing/decision |
| R3-06 | check/comment presentation and idempotent GitHub write only |
| R3-07 | artifact transport; LLD-09 owns verification/import/facts |
| R3-08 | adversarial proof that Action cannot override R1 trust controls |
| R3-09 | live branch-protection proof over unchanged R1 engine |
| R3-10 | lockstep packaging/release; additive-only schema gate |

## Review checklist

Each independent reviewer should verify:

- [ ] Packet status is not `Accepted` and acceptance metadata is unfilled before review.
- [ ] Controlling AD/SA sections, TDs, FRs/NFRs, and consuming tasks are accurate.
- [ ] Scope/non-goals keep the R1 thin S2 slice thin.
- [ ] Public/internal ownership and dependency directions are explicit.
- [ ] Signatures, Pydantic rules, JSON forms, DDL, algorithms, transactions, and state tables are implementable without invention.
- [ ] Signed/event-bound data recursively rejects floats.
- [ ] JCS/hash/signature/key encodings have exact golden vectors.
- [ ] Actor constructor default and per-call override are preserved on every facade.
- [ ] Faults are consistently classified as usage, criterion, or assessment.
- [ ] Secrets/evidence/context/private keys are excluded from logs/events where required.
- [ ] Unit, integration, conformance, golden, scenario, race, and adversarial fixtures are named.
- [ ] No packet creates framework imports in core or crosses plugin boundaries.
- [ ] No external early-tester/prerelease distribution exists before complete R1.
- [ ] R1 implements all ephemeral engine behavior; R3 only packages/wires it.
- [ ] Genuine open decisions include a recommendation and downstream impact.
- [ ] Cross-links identify one owner for every shared contract.

## Resolved owner decisions

AD v0.12 TD-42 records the first-pass owner decisions applied across these packets: Markdown-list rubric clauses; workspace-bound SSH requests with ±5-minute time and one-use ULID nonce; local-fact-only imported effective attempt; raw previous-digest and raw Ed25519 key-id bytes; WAL plus `synchronous=FULL`; 100% first-N new-agent audit; model-only judge independence; fixed TD-26 ranking with display-only weights; adapters outside the core plugin system; two-stage `when`; and exact no-fallback ephemeral author history. TD-43 records the second-pass state/Git/guard/failure/readback-metric decisions. TD-44 records replayable committed-readback manifests, portable canonical CEL artifacts with fail-closed execution, presence-aware canonical task policy, Stage-A/Stage-B evidence merging, exact audit-rate normalization, event-complete readback closure, and one mismatch per signal with fixed precedence. These resolved constraints do not constitute packet acceptance.

The TD-42–TD-44 record is not what accepted these packets. Zahid Patel accepted LLD-01 through LLD-09 on 2026-11-25.
