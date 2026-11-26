# Assay — System Architecture and High-Level Design

> **Status:** Accepted v0.12 on 2026-11-25 by Zahid Patel, after review. Prior status: Draft v0.12, November 2026. Technical decisions TD-01 – TD-28 accepted by the project owner on 7 Nov 2026; TD-29 and TD-30 added in v0.3 from the same review. v0.4 applied the architecture review of 7 Nov 2026 (TD-31 – TD-35). v0.5 applied the second review (TD-36 – TD-38). v0.6 applies the third and final review of 7 Nov 2026: TD-39 (evidence producers in a CI gate) and TD-40 (verdict subject and import rules) added; TD-07, TD-10, TD-22, TD-23, TD-34, TD-36, TD-37 and TD-38 revised. v0.7 adds TD-41 (retained provenance). v0.8 records the no-prerelease decision. v0.9 records the first corrective LLD decisions in TD-42. v0.10 records the owner-approved evidence-state order in TD-43. v0.11 records TD-44; v0.12 closes its portable-CEL, policy-presence, Stage-B merge, and event-complete readback details.
> **Upstream:** `solution-architecture.md` v0.16 in this directory (requirements, decisions, delivery strategy). Requirement IDs (`FR-*`, `NFR-*`) and release labels (R1, R2, R3) in this document refer to that file. Where the two differ, §13 of this document records the deviation and this document governs for design and implementation.
> **Audience:** people implementing or reviewing Assay. Read §1–§2 for the model, §6 for how an assessment runs, §11 for every technical decision and why.
> **Not in this document:** task-level implementation plan, test plans, per-surface design notes for R2/R3 (Hermes hook points, GitHub check-run wiring). Those follow once this document is agreed.

---

## 1. What Assay is

Assay is an acceptance service for work delegated to AI agents. A task is registered with a machine-readable **definition of done**. A worker agent delivers an **outcome**: artifacts plus evidence. Assay checks that the evidence is complete and untampered, runs deterministic checks, grades rubric criteria with an independent judge model, holds the outcome for a person where the definition of done or policy requires it, and issues a signed **verdict** — `accepted`, `rejected` or `escalated` — with every failed criterion and the reasoning attached. Every verdict updates a per-agent **scorecard** that an orchestrator can query before it assigns the next task, and Assay measures its own checker against downstream outcomes so a high acceptance rate cannot hide a leaky standard.

In a managed agent system there are three roles: something that plans and assigns work (an orchestrator), something that watches work in flight (a supervisor), and something that decides whether delivered work met the bar and keeps the track record (an assessor). Assay is the assessor only. It does not plan, assign, monitor mid-flight, route, demote or replace agents. It answers; the caller decides.

| In scope | Out of scope |
|---|---|
| Versioned definition-of-done contract | Task decomposition, assignment, routing |
| Outcome and evidence intake with integrity checks | Mid-flight monitoring, heartbeats, stall detection |
| Four-gate assessment: integrity, deterministic, rubric, human | Dashboards or any display-only surface |
| Signed verdict with a full assessment record | Offline eval suites and benchmark harnesses |
| Per-agent scorecards (delivery and discovery) and rank query | Automatic demotion or replacement of agents |
| Checker calibration: outcome signals, audit sampling, criterion attribution | Blame assignment across multi-agent traces |
| Audit export and offline verification | Hosted service, HTTP server, A2A extension (Later) |
| Surfaces: Python library, CLI (R1); Hermes adapter, MCP server (R2); GitHub Action (R3) | |

---

## 2. Architecture principles

1. **Deterministic first.** Integrity and deterministic checks decide. Rubric judgment adds a grade and a rationale and never overrides a failed check.
2. **Evidence required.** A claim without evidence fails. Missing evidence is a verdict, not a warning.
3. **Independent.** The worker never grades, never writes to the store, never sets its own bar. The judge model differs from the worker's model; the provider may be the same and is recorded. Whether these hold against a worker that tries to break them, or only by convention, depends on the deployment's trust tier (§7.14.1), and the record says which.
4. **The bar is fixed before the work and versioned after.** Changing it is allowed; hiding the change is not. Every verdict cites the version it was judged against.
5. **Record the reasoning.** A verdict can be explained from its assessment record alone, offline, by someone who has never run Assay.
6. **Open contract, local engine.** Schemas are published; the engine runs next to the agent; artifacts never have to leave the machine.
7. **Assay answers, the caller decides.** Routing, demotion, task creation and execution belong to the orchestrator and the human.
8. **The checker is measured too.** First-pass acceptance is a proxy; post-acceptance failure is the truth. Both are reported, side by side.
9. **Success is not parity.** A return code, a "done", or `success: true` is not evidence. Only a re-read of the resulting state is.

---

## 3. System context

![System context: task owner/orchestrator and worker agent reach Assay through the surfaces (library, CLI, MCP, Hermes adapter, GitHub Action); the core runs Contract → Intake → Pipeline (G0 integrity → context → G1 deterministic → G2 rubric → G3 human → decision) → signed Verdict, which feeds the Scorecard, with Escalations and Calibration alongside; plugins (CheckRunner, JudgeProvider, EvidenceResolver, ContextResolver, Extractor, Signer, StateStore) sit between core and the SQLite hash-chained event store; the auditor reads the exported bundle and verifies offline.](images/system-context.png)

| Actor | Kind | What it does with Assay | Write path |
|---|---|---|---|
| **Task owner** | Human | Registers and cancels tasks and definitions of done; resolves escalations and audit reviews; triages outcome signals | Full |
| **Orchestrator** | System (Hermes, a CI pipeline, a LangGraph graph, a script) | Registers and cancels tasks on the owner's behalf; triggers assessment; queries `scorecard rank`; acknowledges `spawn_followup`; reports outcome signals | Everything except resolving escalations and authoring a DoD for a task it is also the worker on |
| **Worker agent** | System | Submits outcomes (artifacts, evidence, actuals). Nothing else | Intake only |
| **Judge** | External model endpoint | Grades rubric criteria | None (called by Assay) |
| **Auditor** | Human | Takes an audit bundle, runs `assay verify`, reads assessment records | None (reads a bundle) |

Every event records its actor (`kind` ∈ {human, orchestrator, worker, assay}, `id`) and how that identity was established (`identity`: `asserted` or `signed`). The caller supplies the actor through `--as`, `ASSAY_ACTOR` or the workspace config, and it is recorded as asserted unless a human signs the operation (§7.14.2). Independence rules (§7.14) are enforced on actor identity, not on the surface used, so they are as strong as the deployment's trust tier (§7.14.1).

---

## 4. Logical architecture

| Component | Responsibility | Requirements |
|---|---|---|
| **Contract** | Typed models for every entity; JSON Schema export; DoD loader (YAML → model, shorthand expansion, template `extends`, standard identity, evidence source declarations); assertion environment | FR-A1–A7, FR-F1, NFR-12 |
| **Intake** | Task registration (records a DoD version and its standard with actor; checks the judge budget; refuses human criteria in ephemeral mode), task cancellation, outcome submission (matches declared sources and producers, hashes evidence, snapshots mutable sources and retained provenance, idempotent with conflict detection), verdict import against trusted keys, signal and review intake | FR-A3, FR-A4, FR-B1–B7, FR-I6, FR-L1 |
| **Gate 0 — Integrity** | Presence, re-hash against intake for immutable sources and drift recording for mutable ones, declared source, time window, provenance, evidence state, budget actuals | FR-C1, FR-B6, FR-B7, FR-A8, FR-F5 |
| **Context resolution** | Resolves structured `context:` bindings once per assessment in the persisted two-stage dependency order: guard closure over Stage-A extraction first, then remaining assertion context over merged Stage-A+Stage-B extraction; records values with their source | FR-A5 |
| **Gate 1 — Deterministic** | CEL assertions over extracted evidence and context, via a check runner; evaluation errors fail with their own reason | FR-C2, FR-C7, FR-G4 |
| **Gate 2 — Rubric** | Judge calls under a fixed prompt contract: presentation variants, confidence, injection screening, token budget, independence check | FR-C3, FR-C4, FR-J1–J5, FR-G3 |
| **Gate 3 — Human** | Human criteria, `open` rubric results and policy triggers → escalations with deadlines and defaults; `binding` rules; lazy sweep of expired deadlines and overdue readbacks by any process that may sign | FR-C5, FR-I1–I5 |
| **Pipeline runner** | Orders the gates; applies `rubric.always_run`; separates assessment failure (Assay's fault, no verdict) from criterion failure; bounded retries; commits the verdict, its escalations, the scorecard update and the audit request by compare-and-append in one transaction | FR-C8 |
| **Verdict** | Decision derivation, assessment record, `next` hint, `spawn_followup`, canonical serialisation, chain position, signature | FR-D1–D6, FR-K3 |
| **Scorecard** | Projection from record verdicts and signals; delivery and discovery dimensions; windows; confidence; rank query; segmentation by standard | FR-E1–E9, FR-K4 |
| **Calibration** | Outcome signals, binding readback checks, audit sampling, criterion attribution, checker metrics, layer-mix report | FR-L1–L5, FR-A10, FR-I5 |
| **Store** | SQLite; append-only hash-chained event log (signing keys included) as source of truth; rebuildable projections | FR-F2, NFR-1, NFR-2, NFR-9 |
| **Identity** | Resolves the acting actor (`--as`, `ASSAY_ACTOR`, config); verifies optional human signatures against `allowed_signers`; applies strict-mode command limits | FR-A4, FR-G2, FR-I2 |
| **Configuration** | `.assay/config.yaml`: every policy knob with its default, layered with canonical task policy fields, environment and CLI flags; workspace mode and trust tier; effective values recorded on the assessment record | §7.16 |
| **Audit** | Bundle export; offline verifier | FR-F3, FR-F4 |
| **Plugins** | `CheckRunner`, `JudgeProvider`, `EvidenceResolver`, `ContextResolver`, `Extractor`, `Signer`, `StateStore` | NFR-11 |
| **Surfaces** | Library, CLI, MCP server, Hermes adapter, GitHub Action | FR-H1–H8 |

The core (`assay` package) depends on none of the surfaces and imports no agent framework (NFR-3). Surfaces depend on the core.

---

## 5. Domain model

### 5.1 Entities

| Entity | Identity | Key fields | Mutability |
|---|---|---|---|
| **Task** | `task_id` (caller-supplied, unique per workspace) | `task_type`, `work_type` (delivery \| discovery), `assigned_to` (agent id, optional), `binding` (bool), effective `budget`, `provenance` (optional \| required \| retained), `audit.sample_rate`, `followup.allowed`, `registered_at`, `current_dod_version`, `state` (open \| cancelled); omitted task policy does not override repository/user/global configuration | Metadata immutable after registration except `current_dod_version`, `assigned_to`, `state` |
| **DefinitionOfDone** | (`task_id`, `version`) | `author` (actor), `reason`, `recorded_at`, `standard` {ref, version, hash}, `evidence` (name → declared source, state, `mutable`), `context` (name → binding), `criteria[]`, `readback` (binding tasks: `assert`, effective `expected_within`, evidence declarations), persisted compilation (canonical versioned portable checked-expression bytes, type environments, direct roots, guard dependency plans, domain-separated artifact and aggregate digests), `body_hash` | Immutable per version |
| **Criterion** | `id` within a DoD | `check` (deterministic \| rubric \| human), `assert` (CEL) or `rubric` + `threshold`, `evidence[]` (names), `gating` (default true), `binding`, `when` (CEL guard), `min_state`, `on_timeout` (reject \| hold), `deadline`, `runner` + `runner_sha256` (custom runner only) | Part of the DoD version |
| **Outcome** | (`task_id`, `outcome_id`), `attempt` | `worker` {agent_id, model, provider, version}, `artifacts[]`, `evidence[]`, `actuals` {tokens, wallclock_minutes, cost}, `provenance` {trace_id, spans_ref; when retained also `sha256`, `size`, `span_count` and the stored spans, §5.3}, `followups[]` (proposals; discovery only), `manifest_hash`, `submitted_at`, `state` (submitted \| assessed \| withdrawn) | Immutable after submission; `state` is derived |
| **Artifact** | `id` within an outcome | `type` (free-form: `pull_request`, `notebook`, `document`, `record`, `dataset`, …), `ref` (URI, path or record id), `version` (commit, revision or record version), `producer`, optional `sha256` and `media_type` | Immutable. The thing delivered; evidence items are the proof about it |
| **EvidenceItem** | `name` within an outcome | `media_type`, `ref` or `inline`, optional `sha256`/`size` under the failed-fetch rules, `producer` (who made it; for a CI artifact the producing run's `workflow_ref`, 40-hex Git `workflow_sha` and whether that workflow was ruleset-sourced, §7.3), `produced_at`, `produced_at_source` (resolver \| worker), pre-acceptance `state` (modeled \| predicted \| recommended \| computed \| observed), `source_match` (declared \| undeclared \| mismatch), `fetch_state`/safe error, `snapshot` (extracted JSON, mutable declared sources only, §5.3; `null` with `extract_error` when extraction failed) | Immutable |
| **ReadbackEvidenceManifest** | (`verdict_id`, `signal_id`) | Sorted committed evidence items with required external `ref`, source match, fetch state, SHA-256/size, producer/timestamp, extracted JSON or safe failure, fixed state `committed`, and manifest hash; inline committed evidence is invalid | Immutable; embedded in committed signal event and projected for replay |
| **Verdict** | `verdict_id` (ULID) | `task_id`, `outcome_id`, `dod_version`, `standard`, `kind` (record \| reassessment), `subject` {task_type, work_type, worker {agent_id, model, provider}, attempt, actuals, budget, and in ephemeral mode repository and template_ref} (TD-40), `decision` (accepted \| rejected \| escalated), `criteria[]` results (pass \| fail \| skipped \| informational \| open, each with a `reason`), `context_values`, `assessment` (record), `next`, `followups[]`, `assay_version`, `issued_at`, `effective_at`, `chain_seq`, `chain_head`, `key_id`, `signature`, `supersedes`, `reassessment_of` | Immutable; may be superseded. `origin` (local \| imported) is a property of the event that brought the verdict into this store, not of the signed document |
| **AssessmentRecord** | Embedded in Verdict | Per criterion: check type, evidence names + hashes + source match + `source_drift` + producer, context values used and whether each was resolved live or reused from the record verdict (§6.5), result, reason, observed value, expected; for rubric: provider, model, prompt_template_hash, sampling parameters actually sent, per-variant scores and rationales, aggregate score, confidence (or `unmeasured`), `injection_suspected` and the pre-scan matches, truncation, usage; for human: escalation id; the check runner name and version; the trust tier and effective configuration (§7.16) | Immutable |
| **Escalation** | `escalation_id` | `task_id`, `outcome_id`, `criterion_id` or `trigger`, `options`, `deadline`, `default` (reject \| hold), `opened_at`, `reopens` (escalation id, for a `hold` re-opened after expiry), `state` (open \| resolved \| expired \| cancelled), `resolution` {actor, decision, reason, at}; `actor` is `assay` with reason `deadline_default` when the default was applied | Resolved once |
| **OutcomeSignal** | `signal_id` | `verdict_id`, `kind` (reopened \| rolled_back \| complaint \| defect \| confirmed_good \| committed \| not_executed), `source`, `at`, `reason`, `criterion_id` or `gap`, `withdraws` (signal id); committed event payload also carries its `ReadbackEvidenceManifest` | Append-only; withdrawn by a later signal |
| **AuditReview** | `audit_id` | `verdict_id`, `requested_at`, `reviewer`, `result` (agree \| disagree), `reason`, `criterion_id` or `gap` | Resolved once |
| **Followup** | `followup_id` | `verdict_id`, `title`, `rationale`, `template`, `acked_task_id` | Acked once |
| **Scorecard** | (`agent_id`, `task_type`, `work_type`) | Derived readings per window and per standard; `n`; confidence | Projection; rebuildable |
| **Key** | `key_id` | `public_key`, `backend` (file \| keyring \| ci-secret), `created_at`, `retired_at` | Recorded as `key.created` / `key.retired` events |
| **Event** | `seq`, `event_id` (ULID) | `type`, `type_version`, `at`, `effective_at` (when the recorded fact took effect; equals `at` except for swept deadlines, §7.11), `actor` {kind, id, identity}, `payload`, optional `sealed` (§7.9), `prev_hash`, `hash` | Append-only |

IDs: caller-supplied for Task and Outcome (idempotency keys), ULIDs for everything Assay creates. Current R1 Git/GitHub commit, base, template and workflow object identifiers are exactly 40 lower-case hexadecimal characters (`GitObjectId`), never typed as 64-hex SHA-256 content hashes. Timestamps are UTC RFC 3339. Every record carries its schema version, `assay/v0.1` for the first release (§7.1). Non-integer numbers in signed records are decimal strings; scores, thresholds and confidences are integers in basis points (0–10 000), so a DoD's `threshold: 0.8` is recorded as `8000` and canonical forms agree across languages (§7.8). An observed value copied from evidence JSON into an assessment record keeps the number's original text as its decimal string (`"0.052"`, not a re-formatted float), so the record shows what the evidence said. Ordering within the store and in bundles is by `seq`, never by ULID time.

### 5.2 Definition-of-done file

Canonical shape (what `assay task register` records) and the accepted shorthand (the form used in the public articles):

```yaml
# canonical
schema: assay/v0.1
task: resolve-billing-dispute-4821
task_type: billing-dispute
work_type: delivery
assigned_to: support-agent-3
binding: false                       # task-level; criteria may set it individually
budget: { tokens: 150_000, wallclock_minutes: 30 }
audit: { sample_rate: 0.05 }
dod:
  extends: packs/business-ops/billing-dispute@1   # optional template; ref@version is the standard
  reason: "confirmation window raised from 24h to 48h"
  evidence:                                        # where each item may come from; set by the owner
    refund-record: { source: "https://refunds.acme.internal/api/refunds/*", state: recommended }
    crm-record:    { source: "https://crm.acme.internal/api/cases/*", state: observed, mutable: true }
    message-log:   { source: "https://crm.acme.internal/api/messages/*", state: observed, mutable: true }
  context:
    policy_limit:
      resolver: https
      url: "https://policy.acme.internal/refund-limit?tier={crm_record.customer.tier}"
      select: limit
      timeout: 5s
  criteria:
    - id: within-policy
      check: deterministic
      assert: refund_record.amount <= context.policy_limit
      evidence: [refund-record, crm-record]
    - id: tone
      check: rubric
      rubric: "Empathetic, takes ownership, no blame on the customer, follows brand voice guide."
      threshold: 0.8
      evidence: [message-log]
    - id: large-refund-signoff
      check: human
      when: refund_record.amount > 500
      binding: true
      on_timeout: reject
      deadline: 48h
      evidence: [refund-record, message-log]
  readback:                                        # checked on every committed signal (§6.4)
    evidence:
      refund-record: { source: "https://refunds.acme.internal/api/refunds/*", state: committed } # ReadbackSourceDecl only
    assert: committed.refund_record.amount == proposal.refund_record.amount
    expected_within: 24h                           # missing readback after acceptance is a leak
```

```yaml
# shorthand (article form) — expands to work_type: delivery, dod.version from registration, author = registering actor
task: add-sso-login
definition_of_done:
  - id: latency
    check: deterministic
    assert: p95_auth_ms < 800
    evidence: perf-trace
```

Version and author are never written in the file. `assay task register` assigns the next version number and records the registering actor as author, so a file cannot claim authorship it does not have (FR-A4).

**Task files and task-type templates.** A file with a `task:` line describes one task. A file without one is a task-type template: `assay task register <file> --task-id <id>` supplies the identity at registration, and every later command names the task by that id as usual. This is the shape a CI gate uses, where one file on the base branch serves every pull request and the task id is derived from the pull request as `<owner>/<repo>#<number>`, so ids from different repositories never collide on the host that imports their verdicts (§9.6, TD-40). The verdict's `subject` records the template path and the commit it was read from.

**Standard.** The standard is what a task type is judged against across many tasks: the `extends` template reference and version, recorded with a hash of the expanded criteria. The per-task version counts edits to one task's DoD and is what a verdict cites (FR-A3). The standard is what scorecards, checker metrics, audit attribution and the layer-mix report group by, so a change to a template shows up as a new standard across every task that uses it (TD-32). The hash shows when a task overrides its template. A task without a template has its own standard, identified by the hash alone; identical hand-written DoDs share one.

**Pack resolution.** `extends: packs/<domain>/<name>@<version>` resolves to a template file shipped inside the `assay` distribution under `packs/` (§10). Third-party packs register a directory through the `assay.packs` entry point and are referenced as `<pack-name>/<name>@<version>`. A template is read only from these locations, never from a path the task file names, so a worker cannot supply its own template; the first use of a standard records the template body as an event, so bundles stay self-contained (§6.1). A published template version is immutable: a change to a template is a new `@version`, never an edit under the old one, so one `ref@version` always expands to one standard hash across Assay releases.

**Evidence declarations.** `dod.evidence` names each evidence item the criteria may use, the source it must come from (a resolver scheme and a reference pattern), the state that source yields (§5.3) and whether the source is `mutable`: a live record that may change after the outcome is submitted (a CRM case, a message thread), as opposed to an immutable reference (a git blob at a commit, a CI artifact, a file hashed once). `mutable` defaults to `false` for `file`, `git` and `gh-artifact` sources and to `true` for `https` sources. A `gh-artifact` declaration may also pin the producer, `workflow: <path>@<ref>`, so that only artifacts produced by that workflow at that ref match (§7.3, TD-39). Templates carry these declarations, so an owner rarely writes them. The shorthand declares none, so its evidence is treated as undeclared.

**Context bindings.** A binding is a structured object, not an expression: a resolver, its parameters and an optional `select` path into the response. Parameters may interpolate direct extracted-evidence roots (`{crm_record.customer.tier}`), already-resolved context roots (`{context.account.region}`), or static values. Context dependencies must form an acyclic graph and resolve in stable topological order. `name: <value>` is shorthand for a static binding (TD-07).

**Readback.** A binding task's DoD carries a `readback` block: its own `evidence` declarations (the sources a `committed` readback may come from, since the pre-acceptance declarations yield `recommended`), an `assert` over `proposal` (the evidence of the accepted outcome) and `committed` (the host's readback evidence), and `expected_within`, the time after acceptance by which a readback must arrive. Assay evaluates the assertion on every `committed` signal and records a leak when the readback is missing, duplicated or different (§6.4).

### 5.3 Evidence state

The pre-acceptance order is normative: `modeled < predicted < recommended < computed < observed`. A criterion with `min_state` passes only when the item's rank is greater than or equal to the required rank. `committed` is not a sixth rank: it is valid only in `readback.evidence`, is incomparable with the pre-acceptance states, and is rejected in an ordinary source declaration or outcome.

| State | Meaning | Who may set it | Accepted for |
|---|---|---|---|
| `observed` | Read from a system of record | A resolver, only for a reference that matches a source the DoD declares `observed` | Any criterion |
| `computed` | Derived from observed data by a recorded method (an extractor, CI) | A resolver, for a matching source the DoD declares `computed`; an extractor | Any criterion |
| `modeled` / `predicted` | Output of a model or forecast | Worker; a resolver for a source declared so | Criteria whose `min_state` allows it |
| `recommended` | A proposed action or value not yet executed | Worker; a resolver for a source declared so | Binding tasks before acceptance |
| `committed` | An action that has taken effect | Host via readback signal only | Never on a pre-acceptance outcome of a binding task |

The task owner, not the worker, decides where evidence may come from and what kind of claim each source makes (TD-08):

- An item whose reference matches its declaration gets the declared state.
- An item whose reference does not match is not fetched and fails Gate 0 with `source_mismatch`, so a worker cannot substitute its own file for a system of record or point Assay at an arbitrary URL.
- An item the DoD does not declare is accepted unless `evidence.undeclared: reject`. It keeps the state the worker declared, limited to `modeled`, `predicted` or `recommended` (default `modeled`), and the assessment record marks it `undeclared`. The `https` resolver fetches undeclared items only from hosts in `resolvers.https.allow_hosts`.
- A worker may never declare `computed` or `observed`; Gate 0 fails such items with `evidence_state`. `committed` is not accepted by ordinary intake at all and is assigned by the readback service only.

**Mutable sources and snapshots (TD-36).** The hash recorded at intake is the identity of the evidence. For an immutable source, every later fetch must reproduce it, and a mismatch is tampering (`integrity`). For a mutable source the record legitimately moves on after submission, so a later mismatch says nothing about the worker. Intake therefore extracts each item from a mutable declared source at once and stores the extracted JSON as the item's `snapshot` in the outcome manifest, bounded by `evidence.max_snapshot_bytes`; an item above the bound fails intake with `snapshot_too_large`. An item whose complete fetched bytes fail extraction is stored as failed with full hash/size/producer, `snapshot: null`, and an extraction error; a source or incomplete-stream fault has no hash and carries size only when resolver-attested. Intake succeeds for those evidence faults, and criteria that use the item fail at Gate 0 (§6.9). Every assessment of a successful outcome item, including a re-assessment, evaluates the snapshot, and the judge reads the same snapshot for rubric criteria, so Gates 1 and 2 grade the same content (§7.6). Gate 0 still fetches the current content and records `source_drift: true` on the item when its hash differs; drift is informational and never a failure, and a drift fetch that errors records `source_drift: unknown` rather than failing the assessment. Snapshots are the one place evidence content enters the store by design; they are covered by the chain, and they move into the `sealed` section once it is implemented (§7.9). `assay outcome submit --assess` runs intake and assessment as one call for callers that want a single fetch and no snapshot gap at all.

**Retained provenance (TD-41).** `provenance: required` asks only for a trace reference, and a trace id points into a store Assay does not control: a trace backend with its own retention, or a CI artifact that expires. An audit long after the verdict may find nothing behind the link. `provenance: retained` closes that gap for deployments that must show how an output was reached. The outcome must carry `spans_ref`, a reference to the exported spans as OTLP JSON; a `trace_id` alone fails Gate 0. The reference must match the source the DoD declares under the reserved name `provenance` (a file, a CI artifact, or the trace backend's export API over `https`), and it is resolved like any declared evidence. Intake always stores the spans, whatever the source's mutability, because the point is retention: it applies redaction hooks, checks the content is OTLP JSON (a `resourceSpans` array, and every span carries the outcome's `trace_id` when one is given), and records `sha256`, `size` and `span_count`. Content above `provenance.max_bytes` fails intake with `snapshot_too_large`, and content that is not OTLP JSON is stored with the error and fails Gate 0. The stored spans are linked from the assessment record, exported in the audit bundle and checked against their hash by the verifier. In R1 they are not evidence for any criterion and the judge never sees them; Assay preserves the trace and does not interpret it (FR-F5). Spans carry prompts and tool inputs, so they are personal data in S2 and move into the `sealed` section with evidence snapshots (TD-35).

---

## 6. Key flows

### 6.1 Register a task

1. Caller supplies the task file, and `--task-id` when the file is a task-type template (§5.2). When `dod.trusted_root` is set, the file must resolve under that root; in a CI gate it is read from the base branch, never from the change under review (§9.6). The loader expands shorthand, applies `extends`, records the standard (§5.2), validates against the schema, rewrites unqualified identifiers and compiles every `assert`, `when` and `readback` expression against the declared environment (§7.2). `--sample-evidence <dir>` also evaluates them against sample evidence and reports evaluation errors without recording anything.
2. Actor check: the registering actor must not equal `assigned_to` (FR-A4). Judge budget check: the worst-case judge spend, rubric criteria × `judge.variants` × (`judge.max_evidence_tokens` + prompt overhead), must fit in `judge.token_budget`; otherwise registration fails with a message naming the three numbers, so a budget the DoD cannot fit is the owner's error at registration and never the agent's at assessment (§7.6). A DoD with a `binding` criterion must declare `readback` (§6.4). In an ephemeral workspace (§9.6) registration refuses a DoD with a `human` or `binding` criterion, since no run can resolve the escalation it would open; a CI gate decides Gates 0–2 only.
3. Event `task.registered` (first time) or `dod.version_recorded` (subsequent) with the DoD body, its hash and its standard; `current_dod_version` advances. The first time a standard is used, the template body is recorded as an event, so bundles stay self-contained.
4. Outcomes already submitted are not re-assessed by default. With `--reassess` they are re-assessed synchronously against the new version, as re-assessment verdicts that never replace the agent's record (§6.5).

### 6.2 Submit and assess an outcome

![Sequence: the caller submits an outcome to intake (match sources, stream-hash, record manifest, snapshot mutable items), then calls assess; Gate 0 re-hashes and checks presence, source match, produced_at, states and budget; context extracts to JSON and resolves bindings once; Gate 1 runs CEL checks; Gate 2 is skipped on any gating failure, otherwise grades with k variants and marks suspected injection open; Gate 3 runs only when nothing failed and turns human criteria, open results and policy triggers into escalations; the verdict step derives the decision, signs, and commits verdict.issued, escalation.opened, scorecard.updated and audit.requested in one compare-and-append transaction, returning accepted, rejected or escalated.](images/assessment-sequence.png)

Step detail:

1. **Intake.** Validate the outcome. Idempotency on (`task_id`, `outcome_id`): a replay with an identical manifest returns the stored result; a different manifest under the same ids is refused with `idempotency_conflict` (exit `2`). For each evidence item, match the reference against the source the DoD declares for that name (§5.3), resolve it through an `EvidenceResolver`, stream-hash the content and record `sha256`, `size`, `producer`, `produced_at`, `produced_at_source`, `state` and `source_match`; `produced_at` comes from the resolver when the source can attest it (a commit timestamp, a CI artifact's creation time, an HTTP `Last-Modified`) and from the worker otherwise, and the record says which. Items from mutable declared sources are extracted now and their `snapshot` stored. Immutable structured/text evidence consumed by a criterion is also bounded-parsed now so a first-fetch content fault is recorded deterministically, but its extracted value is not stored. Exported spans are retained when `task.provenance == retained` (§5.3); for a `gh-artifact` item the resolver records the producing run's workflow ref and sha as the `producer` and checks any `workflow:` pin in the declaration (§7.3). Apply redaction hooks; store the manifest and its `manifest_hash`, not the bytes (NFR-2), snapshots excepted. Actor check: outcome `worker.agent_id` must not be the author of any DoD version for the task. Event `outcome.submitted`. With `--assess`, step 2 onwards runs in the same call over the same fetch.
2. **Fetch and Gate 0 — Integrity.** Each evidence item from an immutable source is fetched again and re-hashed, so Gates 1–2 see exactly the bytes hashed now; an item from a mutable source is evaluated from its snapshot, and the current content is fetched only to record `source_drift` (§5.3). Declared evidence identifiers are direct CEL roots (`refund_record.amount`), never children of an `evidence` wrapper; context roots are `context.<name>`. Registration persists canonical portable checked-expression bytes/type environments, domain-separated digests, direct roots and one dependency plan per criterion inside the immutable DoD; assessment validates backend compatibility and never silently recompiles or source-fallbacks. For a criterion with `when`, Stage A integrity-checks/fetches the persisted guard closure, extracts it, resolves only guard context in stable dependency order, then evaluates the guard once. False means `skipped/condition_false` and no Stage-B port is called. True starts Stage B: integrity-check/extract remaining criterion evidence, merge Stage-A and Stage-B extracted evidence with duplicate-key rejection, resolve remaining assertion context against that merged evidence in dependency order, then continue to Gate 1/2. Invalid roots/cycles are registration errors; guard content faults are criterion failures, dependency-service faults are assessment failures, and missing caller context is usage error. An unguarded criterion has an empty persisted Stage A and all dependencies in Stage B. For each evidence item required by the resulting stage:
   - required evidence is present;
   - its hash equals the intake hash (immutable sources), and its reference matches the declared source;
   - `produced_at` falls within [`task.registered_at`, `outcome.submitted_at` + tolerance], for evidence the worker or CI produced (`observed` items read from a system of record are checked by fetch time instead); a worker-asserted `produced_at` is checked but carries no more weight than any other worker claim, which the record shows through `produced_at_source`;
   - provenance is present if `task.provenance == required`; if it is `retained`, the spans were stored at intake from the declared `provenance` source and parsed as OTLP JSON (§5.3);
   - evidence states meet `min_state`, and a binding task has no `committed` items;
   - budget actuals are within budget (a breach is a Gate 3 policy trigger, not a failure).

   All criteria are checked; every failure is listed. Evidence absent at its reference is a criterion failure the first time Assay fetches it for this outcome, and an assessment failure if an earlier assessment already fetched it (§6.9).
3. **Extraction and context.** Guard dependencies were extracted/resolved in Stage A of step 2. After a true guard, Stage B extracts remaining immutable items; mutable items already have their snapshot. Merge Stage-A and Stage-B extracted maps exactly once, rejecting duplicate keys, then resolve remaining context bindings in the persisted topological order through their `ContextResolver` or a caller-supplied context pack, carrying Stage-A context forward; a Stage-B binding may interpolate evidence from either stage (§7.7). Record each value with source and response hash. In re-assessment, unchanged bindings reuse record values unless `--context-live`. Resolver error is assessment failure; missing caller value is usage error. A binding that depends on failed required evidence is not resolved; the Gate-0 criterion failure remains the recorded result and the owning later gate does not run.
4. **Gate 1 — Deterministic.** Each applicable `deterministic` criterion is evaluated by the configured `CheckRunner` (CEL by default) against the environment prepared by steps 2–3. Result `pass` / `fail` with observed values; evaluation error is `fail/evaluation_error`. Criteria whose required evidence failed Gate 0 are `skipped`. All other criteria run.
5. **Gate 2 — Rubric.** Skipped when any gating criterion failed in Gates 0–1, unless `rubric.always_run`. Independence check on the judge (FR-G3). Each rubric criterion is graded under the judge prompt contract (§7.6) over the same extracted content Gate 1 evaluated (the snapshot for mutable sources), with up to *k* presentation variants (default 2). Score = mean of the variants. Confidence comes from their disagreement, or is `unmeasured` when the rubric and evidence admit only one presentation, or when evidence had to be truncated to fit `judge.max_evidence_tokens`. The result is `pass` if score ≥ threshold. A score below threshold with confidence below `judge.min_confidence` (or `unmeasured`) under `judge.on_low_confidence: escalate` is `open`, not `fail`, so a human decides it at Gate 3. A suspected injection (§7.6) makes the result `open` whatever the score under `judge.on_injection: open` (the default), or `fail` under `fail`. Usage is charged against the assessment's judge budget; exhausting it is an assessment failure (§6.9), since registration already checked that the DoD fits the budget.
6. **Gate 3 — Human.** Only when no gating criterion in Gates 0–2 is `fail`. Each `human` criterion whose `when` guard holds yields an escalation, as does each `open` rubric result. Policy triggers (budget breach, low rubric confidence, suspected injection, `binding`, `spawn_followup` requiring sign-off) yield escalations too. Gate 3 computes the escalations; nothing is written until step 7.
7. **Verdict.** Derived as: any gating `fail` in Gates 0–2 → `rejected`; else any open escalation → `escalated`; else `accepted`. Non-gating criteria are `informational`. `followups[]` copied (§7.8). The verdict is committed by compare-and-append (§7.9) in one transaction: the precondition is checked, the chain head read, the `next` hint derived from the current scorecard (§7.8), the assessment record assembled, canonicalised and signed with the chain position (§7.8), and then `verdict.issued`, one `escalation.opened` per escalation from step 6, `scorecard.updated` (step 8) and `audit.requested` (step 9) are appended together. If the precondition fails because the outcome already has a newer verdict, the whole result is discarded, no escalation is opened, and the caller gets the existing verdict.
8. **Scorecard.** If the verdict is the outcome's record verdict (§6.5), the projection is updated in the commit transaction. Event `scorecard.updated`.
9. **Audit sampling.** If `accepted` and policy selects the outcome, event `audit.requested`, also in the commit transaction.

### 6.3 Rework

A `rejected` verdict carries every failed criterion with observed vs expected and the evidence involved. The caller returns it to the worker (or another agent). The next outcome for the same task is `attempt + 1`. First pass means an agent's first attempt on a task, so an agent that takes over a reassigned task still has one. An outcome accepted after its escalations are resolved on that attempt counts as a first-pass acceptance; the scorecard also reports how many acceptances needed a human. A rejection that exists only because an escalation expired and its default was applied (`resolution.reason: deadline_default`) is a fact about the humans, not the agent: it is excluded from first-pass acceptance and rework rate by default and reported as its own count (TD-38).

### 6.4 Escalation and binding actions

![Escalation lifecycle: open → resolved (accept), resolved (reject) or expired; resolutions and an applied reject default re-issue the verdict from stored results; a hold default re-opens with a new deadline; for binding criteria the default is never accept and deadline_default rejections are excluded from first-pass rates. Binding outcome lifecycle: recommended → escalated → accepted (human accepts) or rejected (human rejects or deadline default); only after accepted does the host execute, then a committed readback signal is checked by the readback assertion on every signal (expected_within, duplicate, missing) and sampled by audit.](images/escalation-binding-lifecycle.png)

Resolution is an event naming the human and the reason, signed by the human when the deployment requires it (§7.14.2). Resolving an escalation re-derives the verdict from the stored criterion results and the resolution. It does not fetch evidence or call the judge again, so the human decides on exactly the scores they saw. The re-issued verdict supersedes the escalated one and becomes the record verdict (§6.5).

For a `binding` criterion: the deadline default is never `accept`; the outcome stays `escalated` until a human decides; the host must not execute the proposed action before `accepted` (FR-I5).

**Readback.** After execution the host reports a `committed` signal linked to the verdict with external-reference readback submissions; inline committed evidence is invalid. Assay matches/resolves them against `readback.evidence`, assigns state `committed`, extracts once, and records the exact normalized `ReadbackEvidenceManifest`—refs/hashes/sizes/producers/timestamps, extracted JSON and safe failures—inside `signal.recorded`; assertions and later replay consume only that manifest. On every signal Assay executes the persisted portable readback artifact with `proposal` bound to the accepted outcome record and `committed` to the manifest's extracted values. A signal produces at most one `readback.mismatch`, chosen by `early > evaluation_error > assertion_false`; a duplicate may coexist and opens a second escalation returned in duplicate-then-mismatch order. Every expectation transition is event-complete: the atomic batch ends with `readback.closed` reason `committed`, `mismatch`, `duplicate`, `not_executed`, `missing`, or `task_cancelled`; signal id is required for the first four and null for missing/cancellation. A mismatch or duplicate transitions a pending/successfully closed expectation to `leaked`, so it cannot later emit missing; already leaked signals append leak facts without a second closure. Missing sweep and task cancellation close only pending expectations. Signal, manifest, leak, escalation and closure events commit atomically and never change the original verdict. A DoD with a `binding` criterion must declare `readback`; registration refuses it otherwise.

**Human acceptance of a rubric failure.** It is recorded as a human decision on an escalation, never as a rubric pass. It is possible only when the rubric result was `open` (§6.2 step 5): a below-threshold score with confidence below `judge.min_confidence`, or `unmeasured`, under `judge.on_low_confidence: escalate`; or any score under suspected injection with `judge.on_injection: open`. A confident, unflagged rubric failure is a rejection.

### 6.5 Definition-of-done version change and re-assessment

An agent is judged against the bar that was set before it worked (principle 4). An outcome is assessed against the DoD version that was current when it was submitted, even if a newer version is recorded before `assess` runs. The resulting verdict, or the verdict re-issued when its escalations are resolved, is the outcome's **record verdict**. Scorecards read record verdicts only (TD-31).

Recording version *n+1* does not change existing outcomes or their verdicts. `assay task register --reassess`, or `assay assess <task-id> --outcome <id> --dod-version <n>`, re-assesses outcomes synchronously against the newer version:

- Re-assessment covers the latest outcome of each worker on the task. Withdrawn outcomes are skipped, and so are outcomes whose binding action has been executed (a `committed` signal exists).
- Evidence from mutable sources is read from the snapshot taken at intake (§5.3), so a re-assessment judges what the worker delivered, not what the record looks like now. Evidence from an immutable source that is gone is an assessment failure (§6.9).
- Context bindings unchanged between the record verdict's DoD version and the newer one reuse the values the record verdict recorded, so the comparison isolates the change of bar from a change of environment; bindings the newer version added or altered are resolved live, and `--context-live` resolves all of them live. The record says per value which it was (TD-07).
- Each produces a verdict with `kind: reassessment` and `reassessment_of: <record verdict id>`. It never supersedes the record verdict and never changes a scorecard.
- Re-assessments feed the checker reports, which show per standard how many record acceptances the newer bar would have rejected (§6.7).
- Each re-assessment has its own judge budget; nothing the owner triggers is charged to the worker's assessment.
- A re-assessment opens no escalations, because no decision depends on it; criteria that would need a human are reported `open`.

`supersedes` is used only when a verdict is re-issued for the same DoD version (an escalation resolved); the earlier verdict stays immutable and is marked superseded by event.

### 6.6 Discovery work and follow-ups

A `discovery` task's KPI is a non-gating criterion. Acceptance is decided by the learning criteria (hypothesis registered before the run, protocol adherence, results recorded, analysis quality, next step). If `followup.allowed` and the verdict is `accepted`, the verdict may carry `followups[]`. The orchestrator creates tasks and acknowledges each with `assay followup ack <id> --task <new-task-id>`; the link is what makes follow-up yield computable later.

### 6.7 Checker calibration

- **Outcome signal.** `assay signal <verdict-id> --kind reopened|rolled_back|complaint|defect|confirmed_good [--criterion <id> | --gap] [--reason]`. The triaging human attributes the signal to the criterion that should have caught it, or marks a gap. A signal can be withdrawn by a later signal that references it; nothing is deleted.
- **Audit sampling.** After an `accepted` verdict, policy selects outcomes for review (§11 TD-24). The verdict stands. `assay audit review <audit-id> --result agree|disagree --reason [--criterion <id> | --gap]`. A disagreement counts against the checker for that task type and standard, not against the agent.
- **Reports.** `assay report checker` gives, per task type and standard: acceptance precision, audit disagreement rate, rubric-vs-human agreement, readback leaks and other leaks per criterion, gaps, `evaluation_error` counts (usually owner typos), `injection_suspected` rates, and how re-assessments against a newer standard compare with record verdicts. `assay report layer-mix` gives the criterion mix per standard. Assay never edits a DoD; the owner does, which creates a new version.

### 6.8 Audit export and offline verification

`assay export` writes a bundle: `manifest.json`, `events.jsonl`, `dod_versions/`, `standards/`, `verdicts/`, `keys.json`, `head.json`. `keys.json` is derived from the `key.created` and `key.retired` events in the chain, so a key cannot be trusted without being in the chain. `assay export --since <seq>` writes an incremental bundle that starts from a previous head and carries that head as `prev_head.json`; verifying it requires the preceding bundle or its `head.json`, and `verify` checks that the two heads are the same event.

`assay verify <bundle> [--trusted-keys <file>]` needs no store and no config. It:

- recomputes the hash chain;
- verifies every verdict signature against keys taken from the chain, accepting a key only for verdicts issued while it was current;
- when `--trusted-keys` is given, additionally requires every signing key in the chain to appear in that file (public keys, one per line, in the `allowed_signers` format), and fails otherwise;
- checks that each verdict's `chain_seq` and `chain_head` match the chain;
- checks that each verdict's DoD hash and standard match the bundled DoD body and template;
- checks that retained provenance spans, carried in their `outcome.submitted` events, match the `sha256` the outcome recorded (§5.3).

It prints what is proven (chain intact, verdicts authentic, judged against these criteria over evidence with these hashes, under this trust tier) and what is not: that the evidence was truthful at its source; and, without `--trusted-keys` or `--against`, that the chain is the one the deployment actually wrote, since a chain is self-certifying and anyone with write access to the store can rebuild it from genesis under a fresh `key.created` without holding any existing key (TD-16). The output states `keys trusted: from bundle only` or `keys trusted: <file>`.

`assay verify <bundle> --against <verdict.json | head.json>` compares the bundle with a verdict or chain head held somewhere else, such as a CI artifact, a check run or the orchestrator's log. A bundle that is truncated or rewritten after that point fails, even if it is internally consistent (TD-16).

### 6.9 Assessment failure and task cancellation

**Assessment failure (FR-C8).** When a gate cannot run because of Assay's own dependencies — judge provider unreachable or returning malformed output, an `https`/`git`/`gh-artifact` resolver error, a context endpoint error, a sandbox fault — the pipeline does not derive a verdict. Transient faults are retried inside the call (`assessment.max_retries`, exponential backoff). If retries are exhausted, event `assessment.failed` is recorded with the gate, criterion, cause and attempt count; the CLI exits `1`; the scorecard is untouched; the outcome stays `submitted` and `assay assess` can be run again. After `assessment.escalate_after` consecutive failures for one outcome an escalation opens with trigger `assessment_failed`, so an outage surfaces as Assay's problem. The eventual verdict's assessment record links the failed attempts.

Attribution rule:

- A fault in the outcome's content is a criterion failure and produces a verdict. This covers malformed evidence (including JSON or XML the hardened parsers refuse), evidence from an undeclared or mismatched source, evidence from an immutable source whose hash changed since intake, and evidence absent at its reference the first time Assay fetches it for this outcome.
- A fault in Assay's dependencies or configuration is an assessment failure and produces none. This covers resolver and context endpoint errors, a declared `https` source that redirects (`source_redirect`: the owner's endpoint, not the worker's reference, §7.3), judge faults (including a response that fails the structured-output schema or grades outside the scale), the judge budget running out (registration checked the DoD fits it, so exhaustion is a configuration or provider fault, TD-29), sandbox faults, and evidence that was present at an earlier assessment of this outcome but is gone now (an expired CI artifact, for example).
- A fault in the caller's request is a usage error (exit `2`), with no verdict and no `assessment.failed` event: a missing caller-supplied context value, an unknown task or a conflicting `outcome_id`.

**Task cancellation (FR-I6).** `assay task cancel <task-id> --reason "..."` from the owner or orchestrator (intake rejects a worker actor) records `task.cancelled`. In the same transaction every open escalation on the task is closed as `cancelled` (event `escalation.cancelled`, no default applied), every pending readback expectation on the task is closed (§6.4), any outcome in state `submitted` becomes `withdrawn`, and `task.state` becomes `cancelled`. Further `outcome submit` and `assess` calls for the task are refused with exit `2`. Verdicts already issued stand; scorecard facts are unchanged; a `withdrawn` outcome never becomes a fact. Cancellation is the only way to close a `hold` escalation other than a human decision.

---

## 7. Component design

### 7.1 Contract and schemas

Pydantic v2 models are the single source. `assay schema export` emits JSON Schema 2020-12 for every entity plus an OpenAPI document and MCP tool schemas for the interface. All records carry `schema`.

The contract ships with R1 as `assay/v0.x`: published and open from the first release, but unstable. A `v0` minor release may rename or retype a field, and its release notes say which. Every event type carries `type_version`; when an event's payload shape changes, an upcaster converts older payloads when they are read, so `rebuild` and `verify` work over any history and nothing in the chain is rewritten. The contract freezes as `assay/v1` once a second surface (MCP or Hermes, R2) has used it. From then on changes within `v1` are additive only, and a field is never removed or retyped (NFR-12, TD-09).

### 7.2 Assertion environment

Deterministic criteria are CEL expressions (TD-04). The environment for one criterion:

| Name | Type | Content |
|---|---|---|
| `<evidence-name>` (hyphens → underscores) | map | The extracted JSON of each evidence item the criterion declares |
| unqualified identifiers | — | Not bound at evaluation. When the criterion declares exactly one evidence item, the loader rewrites an unqualified identifier as a field of that item, so `p95_auth_ms < 800` with `evidence: perf-trace` is compiled as `perf_trace.p95_auth_ms < 800` |
| `context` | map | Resolved context bindings |
| `outcome` | map | `actuals`, `submitted_at`, `attempt`, `worker` |
| `task` | map | `task_id`, `task_type`, `work_type`, `budget`, `registered_at` |
| `proposal`, `committed` | map | Readback assertions only (§6.4): the accepted outcome's evidence and the host's readback evidence |

Standard CEL functions and macros (`has()`, `all()`, `exists()`, `size()`, `matches()`, timestamp and duration arithmetic). Assay adds nothing that performs I/O and does not expose `now()`; time comparisons use `outcome.submitted_at`.

Rules the loader applies at registration:

- Reserved roots are exactly `context`, `outcome`, `task`, `proposal`, and `committed`; evidence aliases are top-level CEL roots. An evidence name that maps to a reserved root, CEL keyword/function/macro, or another normalized alias (`perf-trace` and `perf_trace`) is a registration error.
- Presence is written `has(perf_trace.p95_auth_ms)`. CEL's `has()` needs a field selection, which the rewrite above supplies for single-evidence criteria.
- Every expression is parsed and type-checked against the declared environment, with evidence and context typed as dynamic maps. An unknown variable, a syntax error or a type error in a typed part (`outcome.attempt > "2"`) fails registration.
- Field names inside evidence cannot be checked before evidence exists. `task register --sample-evidence <dir>` evaluates every expression against sample files and reports missing fields before anything is recorded.

Registration persists a runner-neutral `assay/cel-artifact-v1`: canonical deterministic `cel.expr.CheckedExpr` protobuf bytes under a pinned CEL profile/descriptor, the complete canonical type environment, direct roots, source/rewritten source, and domain-separated SHA-256 digests for the environment, artifact and DoD compilation. Expression ids/maps/overloads are normalized before deterministic protobuf serialization. The sole built-in runner, `cel-expr-python`, produces and consumes this interface; the `CheckRunner` protocol remains open to third-party runners. A backend that internally recompiles must explicitly produce a candidate portable artifact and compare every canonical byte/digest before execution; any difference fails closed. Startup checks the exact active set in TD-44, including terminal non-cancelled readback expectations, for supported version/profile/overloads. Corrupt, unsupported or incompatible artifacts never fall back to source-only execution (TD-44).

At execution, one activation builder is used for guards, assertions and readback: `task`, `outcome` and `context` retain their reserved roots; extracted evidence is flattened to its normalized top-level aliases; `proposal` and `committed` exist only for readback. The activation contains exactly the variables and direct context roots in the persisted artifact. Stage-B context resolution receives the deterministic union of Stage-A and Stage-B extracted evidence, rejecting any duplicate key as a compiled-contract fault. An evaluation error (a missing key, a type mismatch, a null where a list was expected) makes the criterion `fail` with `reason: evaluation_error` and the error text. Checker reports count these separately, so an owner's typo shows up as the owner's problem, not only as the agent's rejection. `size()` of a null is an evaluation error, never 0. Golden fixtures pin portable bytes, type environments, activation roots and null/missing behavior; a recompiling test runner pins fail-closed compare-before-execute behavior (TD-04, TD-44).

### 7.3 Evidence resolution and extraction

An `EvidenceResolver` turns a reference into a byte stream plus metadata. R1 resolvers: `file`, `https`, `git` (blob at a commit), `gh-artifact` (CI artifact by run and name).

- **Source matching.** Intake matches each reference against the source the DoD declares for that evidence name (§5.3). A resolver never fetches a reference that fails the match. A source pattern is matched against the normalised reference, not its text: scheme and host lower-cased, a default port removed, the path percent-decoded once and with dot-segments removed, no userinfo allowed, the query and fragment matched only if the pattern has them. `*` matches within one path segment and `**` across segments. The `https` resolver does not follow redirects; a `3xx` from a declared source is an assessment failure (`source_redirect`, the owner's endpoint misbehaving, §6.9) and a `3xx` from an undeclared source fails the item with `source_mismatch`; an owner whose API redirects declares the target as well. A conformance fixture pins these rules.
- **Undeclared references.** The `https` resolver fetches them only from hosts in `resolvers.https.allow_hosts`, and never from loopback, link-local or private addresses unless a declared source names them. The `file` resolver resolves symlinks and refuses paths outside the workspace.
- **Attested metadata.** A resolver supplies `produced_at` when its source can attest it (`git`: commit time; `gh-artifact`: the artifact's creation time; `https`: `Last-Modified` when present) and the item records `produced_at_source: resolver`; otherwise the worker's value is kept with `produced_at_source: worker` (§6.2).
- **Evidence producers (TD-39).** The `gh-artifact` resolver reads the producing workflow run and records on the item's `producer` the run id, `workflow_ref`, `workflow_sha` and whether the run was sourced by a repository ruleset (a required workflow) rather than by the `pull_request` event. A declaration's `workflow: <path>@<ref>` pin must match the recorded producer, else `source_mismatch`. In an ephemeral workspace an artifact whose run was not ruleset-sourced is evidence the change under review could have shaped, so its state is capped at `modeled` whatever the declaration says, and the record marks it `producer_unpinned`; a criterion with `min_state: computed` or higher over such an item fails Gate 0 with `evidence_state` (§9.6).
- **Credentials.** A GitHub token for `gh-artifact` or headers for an internal `https` source come from environment variables named per host in `resolvers.credentials`. They are never written in a DoD, an outcome or an event, and a credential is sent only to the host it is configured for.

An `Extractor` turns bytes of a media type into JSON for the assertion environment. R1 extractors: JSON and YAML (as-is; YAML through the safe loader), JUnit XML (totals, failures), SARIF (findings by severity), CSV (rows, bounded), plain text (string, line count). Built-in extractors run in-process with a size cap per item (`evidence.max_extract_bytes`). XML goes through the standard library parser, which does not fetch external entities; the XML extractor refuses to run on an Expat older than 2.4.1, the version that bounds entity expansion. Unknown media types are hashed and presence-checked but yield no fields. Content is never stored unless `store.inline_max_bytes` allows and the item is inline.

### 7.4 Gate pipeline

The pipeline is a pure function of (task, DoD version, extracted evidence or snapshots, context values, judge results) to criterion results, a decision and the escalations to open, with the judge the only non-deterministic input. The `next` hint is not part of that function: it is advice derived from the scorecard at commit time (§7.8). Gate 0 re-hashes immutable evidence against the intake manifest and reads mutable evidence from its snapshot, so Gates 0–1 are reproducible over the same bytes (FR-C7). Each gate runs every applicable criterion and returns a full result list; short-circuiting happens between gates, never within one. Gate order and skip rules are in §6.2; the rubric result can never change a Gate 0–1 outcome because the decision function treats gate failures as terminal. Criterion results are stored with the verdict, and resolving an escalation re-runs only the decision function over them (§6.4). The gates run outside any store transaction and write nothing; the verdict commit takes the write lock once and appends the verdict, its escalations, the scorecard update and the audit request together (§7.9).

### 7.5 Check runners and sandbox

The default `CheckRunner` is the CEL evaluator, which performs no I/O and runs in-process. Built-in extractors also run in-process, with size caps and hardened parsers (§7.3): they are Assay's own code reading untrusted input, not untrusted code.

A custom runner is a script named by a criterion's `runner:` field. Its SHA-256 is pinned in the DoD (`runner_sha256`) and checked before every run, so a worker that edits the script in its own change fails the criterion with `integrity` instead of grading itself. Custom runners execute through `sandbox.runner`:

- **`container`** (the `container` extra, Docker or Podman): evidence mounted read-only, no network, time and memory limits. This is the only runner that isolates the filesystem and the network.
- **`subprocess`**: a clean environment (the worker's environment is never inherited), a working directory holding copies of the evidence, a time limit, and on Linux memory and process limits through `setrlimit`. It does not restrict filesystem or network access on macOS or Linux. Registration refuses a DoD with a custom runner under `subprocess` unless `sandbox.allow_unisolated: true`, and the assessment record says the runner was unisolated.

### 7.6 Judge providers

`JudgeProvider.grade(request) → result`. The request carries the rubric text, the scale, the rendered evidence for one presentation variant, and limits. The result carries the clause grades, rationale, `injection_suspected`, model id, prompt-template hash, the sampling parameters actually sent, and usage. R1 providers: Anthropic (SDK) and OpenAI-compatible (configurable base URL; covers OpenAI, Ollama, vLLM, LM Studio).

**Prompt contract.** Versioned through the prompt-template hash:

- The rubric, the scale and the grading instructions go in the system prompt. Evidence goes in the user message inside delimited blocks, each labelled as untrusted data written by the worker, to be graded and never followed. The evidence rendered is the extracted content Gate 1 evaluated (text and structured fields from the extractor; the snapshot for mutable sources, §5.3), never a second live fetch, so both gates grade the same bytes and a re-assessment can reproduce the prompt.
- Structured output is enforced through the provider's schema mechanism (Anthropic tool use with a fixed input schema; OpenAI-compatible JSON schema response format, falling back to a tool call where the server lacks it): for each rubric clause, a grade on a discrete 0–4 scale and a rationale; for the whole response, an `injection_suspected` flag. A response that fails the schema or grades outside the scale is retried as a transient fault and then is an assessment failure (§6.9). The score is the mean clause grade mapped to [0, 1] and recorded in basis points.
- Evidence longer than `judge.max_evidence_tokens` is chunked in document order up to the cap and the rest is truncated; the assessment record says what was cut. A grade over truncated evidence is a grade over part of the evidence, and the worker chose the order, so truncation sets the criterion's confidence to `unmeasured`: `judge.on_low_confidence` applies and the outcome is selected for audit at `audit.flagged_rate`. A DoD that wants truncation to be the worker's fault declares `max_tokens` on the evidence item, and an item above it fails Gate 0 with `evidence_too_large`.

**Variants.** Each rubric criterion is graded with up to *k* distinct presentations (`judge.variants`, default 2), varying the order of rubric clauses, of evidence items and of evidence chunks. Confidence = 1 − (max − min) across variants. When the rubric and evidence admit only one presentation (a single-clause rubric over one unchunked item), Assay makes one call and records confidence as `unmeasured`, not 1.0, rather than paying twice for an identical prompt.

**Sampling.** Temperature 0 is requested where the model accepts it. Models that reject it are called with the parameters they accept: OpenAI reasoning models reject a temperature unless reasoning effort is `none`, and Anthropic models with extended thinking require temperature 1. The parameters actually sent are recorded, so a verdict shows how deterministic its judge was configured to be.

**Injection screening.** Before the call, a pattern pre-scan looks for text addressed to a grader or a model ("ignore previous instructions", "score this 1.0", role markers). A pre-scan hit, or `injection_suspected` from any variant, is a detected attempt to steer the judge, and a grade produced under it is not trusted in either direction: under `judge.on_injection: open` (the default) the criterion is `open` whatever its score and a human decides it at Gate 3; under `fail` it fails with `injection_suspected`; under `record` it is only recorded, for calibration runs. In every mode the matched patterns are written to the assessment record, so false positives show up in calibration, and the outcome is selected for audit at `audit.flagged_rate` (TD-24).

Calibration sets (human-graded examples per rubric, including examples with injected instructions) are stored as events with evidence hashes and scores; `assay calibrate run` reports agreement, which is reported, never enforced, in R1. The judge token budget applies per assessment (`judge.token_budget`). Registration checks that the DoD's worst-case spend fits it (§6.1), and the budget is checked again before each call; running out at assessment time is therefore a configuration or provider fault and is an assessment failure, never a criterion failure (§6.9, TD-29). A provider error, timeout or unparseable response is an assessment failure too.

### 7.7 Context resolvers

`ContextResolver.resolve(name, binding, env) → value + provenance`, where `binding` is the structured binding (§5.2) and `env` holds the extracted evidence available for interpolation. R1 resolvers:

- **`static`**: a literal in the binding, a value supplied with the assessment call (`--context k=v`), or `.assay/context/*.yaml`.
- **`https`**: GET a JSON endpoint and pick the value with a JMESPath `select`. The URL template may interpolate extracted evidence fields and static values only. Interpolated values are URL-encoded into the path or query, and the host is the one written in the binding, so evidence cannot redirect the call. Credentials come from `resolvers.credentials` (§7.3).

CRM-specific resolvers belong to domain packs. Context resolves once per assessment in the persisted two-stage plan: Stage A resolves only the guard closure after its evidence extraction; when the guard is true, Stage B resolves the remaining assertion context after merging Stage-A and Stage-B extraction and carrying Stage-A context forward. All required context is complete before Gate 1. Each value is recorded in the verdict with its resolver, the effective URL and a hash of the response; there is no cache across assessments of different outcomes. A re-assessment of the same outcome reuses the record verdict's values for bindings the newer DoD left unchanged, so that it measures the bar and not the weather (§6.5); the record marks each value `live` or `reused`. A resolver error is an assessment failure; a missing caller-supplied value is a usage error (§6.9).

### 7.8 Verdict, hints and follow-ups

Decision function in §6.2 step 7. `next` hint: `done` if accepted; `rework` if rejected and `attempt < policy.max_rework`; `reassign` if rejected, attempts exhausted and `scorecard rank` has another agent with `n ≥ policy.min_n`; otherwise `escalate`; `escalate` whenever the decision is `escalated`. `next` reads the scorecard, so it is derived inside the commit transaction over the projection as it stands then, and it is advice, not part of the decision (§7.4). `followups[]` are copied from the outcome's `followups` field when `followup.allowed` and the decision is `accepted`; Assay never creates tasks.

**`effective_at`.** The moment the decision took effect. For a verdict issued by the pipeline or by a human resolution it equals `issued_at`. For a verdict re-issued because an escalation expired it is the deadline, not the time of the sweep that applied it (§7.11). Readback timing (§6.4) and scorecard windows read `effective_at`.

**Signing.** The signing input is the whole verdict, including the assessment record, `key_id`, `chain_seq` and `chain_head`, with the `signature` field omitted, canonicalised with RFC 8785 through the `rfc8785` package. The signature is Ed25519 over those bytes. `chain_seq` and `chain_head` are the sequence number and hash of the last event before the verdict, so every copy of a verdict pins how much of the chain existed when it was issued (§6.8). Signing happens inside the commit transaction, after the head is read (§7.9); a signer that needs unlocking (the `keyring` backend) is unlocked before the transaction opens, so no prompt is ever shown while the write lock is held. Signed records contain no floating-point numbers (§5.1). The verdict JSON is the one a GitHub check, a CI artifact, a Hermes card, or an MCP tool result carries verbatim, and the one `assay verdict import` accepts (§9.2).

### 7.9 Store

SQLite in WAL mode, one file per workspace at `store.path` (default `.assay/assay.db`; in the Separated tier, outside the worker's write access, §7.14.1), accessed through the stdlib `sqlite3` module behind the `StateStore` protocol. The `events` table is the source of truth; every other table is a projection and `assay rebuild` recreates them from events, reading old payloads through upcasters (§7.1).

The required R1 table set is exhaustive below; an implementation may add only indexes, SQLite housekeeping, or a new projection introduced by a later accepted design.

| Table | Kind | Notes |
|---|---|---|
| `events` | source of truth | `seq`, `event_id`, `type`, `type_version`, `at`, `effective_at`, `actor_kind`, `actor_id`, `actor_identity`, `payload` (JSON), `sealed` (nullable), `prev_hash`, `hash` |
| `tasks`, `dod_versions`, `standards` | projection | Task/DoD/standard records; `dod_versions.body_json` includes complete portable CEL artifacts |
| `outcomes`, `evidence_items` | projection | Intake state and normalized evidence |
| `verdicts`, `imported_subjects` | projection | Signed verdicts plus local import subject/effective-attempt facts |
| `escalations` | projection | Human/policy/infrastructure escalation lifecycle |
| `scorecard_facts` | projection | One row per record verdict with the per-dimension facts; readings are computed at query time over windows |
| `keys` | projection | Public keys from `key.created` and `key.retired` events, with `backend`, `created_at`, `retired_at` |
| `outcome_signals`, `readback_evidence_manifests`, `readback_mismatches`, `readback_duplicates`, `readback_missing`, `readback_expectations` | projection | Signal/readback facts; only `readback.closed` changes expectation state |
| `audit_reviews`, `followups` | projection | Audit queue/review and follow-up acknowledgement |
| `calibration_examples`, `calibration_runs` | projection | Calibration example and run state |
| `assessment_failure_counters` | projection | Consecutive infrastructure-failure count/reset state |
| `workspace_metadata`, `signed_request_nonces` | projection | Persistent/ephemeral workspace facts and one-use SSH nonces |
| `schema_migrations` | housekeeping | |

Hash chain: `hash = sha256(prev_hash ‖ jcs(event without hash))`, genesis `prev_hash` = 64 zero hex digits.

**Concurrency.** Every connection sets `busy_timeout` (`store.busy_timeout`, default 5 s). Appends use `BEGIN IMMEDIATE`, so the chain has a single writer, and no transaction is held while gates run. A verdict is committed by compare-and-append: inside one `BEGIN IMMEDIATE` transaction Assay checks the precondition, reads the chain head, derives `next`, signs the verdict and appends it together with its `escalation.opened`, `scorecard.updated` and `audit.requested` events. The precondition depends on what is being committed: for a pipeline verdict, the outcome is still assessable and has no record verdict yet (local or imported, TD-40) or no re-assessment for that DoD version; for a re-issue after a resolution or a sweep, the escalation it resolves is still `open`, so a human `resolve` and a deadline sweep racing on one escalation produce one re-issue; for an import, no verdict with that `verdict_id` and no record verdict for the outcome exist. If the check fails, the whole result is discarded, nothing is appended, and the caller gets the existing verdict, so two concurrent `assess` calls issue one verdict and leave one set of escalations. A conformance fixture runs two concurrent assessments of an outcome with a human criterion and asserts one verdict and one escalation.

**Personal data.** An event may carry an optional `sealed` section beside `payload`, holding fields encrypted with a per-task data key: judge rationales that quote a customer, observed values, context values, evidence snapshots from mutable sources and retained provenance spans (§5.3). The chain and verdict signatures cover the ciphertext, so destroying the data key erases those fields while the chain and every signature still verify (crypto-shredding). An auditor needs the data key to read sealed fields, not to verify them. R1 uses synthetic data and reserves the field without implementing it; encryption, the data-key store and `assay task erase` arrive before any deployment holds real personal data (TD-35).

**Backup.** `assay backup <path>` copies the store through SQLite's online backup API, which is safe while other processes write; copying `assay.db` without its `-wal` file loses committed events. `assay export --since <seq>` writes incremental bundles (§6.8).

### 7.10 Scorecard

Facts are written per record verdict (§6.5); re-assessments never write facts. A fact is built from the verdict's `subject` (agent, task type, work type, attempt, actuals, budget) and its assessment record (rubric scores), so a verdict issued elsewhere yields the same fact as a local one (TD-40). Each fact carries the verdict's `origin` (`local` or `imported`, taken from the event that brought it in, §9.2) and whether it was decided by a deadline default. Readings are computed over a window (`--last N` or `--days T`, on `effective_at`) and optionally `--standard <ref@version>`:

- **Delivery:** first-pass acceptance (§6.3), share of acceptances that needed a human, rework rate, mean rubric score, cost ratio (actual / budget), latency ratio, and the count of outcomes decided by a deadline default, which are excluded from the first two rates unless `scorecard.count_deadline_defaults` is set (TD-38).
- **Discovery:** protocol adherence (share of protocol criteria passed), analysis quality (mean rubric score), follow-up yield (Later).
- **Both:** post-acceptance failure rate (accepted verdicts with a negative outcome signal, a `readback.mismatch|duplicate|missing` event, or audit disagreement inside the window), `n`, confidence (Wilson interval half-width for rates; widened by judge disagreement for rubric means). Readback leak events are counted directly; no synthetic signal kind is created.

`scorecard rank` uses TD-26's fixed transparent lexicographic order: agents with `n ≥ min_n` first; then first-pass acceptance descending, post-acceptance failure ascending, cost ratio ascending, and agent id ascending; low-sample agents follow under the same internal order. Configured weights produce a displayed composite only and never change ordering. Rubric-reading confidence widens its interval by observed judge-variant disagreement. The output is advice; Assay never routes.

### 7.11 Escalations

Opened in the verdict's commit transaction (§6.2 step 7) with `options`, `deadline`, `default`. Deadlines are evaluated lazily: a CLI command, library call or MCP tool that opens the store, reads included (`verdict show`, `scorecard rank`, `escalation list`), first sweeps expired escalations and overdue readbacks (§6.4) and applies the default (`reject` or `hold`). A sweep re-issues a signed verdict, so it runs only in a process that may sign: the actor kind is `human` or `orchestrator` and the signing key is available. A `worker` actor, a process with no actor set, the MCP `worker` role, and `export`, `verify` and `backup` read without sweeping; the orchestrator's next call applies any default they left behind, which is the caller TD-38 was written for. `hold` keeps the outcome `escalated` and opens a new escalation with a new deadline whose `reopens` names the expired one. A sweep event records `effective_at` as the deadline, not the time of the sweep, and the re-issued verdict carries the same `effective_at` (§7.8), so windows, reports and readback timing see the default applied when it fell due, and a caller that only polls `verdict show` still sees it. The sweep's resolution names `actor: assay` with reason `deadline_default`, which the scorecard treats separately from a rejection the agent earned (TD-38). Resolution by a person is event `escalation.resolved` with actor, identity and reason, signed by the human where required (§7.14.2); the verdict is then re-derived from the stored criterion results (§6.4) and re-issued with `supersedes`. Cancelling the task closes its open escalations as `cancelled` without applying the default (§6.9). No daemon is required.

### 7.12 Calibration

Signals and reviews are events linked to a verdict. Attribution (`criterion_id` or `gap`) is set by the triaging human and stored on the event. Every `committed` signal on a binding task runs the DoD's readback assertion (§6.4); a mismatch, a duplicate, or a readback missing after its window is recorded as a leak without waiting for a human, and a `not_executed` signal closes the expectation without one. Audit selection runs at verdict time (§11 TD-24) and records `audit.requested`; pending reviews surface through `assay audit list` and the MCP `assay_list_pending` tool, never through a dashboard. Checker metrics are computed from projections at report time, grouped by standard.

### 7.13 Audit bundle and verifier

Bundle is a tar archive with deterministic ordering so two exports of the same store are byte-identical. It explicitly includes outcome evidence manifests and every committed `ReadbackEvidenceManifest`; an incremental export closes over manifests referenced by exported verdict/signal/readback events even when the source event precedes the range. Verification recomputes each no-float JCS manifest hash, checks event/id linkage and mismatch diagnostics, and fails a missing referenced manifest. The verifier is a standalone subcommand with no store or config dependency and is also importable (`assay.audit.verify(path, against=None)`), so an auditor can pin a specific Assay version to verify an older bundle. It carries the upcasters for every earlier `v0.x` event version (§7.1).

### 7.14 Independence and security

| Boundary | Rule | Enforcement |
|---|---|---|
| Process | Assay runs out-of-process from the worker; library mode only inside an orchestrator, runner or host | Documented per surface. In the Separated tier the worker cannot reach the store or the key at all (§7.14.1). `independence.process: strict` limits a `worker` actor to `outcome submit` and `verdict show` on every surface (§7.14.2) |
| Write path | Worker has intake only; the orchestrator never resolves escalations or reviews audits | Actor kind on every event; intake rejects a worker actor on any non-intake operation and an orchestrator actor on `resolve` and `audit review` (exit `2`); MCP tool lists are role-filtered (TD-20) |
| Bar | Worker cannot author or change its DoD | Registering actor ≠ `assigned_to`; outcome worker ≠ any DoD author (FR-A4); with `dod.trusted_root` or `dod.trusted_ref` the DoD is read only from a location the worker cannot write (§6.1, §9.6) |
| Evidence | The owner decides where evidence comes from | Declared sources, Gate 0 `source_mismatch`, `https` host allowlist (§5.3, §7.3) |
| Judge | Judge model ≠ worker model; provider may match and is recorded; worker text cannot instruct the judge | Model identity checked before any judge call; `judge.distinct_model: warn` records an unknown worker model, `strict` fails. Prompt contract and injection screening (§7.6) |
| Checks | Deterministic checks and extractors run under Assay's control | In-process CEL and extractors; pinned custom runners; container isolation where required (§7.5) |
| Secrets and personal data | Secrets never in events, verdicts or bundles; personal data erasable | Redaction hooks on intake (pattern-based, pluggable); judge requests carry rendered evidence only; resolver credentials from the environment only (§7.3); `sealed` section (§7.9) |
| Keys | Private key stays in Assay's custody; trusted public keys are in the chain and, where a relying party wants more than self-certification, pinned outside it | File mode 0600 or OS keychain (TD-15); a CI secret in an ephemeral CI gate (§9.6); `key.created` / `key.retired` events (§7.9); `identity.trusted_keys` for imported verdicts and `verify --trusted-keys` for auditors (TD-37) |
| Human decisions | A resolution, audit review or registration comes from the human it names | Recorded as asserted; verified against `allowed_signers` when `identity.require_signature` covers the command (§7.14.2) |

#### 7.14.1 Trust tiers

What the boundaries above guarantee depends on who can write Assay's files. Each deployment declares its tier in `workspace.trust_tier`; the tier is copied onto every assessment record and printed by `assay verify`.

| Tier | Setup | What holds | What does not |
|---|---|---|---|
| **Co-located** (R1 default) | Worker and Assay run as the same OS user, for example a coding agent with shell access to the repository that holds `.assay/` | Accidental self-grading is prevented: role checks, actor checks and strict mode stop an agent that follows its instructions. Tampering after a verdict is detected against any verdict or chain head held elsewhere (`verify --against`) | A worker determined to cheat can edit the DoD, the store or the config, read the key and sign, or rebuild the chain under a new key. Records say `trust_tier: co-located`, so nobody reads them as more |
| **Separated** (R1, documented setup) | Store, key, config, `allowed_signers` and a trusted DoD root sit outside the worker's write access: under another OS user, in a container the worker cannot enter, on the orchestrator's host, or in a CI gate whose workflow is pinned by a repository ruleset, reads the DoD from the base branch and signs with a CI secret (§9.6). The worker reaches Assay only through intake: the MCP `worker` role, the host's intake-only library facade (§9.1), or a CLI wrapper running as another user. A host that runs the worker's model loop in the same process as the `Assessor` is Co-located, whatever it declares | FR-G1 and FR-G2 hold against a hostile worker: it cannot change the bar, the store or a verdict | Actors other than the worker are asserted unless they sign (§7.14.2). Whoever administers the host can rebuild the chain undetected, unless a head is held elsewhere or the keys are pinned (`--trusted-keys`) |
| **Attested** (Later) | Separated, plus the chain head anchored externally (transparency log or timestamping) | Proves when a verdict existed and that the chain was not rebuilt | |

The tier is declared, not detected. `assay init --tier separated` prints the setup steps, and `outcome submit` warns when the declared tier is `separated` but the submitting process can write the store, the key or the DoD root.

#### 7.14.2 Actor identity

Every operation runs as an actor `kind:id`, taken in order from `--as`, the `ASSAY_ACTOR` environment variable, or `actor` in `.assay/config.yaml`. With none set, the CLI refuses any operation that writes (exit `2`). `assay init` writes the local git identity as the default actor, for a human working alone; a host that launches workers sets `ASSAY_ACTOR` for each of them. The library takes the actor as a constructor argument, and the MCP server takes it from its `--role` and `--actor` flags. Assay records the actor with `identity: asserted`: it records who the caller says it is, and the independence checks compare those claims.

For human decisions the claim can be made real cheaply. When `identity.require_signature` lists a command (`resolve`, `audit review`, `task register`, `task cancel`), the human signs the canonical request with an SSH key (`ssh-keygen -Y sign`, the mechanism git uses for signed commits), and Assay verifies it against `identity.allowed_signers`, a file in git's format. The event records `identity: signed` together with the signature. In the Separated tier `allowed_signers` sits with the store, out of the worker's reach. In the Co-located tier a determined worker could edit it, so it raises the cost of impersonation without preventing it.

Strict mode (`independence.process: strict`, the default) applies to the actor's kind, not to an environment flag: a `worker` actor may run `outcome submit` and `verdict show` only, and an `orchestrator` actor may not run `resolve` or `audit review` (§3).

### 7.15 Observability

Structured JSON logs. With the `otel` extra installed, each assessment is a span tree (fetch and Gate 0 → extraction and context → Gates 1–3 → verdict commit) with criterion ids, judge usage and decision as attributes; the worker's `provenance.trace_id` is linked, not interpreted (FR-F5). Under `provenance: retained` the worker's spans are also stored in the record (§5.3); they are still not interpreted.

### 7.16 Configuration

One file, `.assay/config.yaml`, scaffolded by `assay init` with every key present and commented, and validated against a schema generated from the config model on every load: an unknown key, a misspelt key or a value of the wrong type is an error (exit `2`), never a silently ignored default. A task file has no `config` block or dotted policy aliases. Its policy-bearing inputs exist only at top-level `budget`, `provenance`, `audit`, and `followup`, plus `dod.readback`; parsing preserves presence and applies no policy default. Omitted/empty task policy produces no override, explicit null is invalid, and budget merges only explicitly supplied non-null limit leaves. For task budget limits, `provenance.mode`, `audit.sample_rate`, `followup.allowed`, and `readback.expected_within`, precedence per leaf is CLI flag → environment → canonical task value → `.assay/config.yaml` → built-in default; all other keys skip the task layer. Built-ins apply only after every higher layer is absent. Configuration is not an event, so the effective values that shaped a verdict (workspace mode and trust tier, judge provider and model, variants, confidence threshold, audit selection, deadline and default, independence mode, sandbox runner) are copied onto the assessment record; a later config change cannot make an old verdict unexplainable. Assay's own config is part of what the worker must not control: in the Separated tier it lives with the store (§7.14.1), and in an ephemeral CI gate it is read from the base branch like the DoD (§9.6).

| Key | Default | Meaning |
|---|---|---|
| `actor` | local git identity, set by `assay init` | Default actor when neither `--as` nor `ASSAY_ACTOR` is given (§7.14.2) |
| `workspace.mode` | `persistent` | `persistent` or `ephemeral` (a CI gate: no scorecard facts, §9.6) |
| `workspace.trust_tier` | `co-located` | `co-located` or `separated`; declared, recorded on every assessment (§7.14.1) |
| `identity.require_signature`, `identity.allowed_signers` | none, none | Commands that need an SSH signature from the named human, and the signers file (§7.14.2) |
| `identity.trusted_keys` | none | Public keys whose verdicts `assay verdict import` accepts: one per line, `<key_id> ssh-ed25519 <base64>` (Assay's Ed25519 keys in SSH public-key encoding, so the same file format and tooling serve `allowed_signers`); required for import (TD-37) |
| `dod.trusted_root`, `dod.trusted_ref` | none, none | Directory, or git ref, that task files must be read from; an ephemeral CI gate requires `trusted_ref` (§6.1, §9.6) |
| `judge.provider`, `judge.model`, `judge.base_url` | none | Gate 2 provider; absent means rubric criteria cannot be assessed and a DoD containing them fails registration with a clear message |
| `judge.distinct_model` | `warn` | `warn` records when the worker model is unknown; `strict` fails the assessment (FR-G3) |
| `judge.variants` | `2` | Presentation variants per rubric criterion (§7.6) |
| `judge.min_confidence`, `judge.on_low_confidence` | `0.6`, `record` | Below the threshold, or `unmeasured` (one presentation, or truncated evidence): `record` only, or `escalate`, which makes a below-threshold rubric result `open` (FR-I3) |
| `judge.on_injection` | `open` | A pre-scan hit or `injection_suspected`: `open` (a human decides, whatever the score), `fail`, or `record` (§7.6) |
| `judge.max_evidence_tokens` | `32000` | Evidence cap per judge call; the rest is truncated, recorded, and sets confidence `unmeasured` (§7.6) |
| `judge.token_budget` | `250000` | Judge tokens per assessment; registration refuses a DoD whose worst case does not fit (§6.1); running out at assessment time is an assessment failure (§6.9) |
| `rubric.always_run` | `false` | Run Gate 2 even after a Gate 0–1 failure |
| `assessment.max_retries`, `assessment.escalate_after` | `2`, `3` | In-call retries on transient faults; consecutive failed assessments before an escalation opens (§6.9) |
| `evidence.time_tolerance` | `5m` | Slack on `produced_at` relative to the task window in Gate 0, for evidence the worker or CI produced |
| `evidence.undeclared` | `accept` | `accept` evidence the DoD does not declare, capped at the worker's state, or `reject` it (§5.3) |
| `evidence.max_extract_bytes` | `10485760` | Per-item cap for in-process extraction (§7.3) |
| `evidence.max_snapshot_bytes` | `1048576` | Cap on the extracted JSON stored as a snapshot for an item from a mutable declared source; above it intake fails with `snapshot_too_large` (§5.3). Bounds rubric evidence from mutable sources too, since the judge reads the snapshot (§7.6) |
| `provenance.mode`, `provenance.max_bytes` | `optional`, `8388608` | Repository/user default mode, overridable only by an explicitly present top-level task `provenance`; cap on spans stored in `retained` mode, above which intake fails with `snapshot_too_large` (§5.3) |
| `readback.expected_within` | `24h` | Global default overridden only by canonical `dod.readback.expected_within`; a missing readback after it is a leak (§6.4) |
| `resolvers.https.allow_hosts`, `resolvers.credentials` | none, none | Hosts undeclared `https` evidence may come from; host → environment variable holding its credential (§7.3) |
| `budget.tokens`, `budget.wallclock_minutes`, `budget.cost`, `budget.on_breach` | none, none, none, `escalate` | Repository/user default limits; explicitly present non-null top-level task budget leaves may override them; `on_breach` remains global policy (FR-A8) |
| `escalation.deadline`, `escalation.default` | `72h`, `reject` | Applied when a criterion sets neither; `binding` criteria may only use `reject` or `hold` (FR-I4) |
| `followup.allowed`, `followup.require_signoff` | `false`, `false` | Global defaults; canonical top-level task `followup.allowed` may override allowed, while require-signoff remains configuration |
| `policy.max_rework`, `policy.min_n` | `2`, `5` | `next` hint and ranking thresholds (TD-26) |
| `scorecard.weights` | equal | Dimension weights for a displayed composite only; TD-26's lexicographic rank order is fixed and is never changed by weights |
| `scorecard.count_deadline_defaults` | `false` | Count rejections applied by an expired escalation's default in first-pass acceptance and rework rate; off, they are reported as their own count (TD-38) |
| `audit.sample_rate`, `audit.window_days`, `audit.floor_per_window`, `audit.new_agent_first_n` | `0.05`, `30`, `1`, `3` | Global defaults; canonical top-level task `audit.sample_rate` may override only the rate (TD-24) |
| `audit.flagged_rate` | `0.5` | Selection rate for accepted outcomes with `unmeasured` confidence or suspected injection (TD-24) |
| `calibration.signal_window` | `30d` | How long an outcome signal counts against precision (TD-25) |
| `independence.process` | `strict` | A `worker` actor may run only `outcome submit` and `verdict show`; `off` disables the check (§7.14.2) |
| `sandbox.runner`, `sandbox.timeout`, `sandbox.memory_mb` | `subprocess`, `60s`, `512` | Custom-runner execution (TD-11); `container` with the extra |
| `sandbox.allow_unisolated` | `false` | Allow custom runners under `subprocess`, recorded as unisolated (§7.5) |
| `store.path`, `store.inline_max_bytes`, `store.busy_timeout` | `.assay/assay.db`, `1048576`, `5s` | Store location; inline evidence cap (TD-19); SQLite lock wait (§7.9) |
| `signing.backend`, `signing.key_dir` | `file`, `.assay/keys` | `file`, `keyring` or `ci-secret` (key from `ASSAY_SIGNING_KEY`; ephemeral mode only) (TD-15) |
| `mcp.transport`, `mcp.http.bind` | `stdio`, `127.0.0.1` | MCP transport and HTTP bind address; HTTP requires a bearer token per role, read from `ASSAY_MCP_TOKEN_<ROLE>` (§9.3) |
| `redaction.patterns` | built-in secrets set | Regexes applied on intake before anything is stored |
| `telemetry.otel` | `false` | Emit spans when the `otel` extra is installed (TD-27) |

---

## 8. Plugin contracts

Protocols, discovered through Python entry points (`assay.runners`, `assay.judges`, `assay.resolvers`, `assay.context_resolvers`, `assay.extractors`, `assay.signers`, `assay.stores`, and `assay.packs` for template directories, §5.2). Sketches, not final signatures:

```python
class CheckRunner(Protocol):
    name: str
    def run(self, criterion: Criterion, env: AssertionEnv) -> CheckResult: ...

class JudgeProvider(Protocol):
    name: str
    def grade(self, request: JudgeRequest) -> JudgeResult: ...

class EvidenceResolver(Protocol):
    schemes: tuple[str, ...]                       # "file", "https", "git", "gh-artifact"
    def matches(self, ref: EvidenceRef, source: SourceDecl) -> bool: ...
    def resolve(self, ref: EvidenceRef) -> ResolvedEvidence: ...   # stream, sha256, size, producer; state comes from the declaration

class Extractor(Protocol):
    media_types: tuple[str, ...]
    def extract(self, evidence: ResolvedEvidence) -> JsonValue: ...

class ContextResolver(Protocol):
    name: str
    def resolve(self, name: str, binding: ContextBinding, env: ExtractedEvidence) -> ContextValue: ...

class Signer(Protocol):
    key_id: str
    def sign(self, canonical: bytes) -> bytes: ...
    def public_key(self) -> bytes: ...

class StateStore(Protocol):
    def append(self, event: Event) -> Event: ...          # assigns seq, prev_hash, hash
    def commit_verdict(self, build: Callable[[ChainHead, Projections], list[Event]],
                       expect: VerdictPrecondition) -> list[Event] | None: ...   # compare-and-append, §7.9:
                       # build returns the verdict and its escalation, scorecard and audit events; all or none are appended
    def events(self, after_seq: int = 0) -> Iterator[Event]: ...
    def get(self, kind: type[T], key: Any) -> T | None: ...
    def query(self, kind: type[T], **filters: Any) -> list[T]: ...
    def rebuild(self) -> None: ...
```

The `Assessor` facade (`assay.Assessor`) composes these and is the library entry point: `register_task`, `submit_outcome`, `assess`, `resolve`, `signal`, `rank`, `export`, `import_verdict`. Every method takes the acting actor, so a host can submit an outcome *as* the worker that produced it (§9.1). A second, in-process facade, `assay.Intake`, exposes `submit_outcome` and `get_verdict` only, for code a host runs in its own process but does not want holding the full `Assessor`; it is a convenience, not a trust boundary (§9.1).

---

## 9. Surfaces

### 9.1 Python library (R1)

`from assay import Assessor` with a workspace path, the acting actor (§7.14.2) and optional overrides for every plugin. Returns typed models. Intended hosts: an orchestrator, an experiment runner, a support-agent host. Not the worker's process (§7.14). The Separated shape in R1 needs no transport of its own: the host runs the worker's model loop as a subprocess that has no access to `.assay/`; the worker returns its outcome (the outcome document, as JSON on stdout or a file in a directory the host owns) and exits; the host calls `Assessor.submit_outcome` with the actor `worker:<agent_id>`, so the event records the worker as the actor and the worker never held a handle to the store, the key or the config. In R2 the MCP `worker` role is the alternative for a long-lived worker. A host that runs the worker's model loop in the same process as the `Assessor` is Co-located by construction, whatever facade it hands the worker. The S2 reference host is built with the subprocess shape and is the R1 demonstration of the Separated tier (§14).

### 9.2 CLI (R1)

| Command | Purpose |
|---|---|
| `assay init [--task-type T] [--work-type delivery\|discovery] [--pack P] [--mode persistent\|ephemeral] [--tier co-located\|separated]` | Scaffold `.assay/`, config, key, default actor, a `.assay/.gitignore` covering `assay.db*` and `keys/`, and a task file from a template; print setup steps for the chosen tier |
| `assay task register <task.yaml> [--task-id <id>] [--sample-evidence <dir>] [--reassess]` | Validate, compile and type-check assertions, check the judge budget, record a DoD version and its standard with the caller as author; `--task-id` names the task when the file is a task-type template (§5.2); optionally dry-run assertions or re-assess existing outcomes (§6.1, §6.5) |
| `assay task cancel <task-id> --reason "..."` | Owner or orchestrator withdraws the task: open escalations `cancelled`, unassessed outcomes `withdrawn`, no scorecard effect (§6.9) |
| `assay outcome submit <outcome.yaml> [--assess]` | Intake: match declared sources, hash evidence, snapshot mutable sources, record manifest; an identical replay returns the stored result, a changed one is refused with `idempotency_conflict`; `--assess` runs the pipeline in the same call over the same fetch (§5.3) |
| `assay assess <task-id> [--outcome <id>] [--context k=v ...] [--dod-version N] [--context-live]` | Run the pipeline, issue the verdict; exit code carries the decision. Re-running after an `assessment.failed` is the retry. `--dod-version` above the submission version issues a re-assessment, which reuses the record verdict's context values for unchanged bindings unless `--context-live` (§6.5) |
| `assay verdict show <verdict-id>` | Print the signed verdict (always JSON-capable) |
| `assay verdict import <verdict.json> [--chain-segment <file>]` | Append a verdict issued elsewhere (an ephemeral CI gate, another host) as `verdict.imported` after verifying its signature against `identity.trusted_keys` and, when a segment is given, verifying the segment like a bundle and the verdict's chain position against it; idempotent on `verdict_id`; refused with exit `2` if the signed task/outcome already has a record verdict. Import never rewrites or re-signs the verdict. When the exporter could not count persistent history, the importing transaction derives an `effective_attempt` one greater than current record verdicts for the task and stores it only in the local scorecard fact and import report; the signed subject attempt is unchanged. The scorecard fact uses `origin: imported` (TD-37, TD-40, TD-42) |
| `assay key rotate` | Create a new signing key and retire the current one as `key.created` / `key.retired` events; old verdicts stay verifiable (TD-15) |
| `assay resolve <escalation-id> --decision accept\|reject --reason "..." [--signature <file>]` | Resolve an escalation; recorded with the caller's actor, SSH-signed where required (§7.14.2) |
| `assay escalation list` / `assay audit list` | Pending human work |
| `assay signal <verdict-id> --kind ... [--criterion id \| --gap] [--committed <evidence.yaml>] [--reason "..."]` | Outcome signals, binding readback (`committed`) and `not_executed` for an accepted action the host did not carry out (§6.4) |
| `assay audit review <audit-id> --result agree\|disagree --reason "..." [--criterion id \| --gap]` | Audit a sampled accepted outcome |
| `assay followup ack <followup-id> --task <new-task-id>` | Link a spawned follow-up to the task the orchestrator created |
| `assay scorecard rank --task-type T --work-type W [--days N \| --last N] [--standard S]` | Ranked agents with dimensions, `n`, confidence |
| `assay scorecard show <agent-id>` | One agent, both work types |
| `assay report checker [--task-type T] [--standard S]` / `assay report layer-mix` | Checker metrics; criterion layer mix |
| `assay calibrate add <rubric-id> ...` / `assay calibrate run <rubric-id>` | Human-graded examples; agreement report |
| `assay export [--out bundle.tar] [--since <seq>]` / `assay verify <bundle> [--against <verdict.json \| head.json>] [--trusted-keys <file>]` | Audit bundle, full or incremental; offline verification, optionally against a verdict or head held elsewhere and against a pinned set of public keys (§6.8) |
| `assay backup <path>` | Consistent copy of the store through SQLite's online backup API (§7.9) |
| `assay rebuild` / `assay schema export [--out dir]` | Rebuild projections; emit JSON Schema, OpenAPI, MCP tool schemas |

A command that opens the store as a `human` or `orchestrator` actor with the signing key available first sweeps expired deadlines and overdue readbacks; `worker` actors, actor-less invocations, `export`, `verify` and `backup` read without sweeping (§7.11). Every command accepts `--json` and `--as <kind:id>` (§7.14.2). Exit codes: `0` accepted, `10` rejected, `20` escalated, `2` usage error (including intake or assessment on a cancelled task, an `idempotency_conflict`, a missing caller-supplied context value, and a command refused by strict mode), `1` runtime error (including assessment failure: no verdict was issued). In a CI step, `assay assess` in ephemeral mode is already a merge gate (§9.6); the GitHub Action (R3) packages this.

### 9.3 MCP server (R2)

Separate distribution `assay-mcp`, stdio and streamable-HTTP transports, one tool per operation (TD-20): `assay_register_task`, `assay_submit_outcome`, `assay_assess`, `assay_get_verdict`, `assay_rank_agents`, `assay_resolve_escalation`, `assay_report_signal`, `assay_ack_followup`, `assay_list_pending`. The server starts with a role (`--role owner|orchestrator|worker`) and an actor id (`--actor`); the role filters the tool list and both are recorded on every event. A `worker` server exposes `assay_submit_outcome` and `assay_get_verdict` only. The role is the host's declaration, and the trust boundary is documented as such: a `worker` server is a real boundary only when the worker cannot reach the store any other way (Separated tier, §7.14.1). stdio is the recommended transport. Streamable HTTP binds to `127.0.0.1` by default and requires a bearer token per role, read by the server from `ASSAY_MCP_TOKEN_<ROLE>` and presented by the client as `Authorization: Bearer`, so another local process cannot call owner tools by connecting to the port; tokens are rotated by restarting the server with new values.

### 9.4 Hermes adapter (R2)

Separate distribution `assay-hermes`. Binds to the board's review transition: builds the outcome from the card and its linked artifacts, calls `assess`, writes the verdict back (failed criteria as the review comment), moves the card to done or changes-requested; at assignment exposes `rank` for the task type. Exact hook points are confirmed against the Hermes source at R2 start and recorded in a design note. The core has no Hermes dependency.

### 9.5 GitHub Action (R3)

A container action wrapping the CLI in ephemeral mode (§9.6). Reads the task-type template and Assay config from the pull request's base branch, registers the task as `<owner>/<repo>#<number>`, runs the evidence-producing steps the template names (tests, perf trace, scan) and uploads their artifacts from the gate's own run, gathers them and any other pinned artifacts through the `gh-artifact` resolver, runs `assay assess`, uploads the verdict and its chain segment as an artifact, publishes the verdict as a check run with the failed criteria in the summary, and fails the check on `rejected` (a DoD that could escalate is refused at registration in ephemeral mode, §6.1). Inputs: `agent-id` (the worker's identity, from a pull request label, a `Co-authored-by`/`Agent:` commit trailer, or an explicit input; without one the outcome is submitted with `worker.agent_id: unknown` and no scorecard fact can be attributed to an agent), `template` (path on the base branch), `evidence` (the commands to run and the artifact names they produce). Branch protection does the blocking, and the action's documentation requires the workflow to be pinned by a repository ruleset (§9.6). The image is published for `linux/amd64` only until `cel-expr-python` ships `linux/arm64` wheels (TD-04). The verdict artifact is what a persistent host imports with `assay verdict import` to keep the scorecard (TD-37, TD-40).

### 9.6 Workspace modes and CI

A workspace is either persistent or ephemeral (`workspace.mode`).

- **Persistent** (default): the store outlives each run. This is where scorecards, attempt counters, escalations and DoD history live. Run it on a developer machine, an orchestrator host or a support-agent host.
- **Ephemeral**: a gate in a throwaway CI job. It proves blocking, not scoring:
  - Task-type templates and Assay config are read from `dod.trusted_ref` (the base branch), never from the change under review. The task is registered in the run's chain as `<owner>/<repo>#<number>` from the template (§5.2); a template with a `human` or `binding` criterion is refused. The recorded DoD author is the author email returned for the last commit at or before the recorded base commit that changed the exact template path (`git log -1 --format=%ae <base-commit> -- <path>`), asserted, not the CI runner. Empty output, missing commit/path, or shallow/unavailable history is a usage error; there is no fallback author.
  - The evidence is part of the bar too (TD-39). Pinning the DoD and the gate protects nothing if the test report the gate judges is uploaded by a `pull_request` workflow the change under review can edit. So evidence a DoD declares `computed` or `observed` must be produced by the ruleset-pinned gate workflow itself (the template names the commands; the gate runs them and uploads their artifacts) or by another ruleset-pinned workflow, and the `gh-artifact` resolver records the producer and enforces any `workflow:` pin (§7.3). An artifact from an ordinary `pull_request` workflow is capped at `modeled`, marked `producer_unpinned`, and fails any criterion that needs `computed` or better, so a repository that cannot run its tests inside the gate gets a verdict that says its evidence was worker-grade rather than one that pretends otherwise.
  - The workflow that runs the gate is itself part of the bar. A `pull_request` workflow file is taken from the pull request's merge commit, so a same-repository pull request could edit the workflow to skip the gate, pass another template or run with another actor, and branch protection would only see a check of the right name passing. The gate therefore runs as a repository-ruleset **required workflow** pinned to a protected ref (or, where rulesets are unavailable, from a `workflow_run` job on a protected branch), and `assay init --mode ephemeral` prints the ruleset to create. After the genesis `key.created`, the run's first metadata event is `workspace.opened`, recording `GITHUB_WORKFLOW_REF`, `GITHUB_WORKFLOW_SHA`, run id and base commit so a verifier or importing host can identify the producing workflow. Without the ruleset the deployment is Co-located, not Separated, and `assay init` says so.
  - The signing key comes from a CI secret (`signing.backend: ci-secret`), and its public key is recorded as a `key.created` event in each run's chain segment. This is the one place a private key is held outside a workspace, so the workspace's key never needs to leave its host. Because each run's chain starts at genesis, the segment is self-certifying; a relying party pins the CI public key (`identity.trusted_keys` on the importing host, `verify --trusted-keys` for an auditor).
  - The verdict and its chain segment are uploaded as a CI artifact. GitHub keeps artifacts and check runs for 90 days by default, so an auditor who needs them longer exports them to durable storage, or a persistent host imports them (`assay verdict import`, TD-37).
  - No scorecard facts are written. The gate decides Gates 0–2 only: a DoD that could open an escalation is refused at registration (§6.1), so a run ends `accepted` or `rejected`, or in an assessment failure that the check reports as an error rather than a decision. Routing a CI escalation through a persistent host and back into a re-run is a Later design.

**S1 in R1.** The S1 proof uses both modes. CI runs an ephemeral gate that blocks the merge and produces its own evidence. The orchestrator's persistent host imports the gate's verdict artifact (`assay verdict import`, verified against the CI public key in `identity.trusted_keys`) and keeps the scorecard from the verdict's `subject` (TD-40); import and a local assessment of the same outcome are exclusive, the first to commit wins (§7.9). Where no persistent host exists, S1 proves blocking only, and the proof that a scorecard changes routing is carried by S2 and S3, which run on persistent hosts (§14).

---

## 10. Package layout and distribution

```
assay/                     core + CLI, one distribution ("assay", pipx-installable)
  contract/                models, schema export, dod loader, standards, source declarations, assertion env
  config/                  config.yaml loading, precedence, workspace mode and tier, effective-policy snapshot
  identity/                actor resolution, allowed_signers verification, strict mode
  intake/                  task registration, task cancellation, outcome submission, source matching, snapshots, verdict import, redaction
  pipeline/                gate0, extraction and context, gate1..gate3, decision, verdict builder, compare-and-append commit, retry and assessment-failure handling
  runners/                 cel, subprocess, container (extra)
  judges/                  anthropic (extra), openai_compatible (extra), prompt contract, variants, injection screen, calibration
  resolvers/               evidence: file, https, git, gh_artifact; context: static, https; host allowlist, credentials
  extractors/              json, yaml, junit, sarif, csv, text
  signing/                 rfc8785, ed25519, keyfile, keyring (extra), ci_secret, rotation, trusted keys
  store/                   sqlite, migrations, events, upcasters, projections, rebuild, backup
  scorecard/               facts, windows, rank, reports
  escalation/              lifecycle, deadlines, policy
  calibration/             signals, readback, audit sampling, attribution, metrics
  audit/                   export, verify
  cli/                     typer app
  telemetry/               otel (extra)
packs/                     domain packs as data: business-ops, software, applied-science
assay_mcp/                 separate distribution (R2)
assay_hermes/              separate distribution (R2)
action/                    GitHub Action (R3)
```

Extras: `anthropic`, `openai`, `otel`, `container`, `keyring`. The core installs with none of them and can assess any DoD without rubric criteria fully offline (NFR-1). Core runtime dependencies are pinned, and releases are published through PyPI Trusted Publishing with attestations, so the tool that signs verdicts can itself be traced to its source.

---

## 11. Technical decisions

Each decision: what was decided, what else was considered, why, and what it costs. These replace a separate decisions log.

### Platform

**TD-01 Python 3.11+, pydantic v2, hatchling, `uv` for development.**
Alternatives: TypeScript; Go. Why: Hermes is Python, the data-science audience is Python, the MCP Python SDK is mature, pydantic gives models and JSON Schema from one source. Cost: a TypeScript wrapper may be needed later if the GitHub Action cannot run a container.

**TD-02 CLI on Typer; `--json` on every command; decision-bearing exit codes (0 / 10 / 20).**
Alternatives: Click directly; argparse. Why: Typer gives typed commands with little ceremony; distinct exit codes let a CI step or a shell adapter branch on the decision without parsing. Cost: Typer dependency.

**TD-03 Plugins as `typing.Protocol`s discovered via entry points.**
Alternatives: ABC inheritance; a registry file. Why: third-party packages add a runner or judge without importing Assay internals; Protocols keep the core free of inheritance coupling. Cost: duck-typed contracts need conformance tests, which ship in `assay.testing`.

### Contract

**TD-04 Deterministic assertions are CEL (Common Expression Language), evaluated by Google's `cel-expr-python` behind the `CheckRunner` protocol; expressions are type-checked at registration against a declared environment; no `now()`; no Assay functions that perform I/O.**
Alternatives: JSONLogic (safe but unreadable for anything beyond simple comparisons); a restricted Python subset (readable to Python users, hard to keep safe, grows into a language); JMESPath (query, not predicate); Rego (powerful, heavy, another runtime); `cel-python` (pure Python). On 2026-11-15 the owner dropped the built-in `cel-python` fallback because it cannot emit a checked expression and its untyped executor disagrees with `cel-expr-python`, including `size(null)` and integer-versus-double behavior. Why: CEL is designed for exactly this (side-effect-free, terminating, type-checked, readable), the article examples are already near-valid CEL, and `has()` covers presence. `cel-expr-python` wraps the C++ implementation, type-checks at `compile()`, is Apache-2.0 and, as of 0.1.4 (November 2026), the `uv.lock` wheel list covers Python 3.11–3.14 on Linux x86_64 and aarch64, macOS x86_64 and arm64, and Windows amd64. Cost: a native wheel from a young 0.1.x package. The conformance suite pins portable artifacts and execution behavior, and every assessment record names the runner and its version, so a verdict says which evaluator produced it. Presence is written `has(x.y)`, not `x.y.present` (see §13).

TD-44 tightens TD-04's backend protocol: evaluator-specific compiled handles are not persisted contracts. The persisted contract is the canonical portable checked artifact in §7.2, and every backend must execute it directly or prove an explicit internal recompile byte-identical before use.

**TD-05 Definition of done: canonical `dod:` block with `extends`; the article's flat `definition_of_done:` list is accepted as shorthand; version and author are assigned at registration, never written in the file; a file without a `task:` line is a task-type template whose task id is supplied at registration (`--task-id`); packs resolve from the distribution or an `assay.packs` entry point, never from a path in the task file.**
Alternatives: a separate DoD file referenced by the task; version in the file; one task file per pull request in CI. Why: one file per task is what a creator will actually write; templates via `extends` give reuse without indirection; keeping version and author out of the file is what makes FR-A4 enforceable; a CI gate serves every pull request from one base-branch file, so the task identity has to come from the caller. Cost: the file and the recorded DoD differ by two fields, which the CLI shows on register; two file shapes, task and template, distinguished by one line.

**TD-06 Evidence is extracted to JSON per media type; the assertion environment binds each declared evidence item by name; in a single-evidence criterion the loader rewrites unqualified identifiers as fields of that item; reserved names win and collisions are registration errors; an evaluation error fails the criterion with `evaluation_error`.**
Alternatives: assertions over raw files via a script per criterion; a fixed evidence schema per domain; binding top-level fields unqualified at evaluation (the v0.3 design). Why: extractors keep criteria declarative and domain packs data-only. Rewriting at load time keeps the article's `p95_auth_ms < 800` valid while producing a qualified expression that `has()` and the type checker accept. A separate `evaluation_error` reason keeps owner typos visible as the checker's problem. Cost: extractors are a maintenance surface, bounded by a small R1 set; an owner typo in an evidence field name still rejects an agent unless `--sample-evidence` catches it first.

**TD-07 Context bindings are structured objects (resolver, parameters, `select`, `timeout`) that may interpolate extracted evidence, already-resolved context and static values only; they resolve once per assessment in TD-44's persisted two-stage order—guard closure after Stage-A extraction, then remaining bindings after a collision-checked Stage-A+Stage-B extraction merge and with Stage-A context carried forward—all before Gate 1; values are recorded with their source and a response hash; no caching across outcomes; a re-assessment of the same outcome reuses the record verdict's values for bindings the newer DoD left unchanged (`--context-live` overrides); a resolver error is an assessment failure.**
Alternatives: an expression language such as the article's `policy.refund_limit(customer.tier)`; resolve at registration (stale by assessment time); resolve inside assertions (uncontrolled I/O); re-resolve everything on re-assessment (the v0.5 design, under which a checker report could not tell whether a re-assessment flipped because the bar changed or because the policy limit did). Why: resolving at assessment time is what "the bar depends on the environment" means, and recording the values is what makes the verdict reproducible. A structured object leaves nothing for an implementer to invent; the article's form can come back later as a domain-pack shorthand that expands into it. Reusing recorded values on re-assessment makes the comparison FR-L3 asks for a comparison of bars. Cost: wordier DoDs; a slow resolver slows the assessment, bounded by per-binding timeouts; the record carries a `live`/`reused` mark per value.

**TD-08 The DoD declares where each evidence item may come from and what state that source yields; Gate 0 fails references outside the declared source; ordinary pre-acceptance states compare only as `modeled < predicted < recommended < computed < observed`; undeclared evidence keeps at most the worker's state (`modeled`, `predicted` or `recommended`); a worker may never declare `computed` or `observed`; `committed` is incomparable and arrives only through a declared readback source after acceptance.**
Alternatives: trust the worker's declaration; let generic resolvers set `observed` (the v0.3 design, but a resolver cannot know whether a URL is a system of record); infer state heuristically. Why: the state exists to stop a recommendation being read as a fact or an executed action, and only the owner knows which systems are of record. Pinning sources also stops a worker submitting its own file in place of a system of record, or pointing Assay's resolvers at arbitrary URLs. Cost: longer DoDs, mitigated by templates carrying the declarations; undeclared evidence is accepted by default so a first DoD works without any.

**TD-09 JSON Schema 2020-12 generated from the pydantic models; `schema: assay/v0.x` on every record; `v0.x` is published but unstable; event types carry `type_version` and are read through upcasters; the contract freezes as `assay/v1` after R2 and is additive-only from then on.**
Alternatives: hand-written schemas; protobuf; freezing at the R1 release (the v0.3 design). Why: one source of truth; JSON is what auditors and other tools read. A contract settled over a few days of building and exercised by one surface would freeze its mistakes, and a second surface is the cheapest test of it. Cost: early integrators may have to follow breaking `v0` changes, which release notes and upcasters carry; the verifier reads every earlier version.

**TD-32 Standard identity: each DoD version records its standard, which is the `extends` template reference and version plus a hash of the expanded criteria, or the hash alone for a task without a template; scorecards, checker metrics, audit attribution and the layer-mix report group by standard; the per-task `dod_version` stays for FR-A3 and FR-C6.**
Alternatives: group by the per-task `dod_version` (the v0.3 design, but every task starts at 1, so "v2" means "tasks edited once"); group by DoD body hash only (every per-task tweak becomes a new standard). Why: an owner tightens a standard in its template, and the before-and-after comparison that FR-E9 and principle 8 rely on runs across the tasks of a type. Cost: one more field on each DoD version; hand-written DoDs share a standard only when identical, so templates are the recommended path.

### Pipeline

**TD-10 Gate order is fixed: integrity → deterministic → rubric → human; every criterion in a gate runs; rubric is skipped after a failure unless `rubric.always_run`; a rubric result is `open`, not `fail`, in two cases only: a below-threshold score with low or `unmeasured` confidence under `judge.on_low_confidence: escalate`, and any score under suspected injection with `judge.on_injection: open`; human runs only when no automated gating criterion failed; decision = any automated `fail` → rejected, else open escalation → escalated, else accepted.**
Alternatives: run everything always; let a human override a deterministic failure; let a human override any rubric failure. Why: full per-gate runs give complete rework feedback; skipping rubric on failure saves judge cost and removes any path for a rubric to influence a failed check; not escalating already-rejected outcomes keeps human time for decisions that matter. The `open` result is the path for a human to decide a rubric the judge was unsure about or may have been steered on, and it never touches a deterministic failure. Cost: a rejected outcome shows no rubric scores unless `always_run`.

**TD-31 Record verdict: an outcome is assessed against the DoD version current at its submission, and that verdict (re-issued when its escalations are resolved) is the only one scorecards read; re-assessment against a newer version is explicit (`--reassess`), synchronous, never supersedes the record, skips executed binding actions, opens no escalations, has its own judge budget and feeds checker reports; resolving an escalation reuses the stored criterion results.**
Alternatives: re-assess automatically on every DoD change and let the newest verdict replace the record (the v0.3 design); never re-assess. Why: principle 4 says an agent is judged against the bar set before it worked, so tightening the bar later must not rewrite its record. The owner still learns what the new bar would have done, which is a question about the checker, not the agent. Re-fetching and re-judging on resolution could show the human one score and record another. Cost: reports carry two readings per outcome where re-assessments exist; fixing a DoD corrects future scorecard entries, not past ones.

**TD-11 Sandbox: CEL and built-in extractors run in-process, the extractors with size caps and hardened parsers; custom runners are pinned by SHA-256 in the DoD and run in a container, or in a subprocess with a clean environment and time limits (plus memory and process limits on Linux) only when the owner opts out of isolation, which the assessment record shows.**
Alternatives: a subprocess with "restricted filesystem, no network" (the v0.3 design, but macOS has no unprivileged mechanism for it and `sandbox-exec` is deprecated); containers for everything; WASM. Why: built-in extractors are Assay's code over untrusted bytes, which caps and parser hardening address. Custom runners are the real risk because they live in the repository the worker edits, so pinning their hash and isolating them is what matters. Promising only what a subprocess can do keeps the record honest. Cost: fully isolated custom runners need Docker or Podman.

**TD-12 Judge: Anthropic and OpenAI-compatible providers under a versioned prompt contract (rubric in the system prompt, evidence in delimited blocks marked untrusted, schema-enforced discrete 0–4 clause grades, `injection_suspected`, an evidence token cap); up to two distinct presentation variants by default (clause, item and chunk order), confidence from their disagreement and `unmeasured` when only one presentation exists or evidence was truncated; a suspected injection makes the result `open` by default (`judge.on_injection`), whatever the score; temperature 0 where the model accepts it, with the parameters sent recorded; calibration reported, not enforced.**
Alternatives: a single call per rubric; evidence-order permutations only (the v0.3 design, which gives identical prompts for a single-evidence rubric, so confidence reads 1.0); multiple judge models per rubric; enforced calibration thresholds; treating a suspected injection as mere low confidence (the v0.4 design, under which a steered score above threshold passed by default with a 50% chance of audit). Why: distinct variants expose position bias, and `unmeasured` replaces a confidence of 1.0 that measured nothing. Worker-written evidence is the cheapest route for injecting instructions into an LLM judge, so the prompt treats it as data, the result flags it, and a flagged grade is handed to a person rather than trusted in either direction. A grade over truncated evidence is a grade over the part the worker put first, so it is `unmeasured` too. Reasoning models reject a fixed temperature, so the record states what was sent instead of promising determinism. One provider interface covers hosted and local models; enforcing calibration before there is calibration data would block adoption. Cost: judge cost ≈ 2× a naive call, bounded per assessment; more prompt design up front; some honest evidence will be flagged and escalated, which the recorded pre-scan matches make visible in calibration.

**TD-13 Independence policy: enforced on actor identity, taken from `--as`, `ASSAY_ACTOR` or config and recorded as asserted; strict mode limits a `worker` actor to `outcome submit` and `verdict show`; judge model ≠ worker model, while provider may match and is recorded, with a `warn` default when the worker model is unknown; how strongly any of it holds is set by the deployment's trust tier (TD-33).**
Alternatives: an environment role flag (`ASSAY_ROLE`) that refuses to run at all (the v0.3 design, which also blocked the worker's own intake); a strict judge check by default (fails most early users whose hosts do not report the model); no enforcement. Why: keying on the actor's kind lets the worker submit and nothing else. Warn-and-record keeps the first run working while the record shows exactly where independence was unverified; strict is one config line away. Cost: an asserted actor is a claim, and in the Co-located tier a determined worker can claim anything; the record says which tier applied.

### Trust

**TD-14 Canonicalisation RFC 8785 (JCS) through the `rfc8785` package; SHA-256; Ed25519 via `cryptography`; the signing input is the verdict without `signature`, with `key_id`, `chain_seq` and `chain_head` included; no floating-point numbers in signed records (scores in basis points, other decimals as strings).**
Alternatives: JWS/JOSE; COSE; RSA; a hand-rolled JCS. Why: JCS gives a deterministic byte form of JSON that any language can reproduce, provided no floats are involved, since float formatting is where implementations diverge. Ed25519 keys and signatures are small and verifiable everywhere; there is no envelope format to parse. Cost: an auditor's verifier must implement JCS, a short, standard algorithm; integers in basis points are less readable in raw JSON; `rfc8785` is small and has not needed a release since 2024, so it is pinned and covered by a canonicalisation fixture that would let it be vendored or swapped without changing any byte of output.

**TD-15 Key custody: one keypair per workspace in `.assay/keys/` with mode 0600 and git-ignored by `assay init`, outside the worker's reach in the Separated tier; optional OS keychain via `keyring` extra, unlocked before the commit transaction opens; a CI secret in ephemeral mode; `key_id` is the first 16 lower-case hex characters of SHA-256 over the raw 32-byte Ed25519 public key; key creation and retirement are chain events (`assay key rotate`), so the verifier trusts only keys recorded in the chain, and a relying party may additionally pin them (TD-37).**
Alternatives: a global user key; hardware keys; a `keys` table outside the chain (the v0.3 design, a second source of truth where an added key would validate forged verdicts). Why: a workspace key keeps verdicts verifiable with the bundle alone; rotation without deleting old public keys keeps old verdicts verifiable; recording keys in the chain means a key slipped into a table cannot validate anything. Cost: in the Co-located tier anyone with workspace file access can sign, which the keychain extra narrows and the Separated tier removes for the worker; a CI secret is usable by anyone who can change the workflow that the ruleset pins (§9.6).

**TD-16 Append-only event log with a SHA-256 hash chain; the hash input prefixes JCS of the event-without-hash with the raw 32-byte previous digest, and genesis uses 32 zero bytes; chain head in every bundle and chain position (`chain_seq`, `chain_head`) in every verdict; `verify --against` checks a bundle against a verdict or head held elsewhere; no external anchoring in R1.**
Alternatives: a Merkle tree; per-verdict signatures only. Why: a linear chain is enough to prove nothing was altered or removed between two exports. Verdicts already travel to CI artifacts, check runs and orchestrator logs, so putting the chain position in them turns every copy into a witness against truncation or rewriting at no extra cost. External anchoring (transparency log, timestamping) is the Later step that proves *when*. Cost: the chain is self-certifying. It does not prove the store was not rebuilt from scratch by anyone with write access to it, and that person needs no existing key, since a rebuilt chain carries its own `key.created`; only a verdict or head held elsewhere (`--against`) or a pinned public key (`--trusted-keys`, TD-37) contradicts it, and `verify` says which of the two it had.

**TD-33 Trust tiers: every deployment declares Co-located (the R1 default) or Separated (R1, documented setup), and the tier is recorded on every assessment; actor identity is asserted, with optional SSH signatures on human commands verified against an `allowed_signers` file; Attested (external anchoring) is Later.**
Alternatives: claim independence unconditionally (the v0.3 design, which a worker running as the same OS user defeats); require separation in every deployment (blocks a solo creator's first run); a custom PKI for humans. Why: the record must not claim more than the deployment enforces. A solo creator starts Co-located and moves to Separated without any change to the contract. SSH signing is already on every developer's machine and is how git signs commits. Cost: one more concept and a setup page; Co-located records are honest but weak against a hostile worker.

### Store

**TD-17 SQLite (stdlib `sqlite3`, WAL, `synchronous=FULL`, single writer, `busy_timeout`); events are the source of truth; all other tables are projections; `assay rebuild` recreates them through upcasters; gates run outside transactions and verdicts commit by compare-and-append; `assay backup` uses the online backup API.**
Alternatives: SQLAlchemy; Postgres; a file-per-record log. Why: zero dependencies, one file per workspace, trivially local-first; event-sourcing makes the hash chain natural and the scorecard rebuildable after a logic change. Holding no lock during judge calls keeps parallel intake responsive, and compare-and-append makes concurrent `assess` calls issue one verdict. Cost: one writer per workspace; a shared multi-team store is a Later `StateStore` implementation.

**TD-18 Idempotency on caller-supplied (`task_id`, `outcome_id`): an identical manifest replays the stored result, and a different manifest is refused with `idempotency_conflict` (exit `2`); ULIDs for Assay-created ids.**
Alternatives: content-addressed outcome ids; return the first result with a warning on hash mismatch (the v0.3 design). Why: callers already have task and attempt identity; ULIDs sort by time, which the event log and bundle rely on. Returning an old `accepted` for content that was never assessed is a silent pass in CI, where nobody reads warnings. Cost: a caller must allocate a new `outcome_id` for each attempt.

**TD-19 Evidence content is not stored by default; inline items capped at 1 MiB; references from immutable sources are stream-hashed at intake and re-hashed at every assessment, and a mismatch fails Gate 0; references from mutable sources are snapshotted at intake (TD-36); evidence gone at a later assessment of the same outcome is an assessment failure, not the agent's.**
Alternatives: store everything; store nothing inline; trust the intake hash without comparing. Why: data residency (NFR-2) and store size; the hash is the evidence identity, and the content stays where it was produced. Re-hashing guarantees that the bytes judged are the bytes hashed. A source's retention policy (90 days for GitHub artifacts by default) must not reject an agent months later. Cost: a verifier can confirm which bytes were judged, not read them, unless the auditor has access to the source; once immutable evidence expires, its outcome can no longer be re-assessed.

**TD-36 Mutable evidence sources: a source declaration says whether the record behind it can change after submission (`mutable`, default true for `https`, false for `file`, `git` and `gh-artifact`); intake extracts items from mutable sources at once and stores the extracted JSON as a bounded snapshot in the manifest (`null` with the error if extraction fails, which the criteria then fail as malformed); every assessment and re-assessment of the outcome, Gate 1 and the judge alike, evaluates the snapshot; a later hash mismatch on a mutable source is recorded as `source_drift` and never fails, and a failed drift fetch records `unknown`; `outcome submit --assess` fetches once for callers that want no gap at all.**
Alternatives: re-hash everything and fail on any mismatch (the v0.4 design, under which a CRM case touched by anyone between `submit` and `assess` rejected the agent with `integrity`, and a re-assessment weeks later reported the drift as "the newer bar would have rejected this"); store raw bytes for every item; forbid separate submit and assess steps. Why: the hash-at-intake rule exists to catch tampering, and a live system of record moving on is not tampering; S2's evidence is exactly such records, and the worker's own job changes them. A snapshot of the extracted JSON is small, is what the assertions actually read, and makes re-assessment reproducible, which raw re-fetching of a live record never was. Cost: evidence content from mutable declared sources enters the store, bounded by `evidence.max_snapshot_bytes` and chosen by the owner through the declaration; it is personal data in S2, so snapshots are the first content the `sealed` section covers (TD-35).

**TD-41 Retained provenance: `provenance: retained` requires exported spans (OTLP JSON) from the DoD's declared `provenance` source; intake always stores them after redaction, bounded by `provenance.max_bytes`, and records their hash, size and span count; Gate 0 fails a trace id without spans or spans that are not OTLP JSON; the stored spans are linked from the assessment record, exported in the bundle and hash-checked by the verifier, and are not interpreted or shown to the judge.**
Alternatives: keep provenance a link only (the v0.6 design); hash the spans at intake and store only the hash; interpret the trace and allow criteria over it. Why: in medical, finance and legal workflows the question after an incident is how the output was reached, often long after a trace backend's retention or a CI artifact's 90-day expiry has removed the trace. A hash alone proves only that the trace once existed. Storing the spans makes the bundle answer the question offline, which is what Level 2 explainability promises. Criteria over the trace are a separate choice and are left out of R1, so Assay still makes no claim about what the trace means. Cost: traces are larger than snapshots and carry prompts and tool inputs, so the cap is separate and higher, the owner opts in per task, and the spans are sealed content as soon as `sealed` exists (TD-35).

**TD-35 Event payloads reserve an optional `sealed` section, encrypted with a per-task data key and covered by the chain and signatures as ciphertext, so personal data can be erased by destroying the key without breaking the chain or any signature; reserved in R1 (synthetic data), implemented before any deployment holds real personal data.**
Alternatives: redact at intake only (judge rationales and observed values still land in the chain); rewrite the chain on erasure (breaks every verification); hold no personal data (S2's judge must read customer messages). Why: the event format is the contract. Adding the section after real events exist would need an upcaster for every payload type, while reserving it now costs one nullable field. Cost: once implemented, auditors need the data key to read sealed fields, though not to verify them; losing a data key erases data unintentionally, so data keys need their own backup.

### Surfaces

**TD-20 MCP: one tool per operation; the server starts with a role that filters the tool list and an actor id, both recorded on every event; stdio recommended; streamable HTTP bound to localhost with a bearer token per role.**
Alternatives: a single `assay` tool with an `operation` field; no roles; unauthenticated HTTP. Why: separate tools expose their schemas to the client and let a `worker` server offer only intake; a mega-tool hides both. An unauthenticated HTTP port would expose owner tools to every local process. Cost: role is the host's declaration, not a cryptographic identity, and it is a real boundary only in the Separated tier; documented as such.

**TD-21 Hermes adapter is a separate distribution bound to the review transition; exact hook points decided against the Hermes source at R2 start.**
Alternatives: fork Hermes; a Hermes plugin that imports Assay internals. Why: the core must not know Hermes (NFR-3) and Hermes internals change; a thin adapter is replaceable. Cost: adapter lag when Hermes changes.

**TD-22 GitHub Action is a container action wrapping the CLI in ephemeral mode; task-type template and config from the base branch, task id `<owner>/<repo>#<number>`, worker identity from a label, trailer or input; the workflow pinned by a repository-ruleset required workflow; the gate runs the evidence-producing steps itself (TD-39); workflow ref and sha recorded in the chain segment; signing key from a CI secret; verdict as a check run and an artifact that a persistent host imports for the scorecard (TD-37, TD-40).**
Alternatives: a JavaScript action reimplementing the pipeline; reading the task file from the pull request head; an ordinary `pull_request` job (the v0.4 design, which protected the DoD but not the workflow that reads it: GitHub takes a `pull_request` workflow file from the pull request's merge commit, so the change under review could edit the gate itself); gathering evidence from the repository's own CI workflows (the v0.5 design, which protected the gate but not the test report it judged); forwarding verdicts to a persistent host over HTTP (no HTTP surface exists before Later). Why: one engine, one behaviour; the CLI already gates in CI. A pull request must not be able to lower its own bar, replace the gate or write its own evidence, and a throwaway runner cannot keep a scorecard or a workspace key. Cost: container start-up time per run and the test suite's run time inside the gate; required workflows need organisation-level rulesets (free for public repositories, a paid plan for private ones), with `workflow_run` as the fallback; CI artifacts and check runs expire after 90 days by default; scoring needs a persistent host that imports.

**TD-34 Workspace modes: `persistent` holds scorecards and escalations; `ephemeral` is a CI gate that reads task-type templates and config from the base branch, runs under a ruleset-pinned workflow, produces its own evidence, refuses DoDs with `human` or `binding` criteria, signs with a CI-secret key, uploads its verdict and chain segment, and writes no scorecard facts; S1 in R1 pairs an ephemeral gate with a persistent host that imports its verdicts (TD-37) where one exists.**
Alternatives: a fresh `.assay/` per CI run treated as persistent (no history, unverifiable per-run keys, and the pull request controls its own bar); a hosted store for CI (contradicts local-first in R1); allowing human criteria in CI (the v0.5 design, under which such a DoD escalated on every run and the check could never pass). Why: a CI gate proves blocking; scoring and human decisions need state that outlives the runner, and a gate that cannot open is worse than a refusal at registration. Cost: without a persistent host, S1 in R1 proves blocking only, and the scorecard proof rests on S2 and S3; a human decision in a CI gate waits for a Later design that routes it through a persistent host and back.

**TD-39 Evidence producers in a CI gate: evidence a DoD declares `computed` or `observed` must be produced by a ruleset-pinned workflow, the gate's own run by default; the `gh-artifact` resolver records each artifact's producing run (id, `workflow_ref`, `workflow_sha`, ruleset-sourced or not) on the item and enforces an optional `workflow: <path>@<ref>` pin in the source declaration; in ephemeral mode an artifact from an unpinned `pull_request` workflow is capped at `modeled` and marked `producer_unpinned`.**
Alternatives: trust artifacts from the repository's own CI (the v0.5 design, under which the pull request, having lost the DoD and the gate, could still upload a green test report from a workflow file it controls); require the gate to re-run everything with no pin mechanism (no way to accept evidence from a second protected workflow); fail unpinned artifacts outright (blocks repositories whose tests cannot run inside the gate, where a worker-grade verdict is still useful if it says so). Why: the declared-source model (TD-08) says the owner decides which systems count as a source of fact; in CI the "system" that produces test results is a workflow file, and a workflow file the change under review can edit is the worker's file. Recording the producer makes the record honest; the cap keeps a forged report from satisfying a `computed` criterion; running the tests inside the gate is the smallest setup that makes the producer the protected ref. Cost: the gate's wall-clock time includes the test suite; a `workflow:` pin and the producer fields are more to learn; repositories that keep tests outside the gate get verdicts whose evidence is marked worker-grade.

**TD-37 Verdict import and trusted keys: `assay verdict import` appends a verdict issued elsewhere as a `verdict.imported` event after verifying its signature against `identity.trusted_keys` (and its chain position against the segment, when one is given), idempotent on `verdict_id` and exclusive with a local record verdict for the same outcome; it becomes the outcome's record verdict and its scorecard facts are built from its `subject` (TD-40) with `origin: imported` on the event and the projection; `assay verify --trusted-keys` lets an auditor pin the public keys a bundle may be signed with; without either, `verify` states that keys were trusted from the bundle only.**
Alternatives: forward verdicts to a persistent host over HTTP (no HTTP surface before Later, so the v0.4 "sends the verdict" had no transport); have the persistent host always re-assess (two verdicts under two keys for one outcome, and the gate's decision is never the one scored); trust any key in a chain (self-certifying, so a rebuilt chain or a fresh CI segment verifies against itself); put `origin` inside the verdict (the v0.5 design; the importer cannot add a field to a document the exporter signed). Why: a signed verdict is already designed to travel verbatim (§7.8), so importing it is the natural transport, and import is the only R1–R3 path from a CI gate to a scorecard. Pinning keys is the one cheap mechanism that turns "internally consistent" into "written by the deployment I trust". Cost: a trusted-keys file to maintain and rotate alongside `assay key rotate`; an imported verdict's assessment was run under the exporter's configuration, which its record states.

**TD-40 Verdict subject: every verdict carries, inside the signed document, a `subject` block with `task_type`, `work_type`, `worker` (agent id, model, provider), `attempt`, `actuals`, `budget` and, in ephemeral mode, `repository` and `template_ref`; ephemeral task ids are `<owner>/<repo>#<number>`. An importer never changes that signed attempt; when the exporter could not count persistent history, the importer derives a separate effective attempt from record verdicts it already holds and stores it only in its local scorecard fact and import report (TD-42).**
Alternatives: look the subject up in the importing store (the v0.5 design; an importing host has no `task.registered` or `outcome.submitted` event for a task assessed elsewhere, so it could build no scorecard fact and could not even key one); send the exporter's chain segment with every verdict and replay it (heavier, and still leaves the verdict unexplainable on its own); namespace task ids at import time (hides the collision instead of preventing it). Why: FR-E1 says every record verdict updates a scorecard, FR-D3 says a verdict cites what it judged, and principle 5 says a verdict is explainable from its record alone; a verdict that does not say which agent did what kind of work at which attempt meets none of them once it leaves the workspace that issued it. Cost: a larger signed document and one more block to hold stable through `v0.x`; worker identity in CI has to come from somewhere the Action can read (TD-22).

**TD-38 Deadline defaults and sweeps: a command that opens the store as a `human` or `orchestrator` actor with the signing key available sweeps expired escalations and overdue readbacks first, reads included; `worker` actors, actor-less invocations, the MCP `worker` role, `export`, `verify` and `backup` read without sweeping; a default applied by a sweep is recorded as `actor: assay`, reason `deadline_default`, with `effective_at` set to the deadline on both the event and the re-issued verdict; rejections so decided are excluded from first-pass acceptance and rework rate by default and reported as their own count; `hold` re-opens as a new escalation that names the expired one.**
Alternatives: sweep only on writes (the v0.4 design, under which an orchestrator polling `verdict show` never saw the default applied); sweep on every store access without exception (the v0.5 design, under which a worker's `verdict show` would sign a verdict in the Co-located tier, fail for want of a key in the Separated tier, and an actor-less read would hit the no-actor write refusal); count a deadline rejection as the agent's (the v0.4 design: 72 hours of human silence lowered the agent's first-pass acceptance); a background daemon (contradicts local-first). Why: the caller that polls is the orchestrator, which may sign; a sweep is a signed write and belongs only to processes that may write; `effective_at` keeps windows, readback timing and the signed verdict telling the same story; and §6.9 already recognised that a rejection nobody decided is not the agent's, for cancelled tasks, so the same rule applies to expired ones. Cost: one more verdict field, one more scorecard count, a read command by an eligible actor may append sweep events, and a worker may see `escalated` until the host's next call.

**TD-23 Binding execution withholding: the outcome is the proposed action; hosts execute only after `accepted`; readback arrives as a `committed` signal matched against the DoD's `readback.evidence` declarations; every signal is checked against the accepted proposal by the `readback` assertion, and a mismatch, an early timestamp, a duplicate signal or a missing readback after `readback.expected_within` is recorded as a leak at once; a `not_executed` signal, or cancelling the task, closes the expectation without a leak; the audit sample adds human review.**
Alternatives: Assay executes the action itself; trust the host; compare proposal and readback only in the audit sample (the v0.3 design: at the 5% default most executed refunds would never be compared); check only the readbacks that arrive (the v0.4 design, under which an action never executed, or executed twice with two matching readbacks, passed silently); treat every missing readback as a leak (the v0.5 design, under which a refund the team lead approved and the customer then withdrew was recorded against the surface). Why: Assay never acts (principle 7); readback is the only evidence that the gate held, and where money or commitments are involved it must be checked every time, including the cases where it does not arrive or arrives twice, while a deliberate decision not to act is a fact the host can state. Cost: hosts must implement two calls (assess, then readback or `not_executed`), which adapters document; every binding DoD must declare readback sources, an assertion and an expectation window, which binding templates carry.

### Operations

**TD-24 Audit sampling: `audit.sample_rate` per task type (canonical top-level task `audit.sample_rate` override), floor of one review per 30-day window per task type, 100% sampling of each agent's first `audit.new_agent_first_n` accepted outcomes per task type (default three), and `audit.flagged_rate` for outcomes with `unmeasured` confidence or suspected injection; selection decided at verdict time with a seeded hash so it is reproducible; disagreements attributed per standard.**
Alternatives: pure random; manual selection only. Why: a floor guarantees signal for rare task types; oversampling targets where the checker is most likely wrong, which includes judge results that could not be measured or may have been steered; seeding keeps the selection auditable. Cost: more human reviews early; the rates are the owner's dial.

**TD-25 Outcome signals count against acceptance precision for 30 days after the verdict by default (`calibration.signal_window`); a signal is withdrawn by a later signal that references it; nothing is deleted.**
Alternatives: unbounded window; editable signals. Why: a bounded window keeps precision comparable across periods; append-only keeps the chain honest. Cost: a late defect past the window is recorded but does not move precision.

**TD-26 Ranking: fixed transparent lexicographic order—agents with `n ≥ min_n` (default 5) first, then first-pass acceptance descending, post-acceptance failure rate ascending, cost ratio ascending, and agent id ascending; low-sample agents listed after under the same internal order; `next` hint policy as in §7.8. Configurable weights produce a displayed composite only and never change ordering.**
Alternatives: a single composite score. Why: a transparent order an operator can explain beats a weighted index nobody trusts; `n` and confidence are always shown. Cost: no single number to sort a large fleet by; configurable weights exist for that.

**TD-29 An assessment that cannot complete because of Assay's own dependencies or configuration issues no verdict: transient faults are retried inside the call (`assessment.max_retries`, default 2), then `assessment.failed` is recorded and the CLI exits 1; `assessment.escalate_after` consecutive failures (default 3) open an escalation. A fault in the outcome's content is a criterion failure; a fault in Assay's dependencies or configuration, including a judge budget that runs out after registration checked the DoD fits it, is an assessment failure.**
Alternatives: fail the criterion (penalises the agent for Assay's outage and corrupts the scorecard); issue an `escalated` verdict (fills the verdict stream with non-decisions and triggers binding-style handling for an infrastructure error); count judge budget exhaustion as the agent's fault (the v0.4 design, under which the v0.4 defaults themselves, two rubric criteria at 2 × 32 000 tokens against a 100 000 budget, rejected the agent for the owner's configuration). Why: the agent is scored on its work, not on Assay's faults, and principle 8 says the checker's failures are measured, not hidden in rejections; the budget is the owner's number, so the owner learns at registration that it does not fit. Cost: callers must treat exit 1 and `assessment.failed` as "try again"; the attribution rule needs a conformance fixture per resolver and provider so the boundary stays sharp.

**TD-30 `task.cancelled` is an intake event from the owner or orchestrator, never the worker and never Assay: it closes open escalations as `cancelled` without applying their default, marks unassessed outcomes `withdrawn`, refuses further intake and assessment for the task, and leaves issued verdicts and the scorecard untouched.**
Alternatives: no cancellation (an abandoned `binding` task on `hold` waits forever; a deadline `reject` marks an agent down for work nobody wanted); deleting the task (breaks the hash chain and the audit trail). Why: the orchestrator owns the task lifecycle and Assay owns the state it holds about the task; closing that state explicitly keeps escalation queues and scorecards honest. Cost: one more event type, a `state` field on Task and Escalation, and a `withdrawn` outcome state.

**TD-27 Observability through an optional `otel` extra and structured JSON logs; no metrics endpoint in R1.**
Alternatives: mandatory OTel; Prometheus. Why: local-first users should not need a collector; those who have one get spans. Cost: no out-of-the-box metrics dashboard, which is also a positioning choice (NFR-13).

**TD-28 MIT for Assay; dependencies limited to MIT/BSD/Apache-2.0 licences; `cel-expr-python` and `rfc8785` (both Apache-2.0) are runtime dependencies, not vendored; XML hardening uses the standard library rather than `defusedxml`, whose PSF licence is outside that list.**
Alternatives: vendoring; copyleft dependencies. Why: creators embed Assay inside their own products; permissive-only keeps that frictionless. Cost: Apache-2.0 dependencies carry NOTICE obligations in distributions, handled in packaging; XML safety depends on the runtime's Expat version, which the extractor checks (§7.3).

**TD-42 Owner-resolved low-level conventions (8 Nov 2026).**
The independent LLD review exposed details that must not be left to implementing agents. The owner resolved them as follows: Markdown list items are rubric clauses and any other rubric text is one clause; SSH-signed requests bind the workspace, require a timestamp within ±5 minutes and a one-use ULID nonce whose reuse is rejected; imported verdict bytes are never rewritten and any history-derived effective attempt exists only in the importing store's scorecard fact and import report; event hashes prefix JCS with the raw 32-byte previous digest and key ids hash the raw 32-byte Ed25519 public key; SQLite uses WAL with `synchronous=FULL`; each agent's first configured N accepted outcomes per task type are sampled at 100%; judge independence compares model identity only and records provider identity; TD-26 ordering is fixed and weights are display-only; adapters are separate public-API packages, not core plugins; `when` follows the two-stage dependency micro-order in §6.2; and ephemeral DoD authorship is the exact base-history author email with no fallback. These are resolved decisions, not acceptance of any LLD packet.

**TD-43 Evidence-state and contract closure (8 Nov 2026).**
The owner fixes the only pre-acceptance evidence-state order as `modeled < predicted < recommended < computed < observed`; `committed` belongs exclusively to readback declarations and is incomparable in that order. The second LLD review also closes representational inconsistencies without changing product scope: current R1 Git object ids are 40 lower-case hex; guarded CEL dependencies use direct evidence roots and an explicit two-stage closure; first-fetch content faults have exact persisted failed-item forms while snapshot/provenance oversize remains intake refusal; readback leak events feed metrics directly without synthetic signal kinds; and incremental bundles carry all referenced evidence manifests. These are resolved design constraints, not acceptance of any LLD packet.

**TD-44 Final LLD contract closure (8 Nov 2026).**
Every committed signal records a no-float, hashed `ReadbackEvidenceManifest` containing exactly the external-reference evidence resolved/extracted and checked; projections and full/incremental bundles preserve it for deterministic replay. Each committed signal has at most one mismatch event, selected `early > evaluation_error > assertion_false`, with complete diagnostics. Every expectation transition is closed by an exact atomic `readback.closed` batch; duplicate+mismatch opens two escalations in fixed order, and a mismatch/duplicate closes the expectation as leaked before a missing sweep can select it.

DoD registration persists runner-neutral `assay/cel-artifact-v1` checked-expression protobuf bytes, canonical type environments, direct roots, dependency plans and domain-separated artifact/aggregate digests. The built-in `cel-expr-python` runner and any third-party `CheckRunner` consume/produce that interface. Before enabling writes, startup validates artifacts for every open task's current DoD, every submitted/unassessed outcome's submission DoD, and every non-cancelled readback expectation's DoD; terminal readback expectations remain included because later duplicate signal facts are valid. Execution validates every explicitly targeted artifact. Corruption or incompatibility fails closed; an internal backend recompile is explicit and must reproduce the persisted canonical artifact byte-for-byte or fail closed. The same direct-root activation map serves guards, assertions and readback, and Stage-B context receives a collision-checked merge of Stage-A plus Stage-B extracted evidence.

Task policy input exists only at canonical top-level fields and `dod.readback`; dotted aliases/config maps are rejected. Parsing preserves omission: omitted/empty audit, followup, readback window, budget or provenance supplies no task override, and built-ins apply only after CLI/environment/task/file layers. Audit decimal input normalizes exactly to basis points. These decisions change contract detail, not packet acceptance.

---

## 12. Requirement coverage

| Requirement group | Components (§4) and decisions (§11) |
|---|---|
| A Definition of done | Contract, Intake; TD-04, TD-05, TD-06, TD-07, TD-32, TD-44 |
| B Outcome intake | Intake, Evidence resolution; TD-08, TD-18, TD-19, TD-36, TD-39, TD-41 |
| C Pipeline | Gates 0–3, Pipeline runner, Context; TD-07, TD-10, TD-11, TD-12, TD-29, TD-31, TD-36, TD-44 |
| D Verdict | Verdict; TD-14, TD-16, TD-26, TD-37, TD-40 |
| E Scorecard | Scorecard; TD-26, TD-31, TD-32, TD-37, TD-38, TD-40 |
| F Evidence, integrity, audit | Store, Audit, Signing; TD-09, TD-14, TD-15, TD-16, TD-17, TD-35, TD-37, TD-41, TD-44 |
| G Independence | §7.14, Identity; TD-08, TD-11, TD-13, TD-33, TD-37, TD-39 |
| H Surfaces | §9; TD-02, TD-20, TD-21, TD-22, TD-34, TD-37, TD-39 |
| I Human in the loop | Escalations, Intake (cancellation), Identity; TD-23, TD-30, TD-33, TD-38, TD-44 |
| J Judge | Judge providers; TD-12, TD-36 |
| K Discovery | Verdict follow-ups, Scorecard discovery dimensions; §6.6 |
| L Calibration | Calibration; TD-07, TD-23, TD-24, TD-25, TD-31, TD-32 |
| NFR-1..13 | TD-01, TD-09, TD-11, TD-17, TD-19, TD-27, TD-28, TD-35 |

Open questions from the solution architecture §10 closed here: 1 → TD-04; 2 → TD-07; 3 → TD-11; 4 → TD-15; 5 → §7.6; 6 → §6.6 (`followup ack`); 7 → TD-13; 8 → TD-20; 9 → TD-21 (deferred to R2 note); 10 → TD-19; 11 → TD-05; 12 → TD-24; 13 → TD-25 and §9.5; 14 → TD-23; 15 → TD-08.

---

## 13. Deviations from the solution architecture

Solution architecture v0.16 includes the prior reviews and the requirement-level parts of TD-44. Rows 1–14 retain earlier deviation history. Design v0.12 supplies the exact implementation contracts for portable executable CEL bytes, task-policy presence, Stage-B evidence merge, and terminal readback event batches without changing product scope.

| # | Solution architecture | This document | Why |
|---|---|---|---|
| 1 | FR-H2 lists seven CLI commands | §9.2 lists the full command set, including `task register`, `outcome submit`, `verdict import`, `signal`, `audit`, `followup`, `report`, `calibrate`, `backup`, `rebuild`, `schema`, `key rotate` | Requirements in groups A, B, K, L need a surface in R1 and the CLI is the only one |
| 2 | Escalation deadlines "apply the policy default" | Deadlines are swept lazily on every CLI, library or MCP call that opens the store, reads included, with `effective_at` set to the deadline on the event and the re-issued verdict; no daemon | Local-first, no background process to install; a polling caller must see the default (TD-38) |
| 3 | MCP server "exposes tools for intake, assessment, verdict, scorecard, resolve" | Adds role-filtered tool lists, `assay_report_signal`, `assay_ack_followup`, `assay_list_pending` | Independence (worker gets intake only) and calibration need a path from MCP clients |
| 4 | FR-C1: "the content assessed has the hash recorded at intake"; FR-B2: content "only when configured" | For a source the DoD declares `mutable`, the content assessed is the extracted snapshot taken at intake, and a later hash change is `source_drift`, not a failure (TD-36) | A live system of record changing after submission is not tampering; without this S2 rejects agents for other people's edits |
| 5 | FR-C8: "judge budget exceeded" is a criterion failure | Registration refuses a DoD whose worst-case judge spend does not fit the budget; running out at assessment time is an assessment failure (TD-29) | The budget is the owner's number; the v0.4 defaults alone made two rubric criteria over large evidence fail the agent |
| 6 | FR-J4: suspected instructions to the judge "lower confidence and raise audit sampling" | A suspected injection makes the rubric result `open` by default, `fail` or `record` by policy, and raises audit sampling (TD-12) | A grade produced under a detected steering attempt is not trustworthy in either direction, and the v0.4 default accepted it |
| 7 | FR-E2 first-pass acceptance and rework rate | Rejections decided by an expired escalation's default are excluded from both by default and reported as their own count (TD-38) | 72 hours of human silence is not the agent's failure |
| 8 | FR-I5 readback "a mismatch, or a readback timestamped before the verdict" | Also a duplicate `committed` signal and a readback missing after `readback.expected_within`; the readback's sources are declared in the DoD (TD-23) | An action never executed, or executed twice, must be a leak too |
| 9 | FR-H9 "the definition of done and Assay's configuration come from the base branch" | Also the workflow that runs the gate, pinned by a repository ruleset and recorded in the chain segment; the task id comes from the pull request (TD-22, TD-05); verdicts reach the scorecard by import (TD-37) | GitHub runs a `pull_request` workflow file from the change under review, so protecting the DoD alone does not stop a pull request replacing the gate |
| 10 | FR-H9 evidence "from CI artifacts" | Evidence declared `computed` or `observed` must be produced by a ruleset-pinned workflow, the gate's own run by default; artifacts from an unpinned `pull_request` workflow are capped at `modeled` and marked; a CI gate refuses DoDs with `human` or `binding` criteria (TD-39, TD-34) | A pull request that has lost the DoD and the gate can still write the test report; and a CI gate with a human criterion can never pass |
| 11 | FR-D3 verdict cites "task id, outcome id, definition-of-done version, standard, …" | Also a `subject` block: task type, work type, worker, attempt, actuals, budget, and in CI the repository and template ref (TD-40) | A verdict that leaves its workspace must carry what a scorecard needs and what principle 5 promises |
| 12 | FR-L1 signal kinds | Adds `not_executed` for an accepted binding action the host deliberately did not carry out; it closes the readback expectation without a leak, as does cancelling the task (TD-23) | A withdrawn refund is not a surface leak |
| 13 | FR-C6 re-assessment; FR-A5 context "resolved at assessment time" | A re-assessment reuses the record verdict's context values for bindings the newer version left unchanged, `--context-live` overrides, and the record marks each value (TD-07) | The checker report compares bars, not weather |
| 14 | FR-B3, FR-F5: provenance is a trace id or exported spans; Gate 0 "checks presence" | Adds `provenance: retained`: exported OTLP spans from a declared source are required, stored in the record, exported in the bundle and hash-checked by the verifier, still uninterpreted (TD-41) | A link into a trace backend or an expiring CI artifact does not survive to the audit that needs it |

---

## 14. Delivery

R1 ships the complete engine as library and CLI with S1 (software delivery: an ephemeral CI gate, plus a persistent host where one exists, §9.6), S2 (business operations via a reference host over the library) and S3 (applied science via the CLI) live. R2 adds the Hermes adapter and the MCP server. R3 adds the GitHub Action. The contract (§5, §7.1) ships in R1 as `assay/v0.x`, published but unstable, and freezes as `assay/v1` after R2; from then on later releases may only add fields. SA §8 step 3 is an internal, fully tested checkpoint; no prerelease or early-tester build is distributed before the complete R1 release. R1 users are told that the `v0.x` schema may change before `v1`. Proof criteria per step are in the solution architecture §8 and are not repeated here.

**Build order inside R1.** R1 is built by one person with AI coding agents, so any gap left in this document would be settled differently by whichever agent writes each module. The SA §8 proof criteria are the agents' acceptance tests, and SA §8 step 2 is split so that a thin vertical slice runs end to end first:

1. **Spike** (about an hour): install `cel-expr-python`; prove that it emits and consumes the portable `assay/cel-artifact-v1` checked artifact and direct-root activation, and use a recompiling test runner to prove fail-closed compare-before-execute behavior (TD-04, TD-44).
2. **Vertical slice on one S2 fixture:** `task register` with a standard, declared sources (one `mutable`) and a structured context binding; `outcome submit` with a snapshot; Gates 0 and 1, including `source_drift` on a changed mutable record; a signed verdict with its `subject`, chain position and `effective_at`; the hash chain with key events; `scorecard rank` built from the `subject`; `export` and `verify`, with and without `--trusted-keys`.
3. **Rest of the pipeline:** Gate 2 with the prompt contract, variants, injection handling, truncation and the judge reading the snapshot; Gate 3 with escalations opened in the commit transaction, identity and strict mode; the concurrent-`assess` fixture (§7.9); deadline sweeps on eligible read commands and none on a worker's; readback including event-complete missing, duplicate+mismatch, `not_executed` and cancellation closures; re-assessment over snapshots with reused context; `verdict import` idempotent and exclusive with a local verdict; then S1 and S3 fixtures through the same pipeline, the S1 fixture including a `producer_unpinned` artifact that fails a `computed` criterion. This completes SA §8 step 2 and its proofs.
4. **SA §8 steps 3–5** as written: scorecard and calibration, audit and provenance, live scenarios. Step 4 includes a `provenance: retained` fixture: an outcome with only a trace id fails Gate 0, one with exported spans is accepted, and `verify` checks the stored spans against their hash from the bundle after the source file is deleted. Two proof criteria are added to step 5: the S2 reference host runs the worker as a subprocess with no access to `.assay/`, submits its returned outcome as the worker actor, and its records say `trust_tier: separated`; the S1 CI recipe runs under a ruleset-pinned workflow that produces its own test evidence, and its verdict is imported by a persistent host whose `scorecard rank` then lists the agent.

The container runner, keyring signing, OpenTelemetry spans and calibration sets stay as stubs behind their protocols until late in R1, because no earlier proof depends on them; they are still R1 scope. The `sealed` section is reserved in the schema only (TD-35).

---

## Appendix A — Glossary

| Term | Meaning |
|---|---|
| **Assessor** | The role Assay plays: checks delivered work against a bar fixed before the work, signs off or sends it back, keeps the track record |
| **Definition of done (DoD)** | The versioned, machine-readable criteria an outcome must meet |
| **Standard** | What a DoD is an instance of: its template reference and version plus a hash of the expanded criteria. Scorecards and checker reports group by it |
| **Criterion** | One condition: deterministic (CEL), rubric (judge + threshold) or human; gating or non-gating; may be `binding` |
| **Context binding** | A named value a criterion references, declared as a structured resolver call, resolved at assessment time and recorded in the verdict |
| **Declared source** | Where the DoD says an evidence item may come from, the evidence state that source yields, and whether the record behind it is mutable |
| **Snapshot** | The extracted JSON of an evidence item from a mutable declared source, stored at intake and evaluated by every assessment of that outcome |
| **Source drift** | A mutable source whose current content no longer matches the intake hash; recorded, never a failure |
| **Outcome** | What a worker delivered: artifacts, evidence, worker identity, actuals, optional provenance; `withdrawn` if its task was cancelled before assessment |
| **Artifact** | The thing delivered (pull request, notebook, record, dataset): type, reference, version, producer. Evidence items are the proof about it |
| **Evidence item** | A named, hashed, attributed piece of proof with an evidence state |
| **Evidence state** | Pre-acceptance order `modeled < predicted < recommended < computed < observed`; separate readback-only, incomparable `committed` |
| **Gate** | Pipeline stage: 0 Integrity, 1 Deterministic, 2 Rubric, 3 Human |
| **Verdict** | Signed decision on an outcome: accepted, rejected, escalated; carries its subject (what was judged, by whom, at which attempt), the assessment record and its position in the chain |
| **Record verdict** | The verdict against the DoD version current at submission (re-issued when escalations resolve); the only kind scorecards read. Issued locally or imported from another workspace with `origin: imported` |
| **Deadline default** | The `reject` or `hold` applied when an escalation expires; recorded as a decision by `assay`, effective at the deadline, and not counted as the agent's rejection by default |
| **Trusted keys** | Public keys a relying party pins outside the chain: `identity.trusted_keys` for imported verdicts, `verify --trusted-keys` for auditors |
| **Re-assessment** | A verdict against a newer DoD version, issued on request; feeds checker reports, never the scorecard |
| **Assessment record** | Per-criterion inputs, results, observed values and judge rationale; Level 1 explainability |
| **Provenance** | The worker's own trace of how the output was produced, linked by trace id; Level 2 explainability. Under `retained`, the exported spans are stored in the record and travel in the audit bundle |
| **Escalation** | A request for a human decision with options, deadline and default; closed by resolution, expiry or task cancellation |
| **Assessment failure** | Assay could not complete an assessment through a fault of its own dependencies or the owner's configuration; no verdict, no scorecard effect, re-assessable |
| **Not executed** | A host's signal that an accepted binding action was deliberately not carried out; closes the readback expectation without a leak |
| **Evidence producer** | For a CI artifact, the workflow run that made it: ref, sha and whether it was ruleset-sourced; recorded on the item, pinnable in the declaration |
| **Cancellation** | Withdrawal of a task by its owner or orchestrator; closes open escalations, withdraws unassessed outcomes, no scorecard effect |
| **Binding** | Flag for irreversible or externally binding actions; forces a non-waivable human criterion; verdict gates execution |
| **Readback** | The host's `committed` evidence after executing an accepted binding action, checked against the accepted proposal by the DoD's readback assertion; missing, duplicated or different readbacks are leaks |
| **Trust tier** | How strongly a deployment separates the worker from Assay: Co-located, Separated, or Attested (Later) |
| **Actor identity** | Who performed an operation: asserted by the caller, or signed by a human with an SSH key |
| **Workspace mode** | Persistent (holds scorecards and escalations) or ephemeral (a CI gate that writes no scorecard facts) |
| **Scorecard** | Per agent × task type × work type readings over windows |
| **Work type** | delivery or discovery |
| **spawn_followup** | A proposal on a discovery verdict for the orchestrator to create follow-up work |
| **Outcome signal** | A downstream result reported against a verdict; never alters it |
| **Audit review** | Human review of a sampled accepted outcome; disagreement counts against the checker |
| **Leak / gap** | A downstream defect attributed to a criterion that should have caught it / to no criterion |
| **Audit bundle** | Deterministic export of events, DoD versions, standards, verdicts, keys and chain head; full or incremental |
| **Domain pack** | DoD templates, extractors and resolvers for one domain; data, not core code |
