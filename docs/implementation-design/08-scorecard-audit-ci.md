# LLD-09 — Scorecards, Audit, and Ephemeral CI

> **Status:** Accepted
> **Packet:** LLD-09
> **Required acceptance:** Accepted by Zahid Patel on 2026-11-25 after the independent review recorded below.
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-09 review r1 and r2, grok-4.7-xhigh, 2026-11-16 (r1 findings applied; r2 finding applied after the second review; no third review)
> **Supersedes:** None
> **Change impact reviewed through:** R1-01–R1-63, 2026-11-25

## 1. Control and consumers

Controls: AD §§6.7–6.8, 7.10, 7.12–7.13, 9.2, 9.5–9.6; TD-16, TD-22, TD-24–TD-26, TD-31–TD-32, TD-34, TD-37–TD-40, TD-42–TD-44; SA FR-E1–E9, FR-F3–F5, FR-H4, FR-H9, FR-K4, FR-L1–L5. Consumers: R1-22–R1-23, R1-43, R1-45, R1-47–R1-53, R1-56–R1-61; R2-01, R2-03, R2-05, R2-07–R2-10; R3-01–R3-10.

Its minimal fact/rank/export rules depend on LLD-01–06 and must be accepted before R1-22. Later rubric/human metrics consume LLD-07/08 through LLD-06 integration contracts without changing the minimal contract. This packet owns scorecard facts/readings/rank, signal/audit/calibration projections, bundle/export/import verification, ephemeral engine state, and producer-trust enforcement. R1 owns all engine semantics; R3 is packaging/wiring only.

## 2. Scope and non-goals

In scope: fact derivation, windows/confidence/rank, audit sampling and checker reports, deterministic bundles, verdict import, ephemeral registration/subject/workspace behavior, CI trust.

Non-goals: GitHub Action metadata/check/comment implementation, Hermes/MCP transport, external anchoring, dashboard, or routing.

## 3. Scorecard facts

```python
class ScorecardFact(ScorecardFactV1):
    """Projection/public alias; wire fields are owned by LLD-03 ScorecardFactV1."""
```

Implementations import/re-export LLD-03 `ScorecardFactV1` as `ScorecardFact`; no second fact schema exists.

A `ScorecardFact` is produced only for a persistent record verdict. The local fact event is `scorecard.updated`. Facts derive from the record verdict's signed subject/assessment plus the importing event origin. A reassessment appends neither `scorecard.updated` nor a projection row, and rank omits any fixture whose source class is `reassessment`. Ephemeral mode creates no fact event or row.

Logical outcome identity is the signed `(task_id, outcome_id)`. A current record verdict is the latest non-superseded record verdict for one `(task_id, outcome_id)`, local or imported. The projected fact for a pair is the fact of that pair's latest record verdict; a reissued record verdict replaces the prior fact, and the projection keeps only the current verdict.

Local record verdict: `scorecard.updated` is appended in the same transaction as the local record verdict, and `signed_attempt` and `effective_attempt` both come from the subject attempt. That transaction takes the same task-level exclusion and per-pair key as import (§8), so concurrent record-verdict transactions for one pair serialize.

Task-level exclusion: any persistent transaction that inserts a record verdict for a `task_id`, or counts current record verdicts for that `task_id` while deriving `effective_attempt`, excludes other such transactions for that `task_id` until it commits. The per-pair key still decides which writer wins for one outcome.

Imported record verdict: a present subject attempt is copied to both `signed_attempt` and `effective_attempt`. A null subject attempt means the exporter could not count; `signed_attempt` stays null and `effective_attempt = 1 + count(current record verdicts for the same task_id, local and imported, excluding the verdict being imported)`, counted inside the import transaction while it holds the task-level exclusion. Null-attempt imports for different outcomes of one task therefore derive `effective_attempt` values that increase in commit order. That derived value is stored only in the local scorecard fact and `ImportVerdictResult`; imports never alter `signed_attempt` or the verdict bytes.

## 4. Windows and readings

`RankQuery` requires task type/work type and exactly zero or one of `last`/`days`; default is all history. Count window takes each agent's latest N facts ordered `(effective_at,event_seq)`. Time window includes `effective_at >= query_now - days`. Optional standard matches standard hash, not display ref.

Rates use exact integer counts and return basis points with round-half-up. Wilson 95% half-width:

```text
z = 1.96 represented as Decimal("1.96")
center/half-width use Decimal precision 28
confidence_bp = round_half_up(half_width * 10000)
```

No floats enter returned/signed models. For `n=0`, rate/confidence are null.

For cost/latency ratio readings, compute the Decimal mean of per-fact ratios. With `n>=2`, `confidence_half_width = 1.96 * sample_standard_deviation / sqrt(n)` at precision 28, serialized as `DecimalText`; with `n<2` it is null (`n=1` is unmeasured, `n=0` also has null value).

Rubric-mean confidence uses Decimal score fractions `x_i=score_bp/10000`. For `n=1`, `statistical_half_width=1`; for `n>=2`, calculate sample standard deviation `s = sqrt(sum((x_i-mean)^2)/(n-1))` and `statistical_half_width=min(1, 1.96*s/sqrt(n))` at Decimal precision 28. Widen it by judge disagreement: `widened_half_width = min(1, statistical_half_width + disagreement_penalty)`, where `disagreement_penalty` is the mean of `(10000-confidence_bp)/10000` across measured rubric results and each unmeasured result contributes `1`. For `n=0` every field is null. Returned components and final width are independently round-half-up basis points; the displayed interval is `mean ± final width`, clamped to 0..10000.

Delivery:

- first-pass acceptance: accepted `effective_attempt == 1` / eligible first attempts;
- human-needed share: accepted with human / accepted;
- rework: tasks with an agent rejection before acceptance / eligible tasks;
- mean rubric score: mean all rubric criterion aggregate scores;
- cost/latency ratio: mean per-fact actual/budget where both present, DecimalText;
- deadline-default count excluded from first-pass/rework unless config enables;
- post-acceptance failure: accepted facts with active negative signal or audit disagreement inside signal window / accepted facts.

Discovery: protocol adherence `sum(passed)/sum(total)`, mean analysis rubric score; followup yield remains Later and is null with reason.

## 5. Ranking

The public entry point is `assay.scorecard.rank(query: RankQuery) -> RankResult`. The R1 CLI `assay rank` command prints the same JSON that the API result serializes to (JCS plus one LF). Each entry carries `agent_id` and `n`, where `n` is the count of projected record facts for that agent that match the query's task type, work type, and optional standard hash.

R1-22 slice:

- the window is all history; a query that sets `last` or `days` is a usage error until the full rank task;
- every confidence field is null;
- it does not split eligible from low-sample and returns every agent with at least one projected record fact, with its `n`;
- entries order by `agent_id` ascending (UTF-8 bytes), the final tie breaker of the full order.

The remaining rules in Sections 4 and 5, including components, Wilson confidence, and weights, belong to the later full rank task and extend this result without renaming `agent_id` or `n`.

Full rank contract: `rank.min_n` defaults to 5. Eligible (`n>=min_n`) precede low-sample. Default order:

1. first-pass acceptance descending;
2. post-acceptance failure ascending;
3. cost ratio ascending, null last;
4. agent id ascending.

Low-sample agents use the same order but remain after all eligible and are marked. Configurable weights may produce an additional composite display value but do not replace this architecture order unless a future accepted packet changes TD-26. Rank output includes every component, n, confidence, window, and standard.

The display-only composite uses exact Decimal arithmetic. Convert available rate/score components to `0..10000` basis points: first-pass, rubric/analysis-quality and protocol-adherence use their value; post-acceptance uses `10000-rate`; cost and latency ratio `r` use `round_half_up(10000 / (1 + r))`. Delivery includes first-pass, post-acceptance, rubric, cost and latency; discovery includes protocol-adherence, analysis-quality under the rubric weight, and post-acceptance. Exclude a null component and its weight, then compute `round_half_up(sum(weight*component)/sum(included weights))`. Return null when no component is available. The composite is calculated after the fixed sort and is never read by the comparator or tie breaker; `rank_golden.json` varies every weight while requiring unchanged order.

## 6. Signals, audits, calibration

Signals are append-only; a withdrawal references one active signal and excludes it from metrics. Negative signal kinds are `reopened`, `rolled_back`, `complaint`, and `defect`; `confirmed_good`, `committed`, and `not_executed` are non-negative. Readback leaks are not synthetic `OutcomeSignal` kinds: `readback.mismatch`, `readback.duplicate`, and `readback.missing` events independently contribute negative surface outcomes to post-acceptance-failure and checker metrics.

Audit selection at accepted verdict commit:

```text
seed_hex = sha256(UTF8(verdict_id) || UTF8(standard.hash) || UTF8("audit-v1")).hexdigest()
u64 = int(seed_hex[:16], 16)
effective_rate = 10000 when accepted_count_before < audit.new_agent_first_n,
  otherwise max(task sample rate, flagged rate when injection/unmeasured)
selected when u64 < effective_rate * 2^64 // 10000 or the task-type window floor is unmet
```

Concatenation has no delimiter ambiguity because the first two values have fixed encodings (canonical ULID and 64-hex digest). `accepted_count_before` counts earlier accepted record facts for the same `(agent_id, task_type)` across standards and work types, ordered by fact event sequence. `effective_rate` is basis points, and the threshold `effective_rate * 2^64 // 10000` is computed with arbitrary-precision integers; no float is created. At `effective_rate = 10000` the threshold is `2^64`, so every u64 is selected. Floor is `audit.floor_per_window` accepted review requests per task type in a UTC epoch-aligned bucket whose index is `floor(unix_seconds / (window_days*86400))`; selection and the floor count run inside the verdict transaction. New-agent first N outcomes are sampled at 100%. One `audit.requested` per verdict; `AuditSelection.seed_prefix` is `seed_hex[:16]`. Selection reason precedence is `new_agent_first_n`, `flagged`, `window_floor`, then `base_rate`.

Review requires human actor, agree/disagree, reason, and exactly criterion id or gap for disagreement. It never alters verdict/fact. Checker reports group by task type+standard: precision, audit disagreement, rubric-human calibration agreement, leaks/gaps/evaluation errors/injection, and record-vs-reassessment comparison. Layer mix counts deterministic/rubric/human and non-gating from recorded standard bodies.

## 7. Deterministic bundles

Tar format is POSIX ustar, uncompressed by default:

```text
manifest.json
events.jsonl
dod_versions/<task-safe>/<version>.json
standards/<hash>.json
evidence_manifests/<task-safe>/<outcome-safe>.json
readback_manifests/<verdict_id>/<signal_id>.json
verdicts/<verdict_id>.json
provenance/<task-safe>/<outcome-safe>.json      # retained only
keys.json
head.json
prev_head.json                                  # incremental only
```

Path components:

- `<task-safe>` and `<outcome-safe>` are lowercase RFC 4648 base32, unpadded, of SHA-256 over the UTF-8 bytes of `task_id` and `outcome_id` (52 characters). Every unbounded caller id is hashed this way; a caller id never becomes a path component.
- `<verdict_id>` and `<signal_id>` are canonical ULIDs and stay as path components; a non-canonical value is rejected at export and at verification.
- `<version>` is the DoD version in decimal, with no sign or leading zero.
- `<hash>` is the standard hash as lowercase SHA-256 hex and stays as a path component.

`manifest.json` is JCS plus exactly one trailing LF with these fields:

- `schema`: `assay.bundle.manifest/1`;
- `assay_version`;
- `range`: `{start_seq, end_seq}`;
- `entries`: one `{path, size, sha256}` per other bundle file, sorted by UTF-8 path bytes; `size` and `sha256` (lowercase hex) cover the file bytes including the trailing LF;
- `trust_tier`;
- `head`: equal to the `head.json` value;
- `previous_head`: equal to the `prev_head.json` value, or null for a full export;
- `id_map`: one `{safe, id}` per hashed component that appears in any entry path, sorted by UTF-8 `safe` bytes, without duplicates.

Every JSON file is JCS plus one LF. `events.jsonl` is one JCS value per line in seq order, and every line, including the final one, ends with LF. `keys.json` is the public key timeline through `head` and holds no secret material. `head.json` is the chain head at `end_seq`; `prev_head.json` is the chain head at seq `since`. A full export has `previous_head` null, no `prev_head.json`, and the contiguous chain from genesis through `head`. An incremental export has `range.start_seq = since + 1`.

Tar entries sort by UTF-8 path bytes. Each is a regular file (typeflag `0`) with magic `ustar`, version `00`, empty linkname, mode 0644, zero mtime/uid/gid/devmajor/devminor, and empty uname/gname. The prefix field is empty for every path of at most 100 bytes. A longer path is split at the last `/` that leaves at most 100 bytes in name and at most 155 bytes in prefix. `evidence_manifests/` and `provenance/` paths are 129 and 121 bytes with 52-character safe ids, so they always split. A path that cannot split is rejected. Empty entry classes are omitted, and no directory entries are written.

Each evidence-manifest entry is the exact normalized manifest stored in `outcome.submitted@1`: task/outcome ids, submission DoD version, evidence reference/hash/size/producer/produced-at source/state/source match/mutable flag/snapshot or extract error, provenance metadata, actuals and `manifest_hash`; it contains no omitted raw immutable content. Build all content in a temporary directory, fsync, then atomically replace destination. Identical store/head yields byte-identical tar.

Each readback-manifest entry is the exact `ReadbackEvidenceManifest` carried by its committed `signal.recorded@1`, including committed items, hashes, producer/timestamps, extracted values and safe failures. It contains no raw source bytes. Full export includes every such manifest. Its path ids must match the manifest and event, its `manifest_hash` is recomputed over JCS excluding that field, and every readback mismatch diagnostic must name the same hash.

Incremental export contains events after `since`, required referenced DoDs/standards/verdicts/keys/provenance, and `prev_head` for seq `since`. Referenced DoDs include complete portable CEL artifact bytes/type environments/digests; no source-only substitute is permitted. It also contains every evidence manifest referenced by any exported `outcome.submitted` event and by every exported verdict, even when the corresponding submission event is at or before `since`, plus every readback manifest referenced by an exported committed signal or readback event even when `signal.recorded` is at or before `since`. A verdict resolves its outcome manifest by signed `(task_id,outcome_id)` and every `EvidenceUse.sha256` in its criterion records must match that manifest. Verification fails with `missing_evidence_manifest` or `missing_readback_manifest` if a required entry is absent, verifies each JCS hash against its source event, verifies verdict evidence uses, validates every artifact's canonical checked-expression bytes/profile/descriptor/type-environment/domain-separated digest and DoD aggregate digest without executing or recompiling CEL, and verifies mismatch diagnostics/artifact digest plus exact readback leak/closure sequence motifs. Verification requires the preceding head/bundle and exact continuity.

## 8. Offline verification and import

```python
# assay.audit
def verify(
    bundle: Path,
    trusted_keys: TrustedKeySet | None = None,
    preceding: Path | None = None,
) -> VerifyReport: ...
```

Importing `assay.audit` has no side effects. Calling `verify` opens only `bundle`, `preceding` when it is needed, and the supplied `trusted_keys` pins. It opens no workspace, store, configuration, or network connection.

Usage errors raise and return no report: `trusted_keys` that does not validate as `TrustedKeySet`, including any public-key material that is not Base64UrlNoPad, and a `bundle` or needed `preceding` path that cannot be opened or read. Every readable bundle returns exactly one `VerifyReport`.

Verification order: safe tar/path/duplicate/size checks → manifest entry sizes/SHA-256/ordering/`id_map` → outcome/readback manifest hashes and event linkage → event chain → key timeline → verdict signatures/positions → portable CEL artifact bytes/type environments/digests and DoD compilation/standard hashes → readback closure motifs → retained provenance hashes → trust anchoring against pinned keys. The public result is exactly LLD-02 `VerifyReport`: its nested `chain`, `key_timeline`, ordered `signatures`, and optional `trusted_keys` are the LLD-03 models/invariants, while this packet supplies bundle-level integrity errors and trust-source anchoring.

Chain and key timeline: rebuild both from `events.jsonl`. If `keys.json`, `head.json`, or the manifest `head`/`previous_head` disagrees with the rebuilt values, integrity fails.

- A full bundle has `previous_head` null and starts at genesis. It needs no predecessor and does not consult `preceding`.
- An incremental bundle requires `preceding`. Its tar and manifest integrity are checked, and its `head.json` is the predecessor head. This bundle's `prev_head.json` and manifest `previous_head` must equal that head exactly, and the first exported event must link to it. The rebuilt key timeline is seeded from the preceding `keys.json`.
- An incremental bundle without `preceding` fails continuity, and the report names the missing predecessor in its limitations.

Signatures are checked in chain order. A key's public bytes come from `trusted_keys` when it is supplied, otherwise from the chain-derived timeline. The verdict's chain position must fall inside that key's active interval: from the activation seq inclusive to the retirement seq exclusive, or open-ended. A later retirement keeps earlier positions valid. With pins, a signature fails authenticity when its key id is absent from the pins or the pinned bytes differ from the chain-derived bytes for that key id.

Optional entry classes that the slice does not reference are skipped and listed in limitations. The report always contains `chain`, `key_timeline`, and chain-ordered `signatures`, even when a nested check fails. A stage blocked by an earlier failure reports failure and names the blocking stage. `trusted_keys` is present exactly when the caller pinned keys.

Success requires all of the following:

- tar and manifest integrity;
- chain continuity;
- every signature valid inside its key interval;
- DoD and standard hashes;
- the Section 7 checks for each optional entry class the slice references.

Readback motif verification applies the LLD-03/08 reason-specific companions: closure exactly on state change, `committed|not_executed → leaked` on a later duplicate, no closure on already-leaked fact-only paths, and no missing event after leaked. Report separately: integrity, authenticity, continuity, trust source, trust tier, and limitations.

Import uses LLD-02's sole `ImportVerdictRequest` and `ImportVerdictResult` definitions. `chain_segment` is the public `FileReference` string; the service resolves it to `Path` only after model validation. This packet does not redefine either model.

Import runs in one persistent-mode transaction, in this order:

1. Validate `identity.trusted_keys` as `TrustedKeySet`. A missing set, a key that is not Base64UrlNoPad, an unknown key id, or a public-key mismatch is a usage error and appends nothing.
2. Verify the signature over the input octets.
3. When `chain_segment` is present, run `assay.audit.verify(segment, trusted_keys=identity.trusted_keys)`. The report must succeed, the verdict at the stated chain position must be the same input octets, and its key must be active at that position. Any failure is a usage error and appends nothing.
4. If the same verdict id with the same raw bytes is already stored, return the stored `ImportVerdictResult` with its stored `effective_attempt`.
5. If the same verdict id is stored with different bytes, fail with a usage error.
6. If another current record verdict exists for the signed `(task_id, outcome_id)`, fail with a usage error and append nothing.
7. Otherwise derive `effective_attempt` (§3), append `verdict.imported` with the input octets unchanged, update the imported-subject projection, and append `scorecard.updated`.

The verdict is never rewritten or re-signed. Imported verdicts need no local task/outcome projection row; the event-derived imported-subject projection keys exclusivity by the signed `(task_id,outcome_id)`.

The local record-verdict commit (§3) takes the same per-pair key. Concurrent local and import transactions for one pair that each find no current record verdict serialize, so exactly one record verdict and one `scorecard.updated` commit. The later transaction sees the committed verdict: an identical import returns the stored result, and any other transaction fails as a conflict and appends nothing.

Every local record-verdict or import transaction that will insert a record verdict or derive `effective_attempt` also takes the task-level exclusion (§3) for the signed `task_id`, acquires it before the per-pair key, and holds both until commit. Concurrent transactions for different outcomes of one task therefore serialize, and the later one counts the earlier one's committed record verdict. The per-pair key still decides which writer wins for one outcome.

## 9. Ephemeral engine

Ephemeral initialization requires:

- `workspace.mode=ephemeral`;
- `dod.trusted_ref`;
- `signing.backend=ci-secret`;
- workflow/run/repository/base metadata;
- no human/binding criteria at registration.

First event after genesis key creation is `workspace.opened@1` carrying repository, workflow ref, workflow `GitObjectId`, run id/attempt, base ref, base `GitObjectId`, event name, and declared trust tier. Task id is `<owner>/<repo>#<number>`. Template/config bytes are loaded through trusted-ref provider, never working-tree paths. Resolve the DoD author without a shell using `git log -1 --format=%ae <base_commit> -- <template_path>` in the trusted base repository, where `<base_commit>` has already validated as `GitObjectId`. Record the exact non-empty author email as asserted identity. Missing base commit/path, empty output, command failure, or shallow/unavailable history is usage error `template_author_unavailable`; there is no fallback to runner, current commit, label, or configured actor.

Verdict subject adds repository and `template_ref={path,commit: GitObjectId}`. Attempt is 1 inside run. Engine runs normal Gates 0–2 and returns accepted/rejected/assessment failure only. No scorecard facts, human escalation, cancellation lifecycle, or persistent counters. Export emits verdict plus complete run chain segment. Direct R1 CLI and R3 Action must produce equivalent registered task, workspace event, evidence trust, subject, decision, and bytes given same inputs.

## 10. Producer trust

LLD-05 supplies GitHub producer metadata. Engine rule:

| Workspace | Producer | Effective state |
|---|---|---|
| persistent | declaration match | declared state |
| ephemeral | ruleset-sourced and workflow pin matches | declared state |
| ephemeral | unpinned PR workflow | cap with LLD-02 comparator at `modeled`, mark producer_unpinned |
| any | workflow pin mismatch | source_mismatch; not fetched/used |

Action inputs cannot override producer, state, ruleset source, workflow SHA, base commit, author, or template ref. R3 runs declared commands/uploads artifacts and passes refs only. No R3 code duplicates this table.

The cap is `modeled` when `compare_evidence_state(declared, "modeled") > 0`, otherwise the declared state. The normative order is `modeled < predicted < recommended < computed < observed`; `committed` is readback-only and cannot enter producer-trust comparison.

## 11. Security and observability

Bundle extractor rejects absolute/traversal/symlink/hardlink/device entries and total/entry limits. Trusted keys are external input and never inferred for import. CI secret is never exported. Check/comment text derives from bounded criterion safe fields and escapes Markdown.

Logs: fact/rank window counts, audit selection seed prefix/rate/reason, export range/head/path/count, verify stage/result/trust source, import key/id/conflict, ephemeral repository/workflow SHA/run, producer trust. No key secret/evidence/context/rationale.

## 12. Tests and sequence

Fixtures: `scorecard_fixed_history.jsonl`, `wilson_vectors.json`, `rank_golden.json`, `audit_sampling_golden.json`, `checker_report_golden.json`, `bundle_full.tar`, `bundle_incremental.tar`, `bundle_incremental_missing_prior_manifest.tar`, `bundle_incremental_missing_in_range_manifest.tar`, `bundle_incremental_missing_readback_manifest.tar`, `bundle_readback_manifest_tampered.tar`, `import_cases/`, `ephemeral_ci_cases/`, `producer_trust_matrix.json`.

Tests: fact local/import equivalence; signed/effective imported attempts, including null subject attempt counted over current local and imported record verdicts for the task excluding the imported one; imported verdict with no local task/outcome; reassessment exclusion, including no `scorecard.updated`/projection row and rank omitting reassessment-source fixtures; R1-22 `assay.scorecard.rank` and `assay rank` emit identical JSON with `agent_id`/`n` for every projected agent, all-history window, and null confidence; windows/ties/nulls/deadline defaults; rubric-confidence disagreement widening; fixed rank unaffected by weight changes; signal withdrawal; seeded audit/floor and 100% first-N accepted outcomes, including `effective_rate = 10000` selecting `u64 = 2^64-1`; review immutability; byte-identical export including outcome/readback manifests and portable CEL artifacts; manifest fields/`id_map`/LF-inclusive sizes and ustar header fields, including prefix split for paths over 100 bytes and rejection of non-canonical ULID components; incremental export includes referenced DoDs/manifests before and inside its event range; verification rejects missing/altered artifacts, source-only compilation records, outcome/readback manifests and committed extracted data; mismatch replay reconstructs exact CEL binding/artifact digest; malformed readback closure sequence fails; tamper/truncate/discontinuity/path attacks; pinned/bundle-only verification; chain position inside the key's active interval, with a verdict before a later retirement staying valid and one at or after retirement failing; malformed trusted key and non-Base64UrlNoPad public key as usage errors in both verify and import; nested-report invariant (`chain`, `key_timeline`, and chain-ordered `signatures` present on every nested failure, `trusted_keys` present exactly when pinned); importable verifier opens only the bundle, preceding, and pins with no workspace, store, or network; import transaction order appending nothing on trusted-key, signature, segment, or conflict failure; import races, including local-versus-import serialization on one pair and two concurrent null-attempt imports for different outcomes of one task committing `effective_attempt` 1 and 2 in commit order; zero ephemeral facts; exact base-history author plus missing/shallow-history refusal; CLI/Action equivalence; unpinned artifact failure; protected metadata cannot be overridden.

Implementation sequence: minimal fact/rank/export/verify → import → full facts/windows/rank → signals/audit/reports → deterministic bundles/provenance → ephemeral engine/producers. R1-22/23 stay thin; R1-43 begins full import; R1-45 completes engine CI behavior before R3.

## 13. Acceptance checklist

- [ ] Fresh-context review reproduces score/rank/audit vectors without floats.
- [ ] Reassessments and ephemeral runs never create facts.
- [ ] Imports are pinned-key verified and exclusive with local records.
- [ ] Bundles are deterministic, safe, and independently verifiable.
- [ ] All ephemeral source/producer trust is R1 engine-owned.
- [ ] R3 contains only packaging/wiring and equivalence tests.
- [ ] Acceptance metadata is completed before R1-22.

## 14. Resolved owner decisions

Imported effective attempt, 100% first-N audit sampling, fixed display-only-weight ranking, and exact no-fallback ephemeral authorship are resolved by AD v0.12 TD-42. Evidence ordering, Git identifiers, and direct readback metrics are resolved by TD-43. Portable CEL artifacts, replayable readback manifests, terminal closure motifs and their incremental closure are resolved by TD-44. They do not constitute packet acceptance.
