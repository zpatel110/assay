# LLD-03 — Events, Signing, and Keys

> **Status:** Accepted
> **Packet:** LLD-03
> **Required acceptance:** Accepted by Zahid Patel on 2026-11-25 after the independent review recorded below.
> **Accepted by:** Zahid Patel
> **Accepted at:** 2026-11-25
> **Independent review reference:** LLD-03 review r1 and r2, claude-opus-5-5-high, 2026-11-15 (r1 findings applied; r2 findings 1-12 applied after the second review). After that review, LLD-04 review r2 added `submission_request_hash` to `OutcomeSubmittedV1`. No new LLD-03 review round.
> **Supersedes:** None
> **Change impact reviewed through:** R1-01–R1-63, 2026-11-25

## 1. Control and consumers

Controls: AD §§5.1, 6.4, 6.8, 7.1, 7.8–7.9, 7.11, 7.14.2, 9.2, 9.6; TD-09, TD-14–TD-16, TD-23, TD-35, TD-37–TD-38, TD-40, TD-42–TD-44; SA FR-D5, FR-F2–F4, NFR-7, NFR-12, NFR-14. Consumers: R1-06, R1-13, R1-14, R1-21, R1-23, R1-27–R1-28, R1-43, R1-45, R1-51, R1-55; R2-01, R2-09; R3-05, R3-07, R3-10.

Depends on LLD-01 public `Signer` and LLD-02 primitives/models. LLD-04 owns transaction/storage behavior; this packet owns event payload registry, exact bytes, signatures, key lifecycle, and cryptographic verification.

The implementation gates are:

| Task | Packet sections required before the task |
|---|---|
| R1-06 | §4 and §4.1 event and payload contracts |
| R1-13 | §5, §6, the file backend in §7, and §9 |
| R1-14 | §8 bootstrap |
| R1-27 | §8 rotation and the LLD-04 §6 upcaster integration named in §§4 and 9 |
| R1-45 | §7 CI-secret backend |
| R1-55 | §7 keyring backend |

The plan's explicit LLD-03 dependency on R1-13 remains an additional gate even though the contract portion must settle before R1-06.

## 2. Scope and non-goals

In scope: event envelope/payload versions, JCS inputs, hash-chain bytes, Ed25519 encoding, signer backends, key create/rotate/retire, and verification.

Non-goals: SQLite DDL, bundle tar layout, SSH human-request verification/state transitions, external anchoring, or sealed encryption. This packet defines the event proof that carries an LLD-08 signed request, but LLD-08 owns the request and its verification. `sealed` is nullable and reserved in R1.

## 3. Ownership

```text
src/assay/events/{models,registry,payloads}.py
src/assay/signing/{canonical,ed25519,keyfile,keyring_backend,ci_secret,rotation,verify}.py
tests/fixtures/crypto/                         # LLD-03-owned bytes, keys, signatures
tests/fixtures/contract/events/                # consume LLD-02-owned closure vectors
```

No signing module imports SQLite. Signers receive bytes only. Key lifecycle services request atomic appends through `StateStore`. LLD-04 §6 owns the one contiguous upcaster chain and its registry. This packet defines stored payload versions and calls that chain's single entry point only after stored bytes have been verified; it does not create a second upcaster. LLD-04 currently names the per-step method `upcast()` and must expose one chain entry point for this call.

## 4. Event envelope and payload registry

```python
class EventActor(BaseModel):
    kind: ActorKind
    id: ActorId
    identity: Literal["asserted","signed"]

class EventDraft(SchemaAliasModel):
    schema_: SchemaId = Field(default="assay/v0.1", alias="schema")
    event_id: Ulid
    type: str
    type_version: int = Field(ge=1)
    at: UtcTimestamp
    effective_at: UtcTimestamp
    actor: EventActor
    payload: JsonValue
    sealed: JsonValue | None = None

class Event(EventDraft):
    seq: int = Field(ge=1)
    prev_hash: Sha256Hex
    hash: Sha256Hex
```

The envelope validates `type` as a strict string before registry lookup. `EventType` remains a closed `Literal` generated from the registry names for producer-side construction, but the stored-envelope parser deliberately accepts an unknown string so it can classify the `(type, type_version)` pair. An unknown type, or an unknown version of a known type, is `unsupported_event_version`; a known pair then validates its payload model, and a payload failure is `event_invalid`. Unknown types must not fail as `event_invalid` before this lookup. `BaseModel` in this packet means LLD-02 `ContractModel`, so every model uses the shared `CONTRACT_CONFIG`: `extra="forbid"`, `frozen=True`, `strict=True`, default validation, name/alias validation, and alias serialization. The `schema_` field/property/alias pattern is the LLD-02 pattern; no model declares a bare `schema` field. `sealed` is serialized as JSON `null` when unused.

Initial payload types and versions:

```text
workspace.opened@1
key.created@1, key.retired@1
standard.recorded@1
task.registered@1, dod.version_recorded@1, task.cancelled@1
outcome.submitted@1, outcome.withdrawn@1
assessment.failed@1
verdict.issued@1, verdict.imported@1, verdict.superseded@1
escalation.opened@1, escalation.resolved@1, escalation.expired@1,
escalation.cancelled@1
scorecard.updated@1
audit.requested@1, audit.reviewed@1
signal.recorded@1
followup.acknowledged@1
readback.mismatch@1, readback.duplicate@1, readback.missing@1,
readback.closed@1
calibration.example_added@1, calibration.run_started@1,
calibration.run_completed@1, calibration.run_failed@1
```

Each payload is registered one-to-one by `(type, type_version)`. Raw readers first validate the envelope with string `type`, then look up the pair. Unknown type/version is retained by raw event readers and rejected by projection rebuild with `unsupported_event_version`; no version is inferred. Chain verification hashes and validates the stored payload version before calling the single LLD-04 §6 upcaster-chain entry point for projection/rebuild use. Upcasting never changes the envelope or the bytes that were hashed.

### 4.1 Exact v1 payload models

Referenced domain models are the exact LLD-02 types and inherit the same contract configuration.

```python
class SignedRequestProof(BaseModel):
    request: SignedHumanRequest
    openssh_signature: str
    signer_fingerprint: Annotated[
        str,
        StringConstraints(pattern=r"^SHA256:[A-Za-z0-9+/]{43}$"),
    ]

class WorkspaceOpenedV1(BaseModel):
    mode: Literal["persistent","ephemeral"]
    trust_tier: Literal["co-located","separated"]
    repository: str | None = None
    workflow_ref: str | None = None
    workflow_sha: GitObjectId | None = None
    run_id: str | None = None
    run_attempt: int | None = Field(default=None, ge=1)
    base_ref: str | None = None
    base_commit: GitObjectId | None = None
    event_name: str | None = None

class KeyCreatedV1(BaseModel):
    key_id: KeyId
    public_key: str
    backend: Literal["file","keyring","ci-secret"]
    created_at: UtcTimestamp

class KeyRetiredV1(BaseModel):
    key_id: KeyId
    replacement_key_id: KeyId
    retired_at: UtcTimestamp

class StandardRecordedV1(BaseModel):
    standard: StandardIdentity
    template_ref: str
    template_version: str
    body: JsonValue
    body_hash: Sha256Hex

class TaskRegisteredV1(BaseModel):
    task: Task
    dod: DefinitionOfDone
    standard_recorded: bool
    signed_request: SignedRequestProof | None = None

class DodVersionRecordedV1(BaseModel):
    task_id: TaskId
    dod: DefinitionOfDone
    previous_version: int = Field(ge=1)
    assigned_to: AgentId | None
    standard_recorded: bool
    signed_request: SignedRequestProof | None = None

class TaskCancelledV1(BaseModel):
    task_id: TaskId
    reason: str
    cancelled_escalation_ids: tuple[Ulid, ...]
    withdrawn_outcome_ids: tuple[OutcomeId, ...]
    closed_readback_verdict_ids: tuple[Ulid, ...]
    signed_request: SignedRequestProof | None = None

class OutcomeSubmittedV1(BaseModel):
    outcome: Outcome
    evidence_manifest: EvidenceManifest
    submission_request_hash: Sha256Hex

class OutcomeWithdrawnV1(BaseModel):
    task_id: TaskId
    outcome_id: OutcomeId
    reason: Literal["task_cancelled"]

class AssessmentFailureCauseV1(BaseModel):
    code: str
    gate: int | None = Field(default=None, ge=0, le=3)
    criterion_id: CriterionId | None = None
    dependency: str | None = None
    retryable: bool
    safe_message: str

class AssessmentFailedV1(BaseModel):
    failure_id: Ulid
    task_id: TaskId
    outcome_id: OutcomeId
    gate: int | None = Field(default=None, ge=0, le=3)
    criterion_id: CriterionId | None = None
    cause: AssessmentFailureCauseV1
    internal_attempts: int = Field(ge=1)
    consecutive_failures: int = Field(ge=1)

class VerdictIssuedV1(BaseModel):
    verdict: Verdict

class VerdictImportedV1(BaseModel):
    verdict: Verdict
    trusted_key_id: KeyId
    trusted_public_key: Base64UrlNoPad
    signed_attempt: int = Field(ge=1)
    effective_attempt: int = Field(ge=1)

class VerdictSupersededV1(BaseModel):
    previous_verdict_id: Ulid
    replacement_verdict_id: Ulid

class EscalationOpenedV1(BaseModel):
    escalation: Escalation

class EscalationResolvedV1(BaseModel):
    escalation_id: Ulid
    resolution: EscalationResolution
    reissued_verdict_id: Ulid | None
    signed_request: SignedRequestProof | None = None

class EscalationExpiredV1(BaseModel):
    escalation_id: Ulid
    deadline: UtcTimestamp
    default: Literal["reject","hold"]
    reissued_verdict_id: Ulid | None = None
    reopened_escalation_id: Ulid | None = None

class EscalationCancelledV1(BaseModel):
    escalation_id: Ulid
    task_id: TaskId
    reason: Literal["task_cancelled"]

class ScorecardFactV1(BaseModel):
    verdict_id: Ulid
    agent_id: AgentId
    task_id: TaskId
    task_type: str
    work_type: Literal["delivery","discovery"]
    standard: StandardIdentity
    signed_attempt: int = Field(ge=1)
    effective_attempt: int = Field(ge=1)
    decision: Literal["accepted","rejected","escalated"]
    effective_at: UtcTimestamp
    origin: Literal["local","imported"]
    deadline_default: bool
    human_required: bool
    actuals: Actuals
    budget: Budget
    rubric_scores: tuple[BasisPoints, ...]
    protocol_passed: int = Field(ge=0)
    protocol_total: int = Field(ge=0)

class ScorecardUpdatedV1(BaseModel):
    fact: ScorecardFactV1
    replaces_verdict_id: Ulid | None = None

class AuditRequestedV1(BaseModel):
    review: AuditReview
    selection: AuditSelection

class AuditReviewedV1(BaseModel):
    review: AuditReview
    signed_request: SignedRequestProof | None = None

class SignalRecordedV1(BaseModel):
    signal: OutcomeSignal
    readback_manifest: ReadbackEvidenceManifest | None = None

class FollowupAcknowledgedV1(BaseModel):
    followup_id: Ulid
    task_id: TaskId

class ReadbackMismatchDiagnosticsV1(BaseModel):
    manifest_hash: Sha256Hex
    artifact_digest: Sha256Hex
    early: bool
    assertion_status: Literal["pass","assertion_false","evaluation_error"]
    assertion_reason: str
    observed: JsonValue | None = None
    expected: JsonValue | None = None
    evidence_failure_codes: tuple[str, ...] = ()

class ReadbackMismatchV1(BaseModel):
    verdict_id: Ulid
    signal_id: Ulid
    reason: Literal["early","evaluation_error","assertion_false"]
    diagnostics: ReadbackMismatchDiagnosticsV1
    escalation_id: Ulid

class ReadbackDuplicateV1(BaseModel):
    verdict_id: Ulid
    signal_id: Ulid
    first_signal_id: Ulid
    escalation_id: Ulid

class ReadbackMissingV1(BaseModel):
    verdict_id: Ulid
    due_at: UtcTimestamp
    escalation_id: Ulid

class ReadbackClosedV1(BaseModel):
    verdict_id: Ulid
    reason: Literal["committed","mismatch","duplicate","not_executed","missing","task_cancelled"]
    signal_id: Ulid | None = None

class CalibrationExampleAddedV1(BaseModel):
    example: CalibrationExample

class CalibrationRunStartedV1(BaseModel):
    run_id: Ulid
    rubric_id: str
    example_ids: tuple[Ulid, ...]
    started_at: UtcTimestamp

class CalibrationRunCompletedV1(BaseModel):
    run_id: Ulid
    report: CalibrationRunReport
    completed_at: UtcTimestamp

class CalibrationRunFailedV1(BaseModel):
    run_id: Ulid
    error: ErrorDetail
    failed_at: UtcTimestamp
```

Registry mapping is one-to-one with the names in §4. Payload nullability and companion order are owned here; LLD-08 §9 alone owns readback expectation transitions.

Signed-request placement is exact:

| `SignedHumanRequest.command` | Primary event carrying `SignedRequestProof` |
|---|---|
| `task.register` | `task.registered`, or `dod.version_recorded` when registering a new DoD version |
| `task.cancel` | `task.cancelled` |
| `resolve` | `escalation.resolved` |
| `audit.review` | `audit.reviewed` |

Payload invariants:

- Tuple identifiers are sorted by UTF-8 bytes unless their order is itself recorded semantics.
- `WorkspaceOpenedV1` has all eight CI metadata fields null in persistent mode and all eight non-null in ephemeral mode; partial CI metadata is invalid.
- `StandardRecordedV1.body` is LLD-02's normalized template content without task identity. `template_ref` and `template_version` are non-null, equal `standard.ref` and `standard.version`, and `body_hash = sha256(b"ASSAY-TEMPLATE-BODY-V1\x00" || JCS(body))`. A hand-written standard with null ref/version does not emit `standard.recorded`.
- Every task/DoD payload verifies `dod.compilation.compilation_digest` and each embedded portable artifact. Replay uses the persisted artifact only; no source or alternate-runner fallback is permitted.
- `DodVersionRecordedV1.assigned_to` is the assignment effective for the new version.
- `OutcomeSubmittedV1` runs LLD-02's complete `Outcome`/`EvidenceManifest` pair validator, then requires `evidence_manifest.manifest_hash == outcome.manifest_hash`.
- `AssessmentFailedV1.gate == cause.gate` and `criterion_id == cause.criterion_id`, including equal nullability.
- `VerdictImportedV1.trusted_public_key` strictly decodes to exactly 32 raw bytes, derives `trusted_key_id`, and the derived id equals both `trusted_key_id` and `verdict.key_id`; `signed_attempt == verdict.subject.attempt`. `effective_attempt` remains local import metadata and does not alter the signed verdict.
- `EscalationOpenedV1.escalation.verdict_id` is null only for `assessment_failed`. It is non-null for `readback_mismatch`, `readback_duplicate`, and `readback_missing`, equals the leak event's `verdict_id`, and binds the same trigger, escalation id, and signal id where applicable. Every criterion/policy verdict escalation also has a verdict id.
- `EscalationResolvedV1.reissued_verdict_id` is null for `assessment_failed` and every readback-triggered escalation. For every other resolved verdict-bearing escalation it is non-null and equals the companion `verdict.issued` id.
- `EscalationExpiredV1.reissued_verdict_id` is non-null exactly when expiry reissues a verdict-bearing escalation, and equals the companion `verdict.issued` id. It is null for assessment-failure/readback escalation expiry. `reopened_escalation_id` is non-null exactly when `default == "hold"` and equals the companion `escalation.opened.escalation_id`; that escalation's `reopens` equals the expired id.
- `SignalRecordedV1.readback_manifest` is required exactly when `signal.kind == "committed"`, its verdict/signal ids match, and its LLD-02 hash recomputes. A withdrawal is a `signal.recorded@1` whose `signal.withdraws` is non-null; `signal.withdrawn@1` does not exist.
- A signed-request proof is present only on the command's primary event in the table above. Every companion has null/no proof. When present, `event.actor.kind == "human"`, `event.actor.id == proof.request.actor.id`, `event.actor.identity == "signed"`, the request actor equals the event actor, and the command matches that primary event. `openssh_signature` is the armor already verified by LLD-08, preserved verbatim; this packet applies no second armor grammar or length ceiling. `signer_fingerprint` strictly decodes and re-encodes the 32-byte SHA-256 fingerprint spelling `SHA256:<43 base64 characters>`.
- In a cancellation batch, `TaskCancelledV1.cancelled_escalation_ids`, `withdrawn_outcome_ids`, and `closed_readback_verdict_ids` equal exactly the ids of their respective companion `escalation.cancelled`, `outcome.withdrawn`, and cancellation `readback.closed` events in that same batch; no id is omitted or added.
- At most one `readback.mismatch@1` exists per `signal_id`. Its reason is selected `early > evaluation_error > assertion_false`; diagnostics retain the early flag and assertion result, and `artifact_digest` names the persisted artifact executed for that signal.
- `ReadbackClosedV1.signal_id` is required for `committed`, `mismatch`, `duplicate`, and `not_executed`, and null for `missing` and `task_cancelled`.

LLD-02 must add `readback_mismatch`, `readback_duplicate`, and `readback_missing` to `EscalationTrigger`; this packet binds each trigger to its companion leak and verdict while LLD-08 §9 governs the resulting state.

`readback.closed@1` is present exactly when the LLD-08 state machine changes expectation state. Its reason-specific companions, all contiguous and earlier in the same append, are:

| Reason | Pre-state | Exact companion requirement |
|---|---|---|
| `committed` | `pending` | one matching committed `signal.recorded`; no leak or escalation |
| `mismatch` | `pending` | matching committed signal, then one mismatch and its escalation |
| `duplicate` | `committed` or `not_executed` | matching committed signal, then duplicate naming the original non-null `first_signal_id` and its escalation; no mismatch |
| `mismatch` | `committed` or `not_executed` | matching committed signal, duplicate+escalation, then mismatch+escalation |
| `not_executed` | `pending` | matching not-executed signal with null manifest; no leak or escalation |
| `missing` | `pending` | one missing event and its escalation; no signal |
| `task_cancelled` | `pending` | earlier task-cancelled event for the task; no signal/leak/escalation |

Already-`leaked` committed-signal paths append their matching signal, duplicate/mismatch facts and escalations but must not append another closure because no state transition occurs. A leaked-by-missing expectation with null `first_signal_id` treats its first late committed signal as non-duplicate. `readback.missing` is valid only from `pending`, so no leaked expectation can subsequently emit missing.

### 4.2 Event times and atomic order

Event time is exact:

| Event/batch | `at` | `effective_at` |
|---|---|---|
| `verdict.issued` | equals `verdict.issued_at` | equals `verdict.effective_at` |
| escalation-expiry batch | append/sweep timestamp, with the verdict rule above | the expired escalation deadline for every event |
| readback-missing batch | append/sweep timestamp | `ReadbackMissingV1.due_at` for every event |
| every other event | action/append timestamp | equals `at` |

An atomic append contains at most one `verdict.issued`; when present it is the first event. The remaining verdict-batch families occur only in this order, omitting empty families: `escalation.resolved` or `escalation.expired`, `verdict.superseded`, `escalation.opened`, `scorecard.updated`, `audit.requested`. Members within one family use the domain order specified by their owner.

A registration append is optional `standard.recorded` first, followed by exactly one `task.registered` or `dod.version_recorded`. The registration payload's `standard_recorded` flag is true exactly when that immediately preceding event is present for the same `StandardIdentity`; it is false exactly when the standard was already recorded and the batch contains no `standard.recorded`.

A cancellation append is exactly `task.cancelled`, then every `escalation.cancelled`, then every cancellation `readback.closed`, then every `outcome.withdrawn`, with each repeated family in its documented id order. Thus cancellation closures occur after `task.cancelled` and after all `escalation.cancelled` events in that batch.

An import append order is exactly `verdict.imported`, then `scorecard.updated`, matching LLD-09 §8; projection updates occur transactionally between event inserts but do not change event order.

## 5. Exact canonical and hash bytes

All event, hash, and signed JSON is inside the interoperable JCS integer domain. This is stronger than a float check:

```python
JCS_INTEGER_MAX = (2**53) - 1

def assert_jcs_domain(value: object) -> None:
    """Recursively reject every float and every int outside ±(2^53−1)."""
    ...
```

Booleans remain JSON booleans and are not treated as integers. The walk covers mapping keys/values and every nested tuple. LLD-02/R1-05 already applies the same domain to contract primitives; this check defends internally assembled mappings and replay inputs. Pinned `rfc8785.dumps` returns UTF-8 JCS bytes. No newline, BOM, or Unicode normalization is added.

The canonical event object is exactly:

```python
EVENT_HASH_KEYS = frozenset({
    "schema", "seq", "event_id", "type", "type_version", "at",
    "effective_at", "actor", "payload", "sealed", "prev_hash",
})

def canonical_event_object(event: Event) -> dict[str, JsonValue]:
    value = event.model_dump(
        mode="json",
        by_alias=True,
        exclude={"hash"},
    )
    if value.keys() != EVENT_HASH_KEYS:
        raise InternalError(
            "canonicalization_failed",
            context={"record_type": "event"},
        )
    assert_jcs_domain(value)
    return value
```

No call adds `exclude_none`, `exclude_defaults`, or `exclude_unset`. Before any hash/link check, the verifier strictly parses each JSONL line with duplicate-key rejection and requires the decoded raw envelope to equal `Event.model_dump(mode="json", by_alias=True)` with `payload` still held as raw `JsonValue`. After pair lookup, a known payload must also equal its registered payload model's alias-mode dump exactly. A missing null/default, extra field, coercion, alias mismatch, or known-pair payload-model mismatch is `event_invalid`; an unknown pair remains `unsupported_event_version`.

Event hash:

```python
GENESIS_HASH = "0" * 64

def event_hash(event_without_hash: Mapping[str, JsonValue]) -> str:
    if event_without_hash.keys() != EVENT_HASH_KEYS:
        raise InternalError(
            "canonicalization_failed",
            context={"record_type": "event"},
        )
    assert_jcs_domain(event_without_hash)
    prev_hex = cast(str, event_without_hash["prev_hash"])
    prefix = bytes.fromhex(prev_hex)  # exactly 32 bytes
    canonical = rfc8785.dumps(event_without_hash)
    return hashlib.sha256(prefix + canonical).hexdigest()
```

The binary previous digest is prefixed and lower-case hex `prev_hash` also remains in the 11-field canonical object, following AD's `prev_hash ‖ jcs(event without hash)`. Genesis uses 32 zero bytes. Verification hashes the stored payload and `type_version` before invoking LLD-04's single upcaster-chain entry point; no upcast output is ever rehashed in place of stored bytes.

Verdict signing:

```python
def verdict_signing_bytes(body: VerdictBody) -> bytes:
    assert_jcs_domain(body.model_dump(mode="json", by_alias=True))
    return rfc8785.dumps(body.model_dump(mode="json", by_alias=True))

def verdict_body_from_signed(verdict: Verdict, *, seq: int) -> VerdictBody:
    document = verdict.model_dump(mode="json", by_alias=True)
    signature = document.pop("signature", None)
    if signature is None:
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "signature_encoding", "seq": seq},
        )
    return VerdictBody.model_validate(document)
```

`verdict_signing_bytes` accepts a `VerdictBody`, never a `Verdict` whose model already requires a signature. Verification rebuilds `VerdictBody` with `verdict_body_from_signed`, passing the verification context's local event sequence, and then calls the same function. The rebuild uses an explicit integrity check because Python `-O` removes `assert`. A golden must prove builder-body bytes and rebuilt-signed-verdict bytes are identical. After the integer-domain check, the signing bytes are exactly `rfc8785.dumps(body.model_dump(mode="json", by_alias=True))`.

`key_id`, `chain_seq`, and `chain_head` are required before signing, and signing requires `chain_seq >= 1`. The signature is raw 64-byte Ed25519 output serialized as canonical `Base64UrlNoPad`.

Content/body/manifest hashes use their owning packet's domain-prefixed preimage, never pretty JSON or YAML. In particular, a recorded template has non-null ref/version and uses `ASSAY-TEMPLATE-BODY-V1\x00`; LLD-02 owns DoD/evidence/readback preimages. File evidence hashes are SHA-256 over raw bytes.

## 6. Keys and encodings

Ed25519 public keys are raw 32 bytes internally. `key_id = sha256(raw_public_key).hexdigest()[:16]`. Every OpenSSH public key full-matches:

```text
^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42}$
```

There is exactly one ASCII space, no leading/trailing whitespace, and no comment. The standard-base64 field is decoded with strict validation, parsed as the SSH wire strings `b"ssh-ed25519"` and one 32-byte key, and re-encoded byte-for-byte to the matched text. No permissive decoder or whitespace stripping is used. `KeyCreatedV1` and `KeyRetiredV1` in §4.1 are the only key payload models; no signing module duplicates them.

Public-key validation rejects a non-canonical Edwards compressed point (`y >= 2^255-19`), a point not on the curve, and every point in the order-eight subgroup. The eight canonical small-order encodings, in raw little-endian hex, are:

```text
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000080
0100000000000000000000000000000000000000000000000000000000000000
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa
```

The same raw-key checks run at `key.created` construction, timeline rebuild, trusted-key parsing, and signer self-check. They are checks on the 32 bytes, not on the 16-hex id.

Signature verification follows RFC 8032 §5.1.7: decode the public key and `R` strictly, require canonical encodings and on-curve points, parse little-endian `S`, require `S < L` for the Ed25519 subgroup order, compute the RFC challenge, and apply the cofactorless equation `[S]B = R + [k]A` used by the pinned backend. The cofactored alternative `[8][S]B = [8]R + [8][k]A` is not accepted. The wrapper performs these checks even when the cryptography backend would accept a looser input. Signature text strictly decodes and re-encodes to exactly 64 raw bytes.

Exactly one active key exists per persistent workspace. Validity is chain-position authoritative: for verdict position `p=chain_seq`, the key's `key.created` event must have `seq <= p`, and no `key.retired` event for that key may have `seq <= p`. Creation/retirement timestamps are supplementary audit data and never override event order. The replacement key becomes usable after its `key.created` position; rotation order therefore permits a verdict only under whichever key is active at its preceding chain position.

## 7. Signer backends

```python
def create_file_signer(key_dir: Path) -> Signer: ...
def create_keyring_signer() -> Signer: ...
def create_ci_secret_signer(encoded: str) -> Signer: ...
def load_file_signer(key_dir: Path, *, key_id: KeyId) -> Signer: ...
def load_keyring_signer(*, key_id: KeyId) -> Signer: ...
def load_ci_secret_signer(encoded: str, *, key_id: KeyId) -> Signer: ...
def self_check_signer(
    signer: Signer,
    *,
    expected_key_id: KeyId | None = None,
) -> KeyId: ...
```

Every creation function derives and returns the key id from its signer's raw public key and requires no timeline; bootstrap file/keyring generation and bootstrap CI-secret decoding therefore work before sequence 1 exists. Every loader used after a timeline exists receives `key_id` from the active `KeyTimelineEntry`; it does not scan filenames/accounts or choose a key from mutable backend state.

File backend:

- directory mode 0700; private file `ed25519-<key_id>.key` has fixed mode 0600 and public file `ed25519-<key_id>.pub` has mode 0644;
- private format is PEM PKCS#8 with no encryption; atomic create uses same-directory temporary file, `O_CREAT|O_EXCL`, fsync file, rename, fsync directory;
- the API has no configurable private-file mode; an existing key is loaded, never replaced by bootstrap; any mode other than 0600 is `key_permissions`.

Keyring backend stores PKCS#8 DER base64 under service `assay`, account `assay-key:<key_id>`. `unlock()` performs all prompting before any write transaction.

CI-secret backend strips at most one trailing LF from `ASSAY_SIGNING_KEY`, then requires exactly 44 ASCII characters matching strict padded standard base64 for 32 bytes (`[A-Za-z0-9+/]{43}=`), strict-decodes, and requires standard-base64 re-encoding to equal the input. CRLF, a second LF, missing/extra padding, URL-safe alphabet, whitespace, alternate pad bits, and any other decoded length fail. It is allowed only in ephemeral mode, is never written to disk, and zeroizes mutable decoding buffers where practical. An absent/unavailable secret is `signer_unavailable`.

Before any `key.created` append, `self_check_signer` obtains `public_key()`, applies §6's point checks, and derives and returns its own key id from those raw 32 bytes. For a newly created signer that returned id becomes the created-event id; for a loader, `expected_key_id` is required and must equal the active timeline entry. It signs the fixed bytes `b"ASSAY-SIGNER-SELF-CHECK-V1\x00"`; the result must be exactly 64 bytes and must verify under §6 before append. A mismatch or failed self-check makes the signer unavailable and appends nothing.

## 8. Bootstrap and rotation

Workspace bootstrap:

1. Acquire store write transaction through LLD-04 bootstrap primitive.
2. Read whether an active `key.created` already exists and its key id, then commit/rollback and release the transaction unconditionally.
3. Outside every transaction, load that active signer or create/load a candidate backend key, perform any prompt, and run the §7 self-check.
4. Acquire a new transaction and recheck. If another process won, roll back and release this transaction, remove only material created by this attempt that is proven unreferenced, and return to step 3 with the winning key id. No backend load, keyring prompt, or signer self-check occurs in this transaction.
5. Otherwise append one bootstrap batch: sequence 1 is exactly one genesis `key.created` with `actor=assay:bootstrap`, `identity=asserted`; sequence 2 is exactly one `workspace.opened`. The latter contains persistent or ephemeral metadata under §4.1 and is the rebuild source for workspace metadata.

No transaction survives into step 3, including after a race. Existing workspaces never replace or append their active key during bootstrap.

Rotation:

1. Human/orchestrator authorization and signer unlock occur first.
2. Generate and self-check the replacement outside transaction.
3. In one compare-and-append transaction require old key active, then append `key.created(new)` followed by `key.retired(old,replacement)`; both effective at commit time.
4. Activate new signer after commit. A failed precondition returns the already-active key and removes only unreferenced material created by this attempt.
5. Never delete old public keys. Private retired keys may be retained; deletion policy is operational and cannot affect verification.

## 9. Verification

```python
RawEventLine = bytes

class LocatedReportError(BaseModel):
    code: Literal[
        "chain_start", "chain_gap", "chain_prev_hash", "chain_hash",
        "duplicate_event_id", "event_invalid", "unsupported_event_version",
        "key_encoding", "key_id_mismatch", "key_duplicate",
        "key_retirement_invalid", "key_multiple_active",
        "key_timeline_head_mismatch", "genesis_invalid",
    ]
    summary: str
    seq: int = Field(ge=0)
    event_id: Ulid | None

class SignatureReportError(BaseModel):
    code: Literal[
        "verdict_event_mismatch", "verdict_chain_position",
        "import_event_mismatch", "key_unknown", "key_not_yet_created",
        "key_retired", "trusted_key_mismatch", "signature_encoding",
        "signature_invalid",
    ]
    summary: str

class ChainReport(BaseModel):
    valid: bool
    expected_start: ChainHead | None = None
    first_seq: int | None = Field(default=None, ge=1)
    last_seq: int | None = Field(default=None, ge=1)
    event_count: int = Field(ge=0)
    head: ChainHead
    errors: tuple[LocatedReportError, ...] = ()

class KeyTimelineEntry(BaseModel):
    key_id: KeyId
    raw_public_key: Base64UrlNoPad
    backend: Literal["file","keyring","ci-secret"]
    created_seq: int = Field(ge=1)
    created_at: UtcTimestamp
    retired_seq: int | None = Field(default=None, ge=1)
    retired_at: UtcTimestamp | None = None
    replacement_key_id: KeyId | None = None

class KeyTimeline(BaseModel):
    entries: tuple[KeyTimelineEntry, ...]
    chain_head: ChainHead
    valid: bool
    errors: tuple[LocatedReportError, ...] = ()

class TrustedKey(BaseModel):
    key_id: KeyId
    raw_public_key: Base64UrlNoPad

class TrustedKeySet(BaseModel):
    keys: tuple[TrustedKey, ...]
    canonical_sha256: Sha256Hex

class SignatureReport(BaseModel):
    verdict_id: Ulid
    key_id: KeyId
    chain_position: ChainHead
    origin: Literal["local","imported"]
    key_source: Literal["chain","import_record","trusted_keys"]
    position: Literal["proven","unproven","invalid"]
    containing_event_seq: int | None = Field(default=None, ge=1)
    importing_event_seq: int | None = Field(default=None, ge=1)
    key_valid: bool
    signature_valid: bool
    valid: bool
    errors: tuple[SignatureReportError, ...] = ()

def verify_chain(events: Iterable[RawEventLine], *, expected_start: ChainHead | None = None) -> ChainReport: ...
def build_key_timeline(
    events: Iterable[Event],
    chain: ChainReport,
    *,
    prior: KeyTimeline | None = None,
    trusted_keys: TrustedKeySet | None = None,
) -> KeyTimeline: ...
def verify_verdict(
    verdict: Verdict,
    containing_event: Event,
    keys: KeyTimeline,
    *,
    trusted_keys: TrustedKeySet | None = None,
) -> SignatureReport: ...
def verify_imported_verdict(
    verdict: Verdict,
    imported_event: Event,
    trusted_keys: TrustedKeySet,
    segment: Iterable[RawEventLine] | None,
) -> SignatureReport: ...
def parse_trusted_keys(data: bytes) -> TrustedKeySet: ...
```

`ChainHead` is the LLD-04 §7 model; this packet does not introduce a second anchor type. `LocatedReportError` has exactly `code`, fixed safe `summary`, `seq` (`0` only for an absent-genesis/head condition), and nullable `event_id`. An event-local error always has a non-null id. Errors are accumulated while scanning and sorted by `(seq, code)`.

`ChainReport.valid` is true exactly when `errors` is empty. For no events, `first_seq/last_seq` are null and `head` equals `expected_start` or genesis `(0, zeros)`; otherwise they equal the first/last observed event sequence, `event_count` is the number of raw lines scanned, and `head` is the last fully parsed event head. The first event must be `expected_start.seq + 1` linked to that hash, or sequence 1/genesis when no anchor is supplied.

Verification order is normative:

1. Strictly decode the raw line, reject duplicate keys, validate the base envelope with `type` as a strict string, and require exact raw-object/envelope-dump equality from §5.
2. Look up `(type, type_version)`. An unknown type or an unknown version of a known type is `unsupported_event_version`; neither is classified as `event_invalid`.
3. For a known pair, validate the registered payload model and require exact raw-payload/model-dump equality. A payload/model fault is integrity code `event_invalid`, never a continuity error.
4. Recompute the hash over the stored envelope, stored payload, and stored `type_version`.
5. Check sequence/link continuity, duplicate event ids, and reported hash.
6. Only after those checks, call the LLD-04 §6 upcaster-chain entry point for consumers. Upcaster output is never hash input.

Chain errors use this closed code-to-summary registry:

| Code | Fixed summary |
|---|---|
| `chain_start` | Chain does not start at the expected position. |
| `chain_gap` | Chain sequence has a gap. |
| `chain_prev_hash` | Previous hash does not match the prior event. |
| `chain_hash` | Event hash is invalid. |
| `duplicate_event_id` | Event id is duplicated. |
| `event_invalid` | Event envelope or payload is invalid. |
| `unsupported_event_version` | Event type or version is unsupported. |

`chain_start`, `chain_gap`, and `chain_prev_hash` are continuity findings; the other four are integrity findings. `verify_chain` owns exactly these seven codes and does not report `genesis_invalid`.

For a full chain, sequence 1 must be `key.created` linked to genesis and sequence 2 must be `workspace.opened`; absence, replacement, or reordering is `genesis_invalid`, reported only by `build_key_timeline`. Incremental input with a non-null `expected_start` does not repeat this full-chain rule.

Key timeline errors use this closed code-to-summary registry:

| Code | Fixed summary |
|---|---|
| `key_encoding` | Key encoding is invalid. |
| `key_id_mismatch` | Key id does not match the raw public key. |
| `key_duplicate` | Key id or raw public key is duplicated. |
| `key_retirement_invalid` | Key retirement or replacement is invalid. |
| `key_multiple_active` | More than one key is active outside a rotation pair. |
| `key_timeline_head_mismatch` | Key timeline head does not match the verified chain head. |
| `genesis_invalid` | Genesis key and workspace events are invalid. |

`build_key_timeline` continues after every bad key event. `entries` is sorted by `created_seq` and contains each independently valid first creation; an invalid duplicate/retirement never mutates that entry. Valid retirements are applied even if a later unrelated event fails. `chain_head` is always `chain.head`; errors contain every finding in `(seq, code)` order. For a full chain or a continuation with `prior`, `valid` is true exactly when the chain report is valid, errors are empty, and the final active-key invariant holds. A head-only continuation with no `prior` has no observable earlier lifecycle to which that invariant can be applied: its timeline remains valid when the chain is valid and timeline errors are empty, while verdict verification requires matching `trusted_keys` for every pre-range key. It is never `valid=false` with an empty error list. For a head mismatch on empty input, location is `(chain.expected_start.seq or 0, null)`; otherwise it is the last scanned event.

Creation encoding strictly yields a §6-valid 32-byte point whose derived id matches. Duplicate raw bytes are rejected even under a different 16-hex id. Retirement requires `created_seq < retired_seq`, a known active key, an existing replacement created at the immediately preceding sequence, and at most one retirement. A transient two-active-key state is legal only for contiguous `key.created(new)` then `key.retired(old,new)`; no verdict may use the intermediate position.

For incremental bundles, `prior` is optional, but when supplied its `chain_head` must equal `chain.expected_start`; otherwise `key_timeline_head_mismatch`. The new timeline starts from a copy of prior entries and applies only range events. A `head.json` supplies continuity but no earlier key bytes: keys created before the range are usable only when the same raw 32-byte key is supplied in `trusted_keys`; a 16-hex id match alone never establishes trust. The timeline and both verdict verifiers receive the same parsed set explicitly; no verifier reads a path or global pin set.

`parse_trusted_keys` accepts an ASCII file of logical lines. The input may use LF or CRLF and may end in a final line terminator; lone CR is invalid. Empty lines and full-line `#` comments are ignored; inline comments, indentation, and trailing whitespace are invalid. Each data line is exactly `<key_id> <§6 OpenSSH-key>`; that grammar fixes every data-line spelling and length. This packet imposes no separate file-size or generic `BoundedText` line ceiling. A syntax or encoding fault raises `TrustFailure(trusted_keys_invalid)` with the one-based physical line.

`TrustedKeySet.keys` is non-empty and sorted by key id. Duplicate ids, duplicate raw key bytes under different ids, malformed points/wire values, or derived-id mismatch fail. `canonical_sha256` is:

```python
sha256(
    b"ASSAY-TRUSTED-KEYS-V1\x00"
    + b"".join(canonical_data_lines_sorted_by_key_id)
).hexdigest()
```

Each canonical line is ASCII `<key_id> ssh-ed25519 <base64>\n`. Trust comparisons always compare the complete raw 32-byte keys, never only `key_id`.

For local verdicts, `verify_verdict` requires the containing event to be `verdict.issued`, contain the byte-identical verdict, have `seq == verdict.chain_seq + 1`, and follow the exact `ChainHead(verdict.chain_seq, verdict.chain_head)`. A key represented in the timeline must be active at `chain_seq`; timestamps are ignored, and `key_source="chain"`. A pre-range key absent from a head-only timeline is usable only when its complete raw key is present in `trusted_keys`, in which case `key_source="trusted_keys"`. If a timeline or import record supplies a raw key and `trusted_keys` contains the same key id with different raw bytes, the report includes `trusted_key_mismatch`; absence of the id from a required pin set is `key_unknown`. A successful local report has `origin="local"`, `position="proven"`, non-null `containing_event_seq`, and null `importing_event_seq`.

For imports, `verify_imported_verdict` requires `imported_event.type == "verdict.imported"`, a byte-identical verdict, the §4.1 trusted-key/id/attempt invariants, and sets `importing_event_seq` to the local event sequence. `key_source="import_record"` and trust is checked by full raw-key equality between the import record and required `trusted_keys`; same id/different bytes is `trusted_key_mismatch`, while an absent id is `key_unknown`. With no `segment`, `containing_event_seq` is null and `position="unproven"`. When a segment is supplied, its raw lines first run their own `verify_chain`; any chain error raises `TrustFailure(chain_segment_invalid)` with `check` equal to the first chain code and does not produce `position_invalid`. With a chain-valid segment containing the source `verdict.issued` at the signed chain position, `containing_event_seq` is that foreign source sequence and `position="proven"`. A chain-valid segment whose source position or verdict does not match has `position="invalid"` and maps to `TrustFailure(untrusted_verdict)` reason `position_invalid`. A segment checked during import is not implied to be retained: offline verification remains `unproven` unless the bundle carries that segment. A chain segment is therefore optional, not required for every import.

`SignatureReport.valid` is true exactly when `key_valid`, `signature_valid`, `position in {"proven","unproven"}`, and `errors` is empty. `unproven` is an explicit limitation, not an error. Signature errors use this closed code-to-summary registry:

| Code | Fixed summary |
|---|---|
| `verdict_event_mismatch` | Verdict does not match its containing event. |
| `verdict_chain_position` | Verdict chain position does not match its containing event. |
| `import_event_mismatch` | Imported verdict does not match its import event. |
| `key_unknown` | Signing key is unknown. |
| `key_not_yet_created` | Signing key was not active at the signed position. |
| `key_retired` | Signing key was retired at the signed position. |
| `trusted_key_mismatch` | Signing key does not match the trusted key. |
| `signature_encoding` | Signature encoding is invalid. |
| `signature_invalid` | Verdict signature is invalid. |

Every invalid report is complete rather than short-circuited: `verdict_id`, `key_id`, and `chain_position` always copy the signed body; `origin`/`key_source` are fixed by the called verifier; local reports always set the observed containing sequence and null importing sequence; imported reports always set importing sequence and set containing sequence only when a source event was found; `position` records the independent position result; `key_valid` and `signature_valid` record their independent checks; `valid=false`; and `errors` contains every applicable code in the registry order above with its fixed summary.

`VerifyReport.signatures` sorts by the local bundle sequence: `importing_event_seq` for an imported verdict, otherwise `containing_event_seq`, then `verdict_id`. It never sorts an import by the foreign source `containing_event_seq`; this gives unproven imports and foreign chain numbers a deterministic local order. LLD-02's downstream report text must use this key.

Import maps report codes to LLD-01 `untrusted_verdict` reasons: verdict/import position codes → `position_invalid`; key codes → `key_unknown`; signature codes → `signature_invalid`. A segment's own chain failure is instead `chain_segment_invalid` as above. Local persisted verification does not turn corruption into a usage error: it raises `IntegrityFailure(integrity_failure)` with `check` equal the first report code and `seq` equal the containing/local event sequence.

## 10. Security and failure mapping

Failure classes and codes follow LLD-01 §13/§4.4 exactly:

- caller-controlled model/JCS-domain failure before append → `ValidationFailed(validation_failed)`;
- an internally built record that cannot canonicalize → `InternalError(canonicalization_failed)`;
- import trust/signature/position failure after any supplied segment passes its own chain checks → `TrustFailure(untrusted_verdict)` with the §9 reason mapping;
- a supplied import segment that fails its own chain checks → `TrustFailure(chain_segment_invalid)` with `verdict_id` and first chain report code as `check`;
- trusted-key syntax/encoding failure → `TrustFailure(trusted_keys_invalid)` with `parameter` and one-based `line`;
- unavailable/locked keyring, absent CI secret, backend load failure, or signer self-check failure → `RuntimeConfigurationFailure(signer_unavailable)` with reason exactly `keyring_locked`, `ci_secret_absent`, `backend_load_failed`, or `self_check_failed`;
- private-file mode failure → `RuntimeConfigurationFailure(key_permissions)`;
- local persisted event/verdict/key corruption → `IntegrityFailure(integrity_failure)` with `check` and `seq`.

A readable offline bundle never raises because a report check failed; it returns `VerifyReport.valid=false`. Private key bytes, signatures, secrets, trusted-key contents, canonical bytes, and PEM paths are never logged.

Observability: `crypto.operation`, `key_id`, `backend`, `event.type`, `event.type_version`, `chain.seq`, `chain.head`, `verification.result`; never canonical bytes or key material.

## 11. Tests and implementation sequence

LLD-03-owned byte, key, and signature fixtures live under `tests/fixtures/crypto/`. Readback closure ordering reuses LLD-02's existing `tests/fixtures/contract/events/` files; this packet does not add another closure-order suite. Files are:

`crypto/rfc8785_vectors.json`, `crypto/jcs_integer_domain_vectors.json`, `crypto/events/event_payload_v1_vectors.json`, `crypto/events/event_chain_vectors.json`, `crypto/events/batch_order_vectors.json`, `crypto/verdict_signature_vectors.json`, `crypto/imported_verdict_vectors.json`, `crypto/ed25519_strict_vectors.json`, `crypto/key_encoding_vectors.json`, `crypto/trusted_keys_vectors/`, `crypto/base64url_canonical_vectors.json`, `crypto/ci_secret_vectors.json`, `crypto/key_timeline_vectors.json`, `crypto/verification_report_vectors.json`, `crypto/events/tamper/{field,remove,reorder,truncate}.jsonl`, `crypto/events/old_payloads/`, `contract/events/readback_closure_reason_vectors.json`, and `contract/events/readback_duplicate_mismatch_order.json`.

`event_payload_v1_vectors.json` has one valid canonical payload and one invariant violation for every registry name. `event_chain_vectors.json` places each valid payload in a complete envelope. Every canonical golden carries input JSON, exact canonical UTF-8 hex, previous raw digest where applicable, expected SHA-256, raw public-key hex, key id, signing bytes hex, signature base64url, and an independent-verifier result.

Tests:

- cross-process and independent-language JCS/signature vectors; `-(2^53-1)` and `2^53-1` pass in top-level and nested integer fields, while `-2^53` and `2^53` fail; every nested float/NaN/Infinity fails;
- exact event model-dump equality catches omitted null/defaults, extras, alias spelling, duplicate keys and coercions; unknown type and unknown known-type version both reach `unsupported_event_version`; known-pair payload faults reach `event_invalid`; event hashing asserts all 11 keys and hashes the stored payload before the LLD-04 upcaster-chain spy runs;
- `verdict_signing_bytes(VerdictBody)` and bytes rebuilt from a signed `Verdict` are identical under normal and `python -O` execution; missing signature raises explicit `integrity_failure`; signing at `chain_seq=0` fails;
- one-bit changes to every signed field fail;
- strict Base64UrlNoPad vectors reject padding, standard alphabet, whitespace/non-ASCII, modulo-four length one, non-zero pad bits, alternate encodings, and wrong decoded lengths;
- all eight §6 small-order public keys fail at `key.created`, timeline, trusted-key parse, and signer self-check; the non-canonical small-order spellings `0100000000000000000000000000000000000000000000000000000000000080` and `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` fail; non-canonical `y=p`, `y=p+1`, and `y=2^255-1` encodings fail; signature vectors cover canonical/non-canonical `R`, `S=L-1` parsing, `S=L`, wrong lengths, RFC 8032 §5.1.7 cofactorless verification, and a mixed-order vector that the cofactored alternative would accept;
- OpenSSH vectors cover the exact regex, first payload character bounds, strict decode/re-encode, a second/Unicode space, comment, trailing whitespace, wrong wire algorithm/length, malformed base64, and a valid key;
- event reorder/remove/modify and wrong raw-vs-hex prefix fail;
- file permission, exact filenames, creation-time derived ids for all three backends, active-timeline loader selection, signer self-check, released-before-generation transaction spy, no backend/keyring/self-check call inside the winning-race transaction, and race-safe sequence-1/2 bootstrap tests;
- every v1 payload valid/invalid invariant and registry round-trip;
- standard template domain/ref/version vectors; `DodVersionRecordedV1.assigned_to`; assessment gate/criterion equality; LLD-02 outcome/manifest pair-validator reuse; `signal.withdraws` withdrawal and rejection of `signal.withdrawn`;
- signed-request vectors preserve request/armor verbatim, validate fingerprint spelling, bind human actor/command, put proof only on the primary event, and reject proof on companions;
- registration batches enforce optional `standard.recorded` first and exact `standard_recorded` flags; verdict batches enforce zero/one issued event first and exact family order; import batches order `verdict.imported` before `scorecard.updated`; cancellation id lists exactly match same-batch companions and closures occur after every cancellation event; expiry/missing/ordinary `effective_at` vectors exercise §4.2;
- committed-signal vectors bind exact readback-manifest JCS/hash and reject missing, mismatched-id, float, or altered extracted data;
- one-mismatch-per-signal vectors exercise `early > evaluation_error > assertion_false` while preserving all diagnostics and the executed portable-artifact digest;
- every `readback.closed` reason exercises exact pre-state, signal-id nullability, companion order/set and resulting transition; committed/not-executed duplicate transitions to leaked, already-leaked paths reject closure, and leaked paths cannot later emit missing;
- the same LLD-02 closure vectors prove LLD-03 payload/order validation and LLD-08 transition validation; no duplicate fixture suite is added;
- task/DoD payloads reject altered portable checked-expression bytes, type environment, artifact digest, or compilation digest before append, with no alternate-runner fallback;
- pre/post-rotation verdict verification by chain position with deliberately misleading timestamps;
- empty/full/incremental chain reports; every key-timeline code and fixed summary; continuation after multiple faults and `(seq, code)` ordering; seq-1/seq-2 genesis; prior-anchor match/mismatch; head-only incremental verification with and without the same raw trusted key;
- trusted-key vectors cover LF/CRLF, final/no-final LF, blank/comment lines, inline comments, duplicate raw keys under different ids, grammar-fixed data-line length, one-based failing line, and domain-prefixed canonical hash;
- imported verdicts cover raw-key/id/attempt mismatch, no-segment valid/unproven, retained-segment valid/proven, malformed segment → `chain_segment_invalid`, chain-valid position mismatch → `untrusted_verdict(position_invalid)`, offline loss of a once-checked segment, nullable containing sequence, and non-null importing sequence;
- exact `SignatureReport` field composition, all nine fixed summaries, `trusted_keys` key source, exact `trusted_key_mismatch` trigger, valid-unproven behavior, local-bundle-sequence sort order, report-code-to-`untrusted_verdict` mapping, and local `integrity_failure(check, seq)`;
- CI secret vectors cover exactly 44 padded standard-base64 characters after zero/one trailing LF and reject CRLF, a second LF, whitespace, URL-safe/unpadded/alternate/wrong-length values;
- CI secret/keyring/file signer conformance;
- the sole LLD-04 upcaster-chain entry point rejects unknown versions without rewriting chain bytes.

For each consuming task, extend the existing unit and integration tests in place first and observe the relevant new vector fail; then implement the smallest production change and run the non-live suite. Do not create a parallel suite. Sequence: contract/event tests → canonical bytes → strict Ed25519/OpenSSH codec → file key → payload registry → hash chain/timeline/report helpers → bootstrap → rotation → optional backends.

## 12. Acceptance checklist

- [ ] Fresh-context review reproduces event and verdict bytes independently.
- [ ] Owner-resolved raw digest/key-id bytes are reproduced exactly.
- [ ] Golden vectors include no floats and use exact JCS.
- [ ] Bootstrap/rotation races cannot duplicate or orphan chain key facts.
- [ ] Retired keys continue verifying historical verdicts.
- [ ] Contract acceptance metadata is completed before R1-06, and the plan's R1-13 gate is also satisfied.

## 13. Downstream impact and open decisions

Downstream owners apply these already-in-plan constraints:

- LLD-02/R1-05 already enforces the JCS integer domain on contract primitives; LLD-02 adds the three readback escalation triggers named in §4.1.
- LLD-02's `VerifyReport.signatures` prose must use §9's local-bundle-sequence sort key, not foreign containing source sequence.
- LLD-04 §6 remains the only upcaster-chain owner and must expose its one entry point; LLD-04 §7 `ChainHead` is reused here.
- LLD-08 §9 owns only readback transitions; this packet owns payload nullability and exact event companions/order. LLD-08's `SignedHumanRequest` must follow LLD-02's alias pattern as `schema_: SchemaId = Field(default="assay/v0.1", alias="schema")`, never a bare `schema` field.

No architecture decision is open. Raw previous-digest and key-id bytes are owner-resolved in AD v0.12 TD-42. Current Git object-id width is owner-resolved in TD-43. Changing those bytes would invalidate goldens and requires a new owner decision plus packet re-review. This authoring pass does not accept the packet.
