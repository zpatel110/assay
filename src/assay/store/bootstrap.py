"""Two-transaction workspace bootstrap (LLD-03 §8, LLD-04 §8)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from assay.actors import Actor
from assay.config.models import TrustTier
from assay.contract.entities import Key
from assay.contract.primitives import new_ulid
from assay.contract.schema import RotateKeyResult
from assay.errors import IntegrityFailure, OperationForbidden
from assay.events.models import EventDraft
from assay.events.payloads import KeyCreatedV1, KeyRetiredV1, WorkspaceOpenedV1
from assay.signers import Signer
from assay.signing import keyfile
from assay.signing.ed25519 import serialize_openssh_public_key
from assay.signing.signer import self_check_signer
from assay.store.models import AppendBatch
from assay.store.preconditions import NO_ACTIVE_KEY, ActiveKeyPrecondition
from assay.store.sqlite import SqliteStateStore

_BOOTSTRAP_ACTOR = {"kind": "assay", "id": "bootstrap", "identity": "asserted"}


@dataclass(frozen=True, slots=True)
class WorkspaceBootstrap:
    """The workspace's active key, its signer, and whether this call created it."""

    key: Key
    signer: Signer
    created: bool


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _draft(
    event_type: str,
    payload: object,
    at: datetime,
    actor: dict[str, str] | None = None,
) -> EventDraft:
    return EventDraft.model_validate(
        {
            "event_id": new_ulid(at),
            "type": event_type,
            "type_version": 1,
            "at": at,
            "effective_at": at,
            "actor": _BOOTSTRAP_ACTOR if actor is None else actor,
            "payload": payload,
        }
    )


def _load(key_dir: Path, key: Key) -> Signer:
    signer = keyfile.load_file_signer(key_dir, key_id=key.key_id)
    signer.unlock()
    return signer


def bootstrap_workspace(
    store: SqliteStateStore,
    *,
    key_dir: Path,
    trust_tier: TrustTier,
    now: Callable[[], datetime] = _utc_now,
) -> WorkspaceBootstrap:
    """Create or load the persistent workspace key and append genesis exactly once."""
    observed = store.observe_bootstrap()
    if observed is not None:
        return WorkspaceBootstrap(
            key=observed, signer=_load(key_dir, observed), created=False
        )

    signer = keyfile.create_file_signer(key_dir)
    signer.unlock()
    at = now()
    key = Key(
        key_id=signer.key_id,
        public_key=serialize_openssh_public_key(signer.public_key()),
        backend="file",
        created_at=at,
    )
    created = KeyCreatedV1(
        key_id=key.key_id,
        public_key=key.public_key,
        backend=key.backend,
        created_at=at,
    )
    opened = WorkspaceOpenedV1(mode="persistent", trust_tier=trust_tier)
    drafts = (
        _draft("key.created", created.model_dump(mode="json", by_alias=True), at),
        _draft("workspace.opened", opened.model_dump(mode="json", by_alias=True), at),
    )

    outcome = store.compare_and_append(
        NO_ACTIVE_KEY, lambda view: AppendBatch(events=drafts)
    )
    if outcome.committed:
        return WorkspaceBootstrap(key=key, signer=signer, created=True)
    winner = Key.model_validate(outcome.existing)
    if winner.key_id != signer.key_id:
        keyfile.remove_file_key(key_dir, key_id=signer.key_id)
    return WorkspaceBootstrap(key=winner, signer=_load(key_dir, winner), created=False)


def rotate_workspace_key(
    store: SqliteStateStore,
    *,
    key_dir: Path,
    actor: Actor,
    now: Callable[[], datetime] = _utc_now,
) -> RotateKeyResult | Key:
    """Append one new key and retire the active key without deleting its public key."""
    if actor.kind not in {"human", "orchestrator"}:
        raise OperationForbidden(
            "operation_forbidden",
            context={
                "operation": "key.rotate",
                "actor_kind": actor.kind,
                "rule": "strict_mode",
            },
        )
    active = store.query(Key, active=True)
    if len(active) != 1:
        recorded = list(store.events())
        raise IntegrityFailure(
            "integrity_failure",
            context={
                "check": "key_multiple_active",
                "seq": 0 if not recorded else recorded[-1].seq,
            },
        )
    current = active[0]
    signer = keyfile.create_file_signer(key_dir)
    try:
        signer.unlock()
        self_check_signer(signer, expected_key_id=signer.key_id)
    except Exception:
        keyfile.remove_file_key(key_dir, key_id=signer.key_id)
        raise
    at = now()
    created = Key(
        key_id=signer.key_id,
        public_key=serialize_openssh_public_key(signer.public_key()),
        backend="file",
        created_at=at,
    )
    created_event = KeyCreatedV1(
        key_id=created.key_id,
        public_key=created.public_key,
        backend=created.backend,
        created_at=at,
    )
    retired_event = KeyRetiredV1(
        key_id=current.key_id,
        replacement_key_id=created.key_id,
        retired_at=at,
    )
    signer_actor = {"kind": actor.kind, "id": actor.id, "identity": "asserted"}
    drafts = (
        _draft(
            "key.created",
            created_event.model_dump(mode="json", by_alias=True),
            at,
            signer_actor,
        ),
        _draft(
            "key.retired",
            retired_event.model_dump(mode="json", by_alias=True),
            at,
            signer_actor,
        ),
    )
    try:
        outcome = store.compare_and_append(
            ActiveKeyPrecondition(current.key_id),
            lambda view: AppendBatch(events=drafts),
        )
    except Exception:
        keyfile.remove_file_key(key_dir, key_id=signer.key_id)
        raise
    if not outcome.committed:
        keyfile.remove_file_key(key_dir, key_id=signer.key_id)
        return Key.model_validate(outcome.existing)
    retired = store.get(Key, current.key_id)
    if retired is None:
        raise IntegrityFailure(
            "integrity_failure",
            context={"check": "projection_invalid", "seq": outcome.events[-1].seq},
        )
    return RotateKeyResult(created=created, retired=retired)


__all__ = ["WorkspaceBootstrap", "bootstrap_workspace", "rotate_workspace_key"]
