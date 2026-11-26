"""Deterministic audit selection for verdicts."""

import hashlib
from typing import Literal

__all__ = [
    "audit_seed",
    "audit_u64",
    "select_audit",
    "selection_reason",
    "selection_threshold",
]

SelectionReason = Literal["new_agent_first_n", "flagged", "window_floor", "base_rate"]

_AUDIT_DOMAIN = "audit-v1"
_U64_SPAN = 2**64
_RATE_SCALE = 10000


def audit_seed(verdict_id: str, standard_hash: str) -> str:
    digest = hashlib.sha256()
    digest.update(verdict_id.encode("utf-8"))
    digest.update(standard_hash.encode("utf-8"))
    digest.update(_AUDIT_DOMAIN.encode("utf-8"))
    return digest.hexdigest()


def audit_u64(seed_hex: str) -> int:
    return int(seed_hex[:16], 16)


def selection_threshold(effective_rate: int) -> int:
    return effective_rate * _U64_SPAN // _RATE_SCALE


def select_audit(u64: int, effective_rate: int, floor_unmet: bool) -> bool:
    return u64 < selection_threshold(effective_rate) or floor_unmet is True


def selection_reason(
    accepted_count_before: int,
    first_n: int,
    flagged: bool,
    floor_unmet: bool,
) -> SelectionReason:
    if accepted_count_before < first_n:
        return "new_agent_first_n"
    if flagged is True:
        return "flagged"
    if floor_unmet is True:
        return "window_floor"
    return "base_rate"
