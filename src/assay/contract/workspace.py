"""Contract-only workspace initialization request and result models."""

from typing import Literal

from assay.contract.primitives import ContractModel


class InitializeWorkspaceRequest(ContractModel):
    task_type: str | None = None
    work_type: Literal["delivery", "discovery"] = "delivery"
    pack: str | None = None
    mode: Literal["persistent", "ephemeral"] = "persistent"
    tier: Literal["co-located", "separated"] = "co-located"


class InitializeWorkspaceResult(ContractModel):
    workspace: str
    created_paths: tuple[str, ...]
    existing_paths: tuple[str, ...]
    mode: Literal["persistent", "ephemeral"]
    trust_tier: Literal["co-located", "separated"]
    guidance: tuple[str, ...]


__all__ = ["InitializeWorkspaceRequest", "InitializeWorkspaceResult"]
