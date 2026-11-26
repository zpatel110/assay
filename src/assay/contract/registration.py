"""Contract-only task registration request and result models (LLD-02 §5.1)."""

from assay.contract.entities import DefinitionOfDone, Task, Verdict
from assay.contract.primitives import (
    BoundedText,
    ContractModel,
    FileReference,
    OutcomeId,
    TaskId,
)
from assay.errors import ErrorDetail


class TaskDocumentSource(ContractModel):
    path: FileReference
    trusted_ref: BoundedText | None = None


class RegisterTaskRequest(ContractModel):
    document: str | None = None
    source: TaskDocumentSource | None = None
    task_id: TaskId | None = None
    sample_evidence_dir: str | None = None
    reassess: bool = False
    signature_file: str | None = None


class ReassessmentFailure(ContractModel):
    outcome_id: OutcomeId
    error: ErrorDetail


class RegisterTaskResult(ContractModel):
    task: Task
    dod: DefinitionOfDone
    standard_created: bool
    reassessments: tuple[Verdict, ...] = ()
    reassessment_failures: tuple[ReassessmentFailure, ...] = ()


__all__ = [
    "ReassessmentFailure",
    "RegisterTaskRequest",
    "RegisterTaskResult",
    "TaskDocumentSource",
]
