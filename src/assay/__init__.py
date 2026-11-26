"""Assay: an acceptance service for work delegated to AI agents."""

from __future__ import annotations

from importlib.metadata import version
from typing import TYPE_CHECKING

# assay.results must load before assay.contract.schema, which imports it.
from assay import results as _results  # noqa: F401
from assay.actors import Actor, caller_actor, effective_actor, require_actor
from assay.checks import CheckRunner
from assay.contract.assertions import (
    AssertionTypeEnv,
    AssertionTypeEnvEnvelope,
    CelActivation,
    CelCompatibility,
    CheckResult,
    PortableCelArtifact,
    PortableCelArtifactEnvelope,
)
from assay.contract.entities import ArtifactProducer, SafeError, SourceDecl
from assay.contract.primitives import JsonScalar, JsonValue
from assay.contract.registration import (
    ReassessmentFailure,
    RegisterTaskRequest,
    RegisterTaskResult,
    TaskDocumentSource,
)
from assay.contract.schema import (
    BackupReport,
    ChainHead,
    RebuildReport,
    SubmitOutcomeRequest,
    SubmitOutcomeResult,
)
from assay.contract.workspace import (
    InitializeWorkspaceRequest,
    InitializeWorkspaceResult,
)
from assay.errors import (
    ERROR_REGISTRY,
    WARNING_REGISTRY,
    ActorKind,
    ActorRequired,
    ActorSource,
    AssayError,
    AssessmentFailure,
    CallerActorKind,
    CliUsageError,
    ConfigurationError,
    ContextFieldSpec,
    DecisionError,
    DependencyFailure,
    ErrorCode,
    ErrorDetail,
    ErrorSpec,
    ExitCode,
    FieldRef,
    IdempotencyConflict,
    InputError,
    IntegrityFailure,
    InternalError,
    InvalidActor,
    NotFound,
    OperationForbidden,
    OperationId,
    OperationName,
    PluginFailure,
    ProcessFailure,
    RuntimeConfigurationFailure,
    RuntimeFailure,
    SignatureError,
    StateConflict,
    StoreFailure,
    TrustFailure,
    UsageError,
    ValidationFailed,
    WarningCode,
    WarningSpec,
)
from assay.events.models import Event, EventActor, EventDraft
from assay.extractors.models import Extractor, ExtractRequest, ExtractResult
from assay.facades import Assessor, Intake
from assay.resolvers.context import ContextRequest, ContextResolver, ContextResult
from assay.resolvers.models import (
    EvidenceContentError,
    EvidenceRef,
    EvidenceResolver,
    EvidenceResolveRequest,
    ResolvedEvidence,
)
from assay.results import (
    CLI_SPEC,
    OPERATIONS,
    PARSE_TIME_CODES,
    Decision,
    OperationContext,
    OperationResult,
    OperationSpec,
    Status,
    error_result,
    no_decision,
    to_result,
)
from assay.signers import Signer
from assay.store.models import AppendBatch, AppendOutcome, PreconditionResult
from assay.stores import AppendPrecondition, CommitView, StateStore, StoreOpenRequest
from assay.workspace import initialize_workspace

if TYPE_CHECKING:
    from assay.contract.schema import SchemaExportRequest, SchemaExportResult

__version__ = version("assay")


def export_schemas(request: SchemaExportRequest) -> SchemaExportResult:
    """Write Assay's deterministic public schema files."""
    from assay.contract.schema import export_schemas as _export_schemas

    return _export_schemas(request)


__all__ = [
    "CLI_SPEC",
    "ERROR_REGISTRY",
    "OPERATIONS",
    "PARSE_TIME_CODES",
    "WARNING_REGISTRY",
    "Actor",
    "ActorKind",
    "ActorRequired",
    "ActorSource",
    "AppendBatch",
    "AppendOutcome",
    "AppendPrecondition",
    "ArtifactProducer",
    "AssayError",
    "AssertionTypeEnv",
    "AssertionTypeEnvEnvelope",
    "AssessmentFailure",
    "Assessor",
    "BackupReport",
    "CallerActorKind",
    "CelActivation",
    "CelCompatibility",
    "ChainHead",
    "CheckResult",
    "CheckRunner",
    "CliUsageError",
    "CommitView",
    "ConfigurationError",
    "ContextFieldSpec",
    "ContextRequest",
    "ContextResolver",
    "ContextResult",
    "Decision",
    "DecisionError",
    "DependencyFailure",
    "ErrorCode",
    "ErrorDetail",
    "ErrorSpec",
    "Event",
    "EventActor",
    "EventDraft",
    "EvidenceContentError",
    "EvidenceRef",
    "EvidenceResolveRequest",
    "EvidenceResolver",
    "ExitCode",
    "ExtractRequest",
    "ExtractResult",
    "Extractor",
    "FieldRef",
    "IdempotencyConflict",
    "InitializeWorkspaceRequest",
    "InitializeWorkspaceResult",
    "InputError",
    "Intake",
    "IntegrityFailure",
    "InternalError",
    "InvalidActor",
    "JsonScalar",
    "JsonValue",
    "NotFound",
    "OperationContext",
    "OperationForbidden",
    "OperationId",
    "OperationName",
    "OperationResult",
    "OperationSpec",
    "PluginFailure",
    "PortableCelArtifact",
    "PortableCelArtifactEnvelope",
    "PreconditionResult",
    "ProcessFailure",
    "ReassessmentFailure",
    "RebuildReport",
    "RegisterTaskRequest",
    "RegisterTaskResult",
    "ResolvedEvidence",
    "RuntimeConfigurationFailure",
    "RuntimeFailure",
    "SafeError",
    "SignatureError",
    "Signer",
    "SourceDecl",
    "StateConflict",
    "StateStore",
    "Status",
    "StoreFailure",
    "StoreOpenRequest",
    "SubmitOutcomeRequest",
    "SubmitOutcomeResult",
    "TaskDocumentSource",
    "TrustFailure",
    "UsageError",
    "ValidationFailed",
    "WarningCode",
    "WarningSpec",
    "__version__",
    "caller_actor",
    "effective_actor",
    "error_result",
    "export_schemas",
    "initialize_workspace",
    "no_decision",
    "require_actor",
    "to_result",
]
