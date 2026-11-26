"""Pure configuration models and leaf-level precedence resolution (LLD-02 §8)."""

from __future__ import annotations

import copy
import ipaddress
import re
from collections.abc import Mapping, Sequence
from decimal import Decimal
from pathlib import PurePath
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Final, Literal, Self, TypeAlias
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_core import InitErrorDetails, PydanticCustomError

from assay.actors import Actor
from assay.contract.primitives import (
    BasisPoints,
    ContractModel,
    DecimalInput,
    DecimalLexeme,
    DurationText,
    ExtractedValue,
    FrozenMapping,
    validate_canonical_integer,
)
from assay.errors import AssayError

if TYPE_CHECKING:
    from assay.contract.entities import AuditPolicy, Budget, FollowupPolicy

PolicySource: TypeAlias = Literal["builtin", "file", "task", "environment", "cli"]
WorkspaceMode: TypeAlias = Literal["persistent", "ephemeral"]
TrustTier: TypeAlias = Literal["co-located", "separated"]
SigningBackend: TypeAlias = Literal["file", "keyring", "ci-secret"]
EnvironmentName = Annotated[
    str,
    StringConstraints(pattern=r"^ASSAY_[A-Z][A-Z0-9_]*$"),
]
_SignatureCommand: TypeAlias = Literal[
    "resolve",
    "audit.review",
    "task.register",
    "task.cancel",
]
_NonNegativeInt = Annotated[
    int,
    Field(ge=0),
    AfterValidator(validate_canonical_integer),
]
_PositiveInt = Annotated[
    int,
    Field(ge=1),
    AfterValidator(validate_canonical_integer),
]


def _trim_nonempty(value: object) -> str:
    if not isinstance(value, str):
        raise PydanticCustomError("string_type", "value must be text")
    normalized = value.strip()
    if not normalized:
        raise ValueError("value must be non-empty after trimming")
    if "\x00" in normalized:
        raise ValueError("value must not contain NUL")
    return normalized


_TrimmedText = Annotated[str, BeforeValidator(_trim_nonempty)]


def _normalize_actor(value: object) -> object:
    if value is None:
        return None
    normalized = _trim_nonempty(value)
    try:
        return str(Actor.parse(normalized, source="config"))
    except AssayError as error:
        raise ValueError("actor is not a valid caller actor") from error


def _validate_path(value: str) -> str:
    normalized = _trim_nonempty(value)
    if ".." in PurePath(normalized).parts:
        raise ValueError("path must not escape its configured root")
    return normalized


_ConfigPath = Annotated[str, BeforeValidator(_validate_path)]


def _normalize_signature_commands(value: object) -> object:
    if not isinstance(value, tuple | list):
        return value
    commands = tuple(value)
    if len(commands) != len(set(commands)):
        raise ValueError("signature commands must be unique")
    return tuple(sorted(commands, key=lambda item: str(item).encode("utf-8")))


_SignatureCommands = Annotated[
    tuple[_SignatureCommand, ...],
    BeforeValidator(_normalize_signature_commands),
]


def _normalize_hostname(host: str) -> str:
    if not host:
        raise ValueError("host must not be empty")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            normalized = host.encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise ValueError("host is not valid IDNA") from error
        if (
            not normalized
            or normalized.startswith(".")
            or normalized.endswith(".")
            or ".." in normalized
        ):
            raise ValueError("host is not valid") from None
        return normalized
    return address.compressed.lower()


def _format_host(host: str, port: int | None) -> str:
    rendered = f"[{host}]" if ":" in host else host
    return rendered if port is None else f"{rendered}:{port}"


def _normalize_host_port(value: object) -> str:
    text = _trim_nonempty(value)
    if any(marker in text for marker in ("/", "?", "#", "@")):
        raise ValueError("host entry contains a forbidden URL component")
    try:
        parsed = urlsplit(f"//{text}")
        host = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError("host entry is not valid") from error
    if host is None:
        raise ValueError("host entry requires a host")
    return _format_host(_normalize_hostname(host), port)


_HostPort = Annotated[str, BeforeValidator(_normalize_host_port)]


def _normalize_origin(value: object) -> str:
    text = _trim_nonempty(value)
    parsed = urlsplit(text)
    if parsed.scheme not in {"https", "http"} or parsed.hostname is None:
        raise ValueError("base URL must be an absolute HTTP(S) origin")
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("base URL must contain only an origin")
    try:
        port = parsed.port
        normalized_host = _normalize_hostname(parsed.hostname)
    except ValueError as error:
        raise ValueError("base URL origin is not valid") from error
    if parsed.scheme == "http":
        try:
            loopback = ipaddress.ip_address(normalized_host).is_loopback
        except ValueError:
            loopback = normalized_host == "localhost"
        if not loopback:
            raise ValueError("HTTP judge origins are allowed only on loopback")
    return f"{parsed.scheme}://{_format_host(normalized_host, port)}"


_Origin = Annotated[str, BeforeValidator(_normalize_origin)]


def _validate_environment_reference(value: str) -> str:
    normalized = _trim_nonempty(value)
    if re.fullmatch(r"[A-Z_][A-Z0-9_]*", normalized) is None:
        raise ValueError("credential value must name an environment variable")
    if normalized == "ASSAY_SIGNING_KEY" or normalized.startswith("ASSAY_MCP_TOKEN_"):
        raise ValueError(
            "credential value must not name a reserved secret environment variable"
        )
    return normalized


_EnvironmentReference = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Z_][A-Z0-9_]*$"),
    Field(
        json_schema_extra={
            "not": {
                "anyOf": [
                    {"const": "ASSAY_SIGNING_KEY"},
                    {"pattern": "^ASSAY_MCP_TOKEN_"},
                ]
            }
        }
    ),
    BeforeValidator(_validate_environment_reference),
]


def _validate_nonnegative_decimal(value: str) -> str:
    if Decimal(value) < 0:
        raise ValueError("decimal value must be non-negative")
    return value


_NonNegativeDecimal = Annotated[
    DecimalInput,
    AfterValidator(_validate_nonnegative_decimal),
]


class WorkspaceConfig(ContractModel):
    mode: WorkspaceMode = "persistent"
    trust_tier: TrustTier = "co-located"


class IdentityConfig(ContractModel):
    require_signature: _SignatureCommands = ()
    allowed_signers: _ConfigPath | None = None
    trusted_keys: _ConfigPath | None = None

    @model_validator(mode="after")
    def validate_signature_configuration(self) -> Self:
        if self.require_signature and self.allowed_signers is None:
            raise ValueError("signature-required commands need allowed_signers")
        return self


class DodConfig(ContractModel):
    trusted_root: _ConfigPath | None = None
    trusted_ref: _TrimmedText | None = None


class JudgeConfig(ContractModel):
    provider: _TrimmedText | None = None
    model: _TrimmedText | None = None
    base_url: _Origin | None = None
    distinct_model: Literal["warn", "strict"] = "warn"
    variants: _PositiveInt = 2
    min_confidence: BasisPoints = 6000
    on_low_confidence: Literal["record", "escalate"] = "record"
    on_injection: Literal["open", "fail", "record"] = "open"
    max_evidence_tokens: _PositiveInt = 32_000
    token_budget: _PositiveInt = 250_000

    @model_validator(mode="after")
    def validate_provider(self) -> Self:
        if (self.provider is None) != (self.model is None):
            raise ValueError(
                "judge provider and model must both be set or both be null"
            )
        if self.base_url is not None and self.provider is None:
            raise ValueError("judge base_url requires provider and model")
        return self


class RubricConfig(ContractModel):
    always_run: bool = False


class AssessmentConfig(ContractModel):
    max_retries: _NonNegativeInt = 2
    escalate_after: _PositiveInt = 3


class EvidenceConfig(ContractModel):
    time_tolerance: DurationText = "5m"
    undeclared: Literal["accept", "reject"] = "accept"
    max_extract_bytes: _PositiveInt = 10_485_760
    max_snapshot_bytes: _PositiveInt = 1_048_576


class ProvenanceConfig(ContractModel):
    mode: Literal["optional", "required", "retained"] = "optional"
    max_bytes: _PositiveInt = 8_388_608


class ReadbackConfig(ContractModel):
    expected_within: DurationText = "24h"


class HttpsResolverConfig(ContractModel):
    allow_hosts: tuple[_HostPort, ...] = ()

    @model_validator(mode="after")
    def validate_hosts(self) -> Self:
        if len(self.allow_hosts) != len(set(self.allow_hosts)):
            raise ValueError("resolver allow-host entries must be unique")
        return self


class ResolverConfig(ContractModel):
    https: HttpsResolverConfig = Field(default_factory=HttpsResolverConfig)
    credentials: FrozenMapping[str, _EnvironmentReference] = Field(default_factory=dict)

    @field_validator("credentials", mode="before")
    @classmethod
    def normalize_credential_hosts(cls, value: object) -> object:
        if not isinstance(value, Mapping):
            return value
        normalized: dict[str, object] = {}
        for key, environment_name in value.items():
            host = _normalize_host_port(key)
            if host in normalized:
                raise ValueError("credential hosts collide after normalization")
            normalized[host] = environment_name
        return normalized


class BudgetConfig(ContractModel):
    tokens: _NonNegativeInt | None = None
    wallclock_minutes: DecimalInput | None = None
    cost: DecimalInput | None = None
    on_breach: Literal["escalate", "record"] = "escalate"


class EscalationConfig(ContractModel):
    deadline: DurationText = "72h"
    default: Literal["reject", "hold"] = "reject"


class FollowupConfig(ContractModel):
    allowed: bool = False
    require_signoff: bool = False


class PolicyConfig(ContractModel):
    max_rework: _NonNegativeInt = 2
    min_n: _PositiveInt = 5


class ScorecardWeights(ContractModel):
    first_pass_acceptance: _NonNegativeDecimal = "1"
    post_acceptance_failure: _NonNegativeDecimal = "1"
    cost_ratio: _NonNegativeDecimal = "1"
    latency_ratio: _NonNegativeDecimal = "1"
    rubric_score: _NonNegativeDecimal = "1"
    protocol_adherence: _NonNegativeDecimal = "1"

    @model_validator(mode="after")
    def validate_nonzero(self) -> Self:
        if not any(
            Decimal(value) > 0
            for value in (
                self.first_pass_acceptance,
                self.post_acceptance_failure,
                self.cost_ratio,
                self.latency_ratio,
                self.rubric_score,
                self.protocol_adherence,
            )
        ):
            raise ValueError("at least one scorecard weight must be positive")
        return self


class ScorecardConfig(ContractModel):
    weights: ScorecardWeights = Field(default_factory=ScorecardWeights)
    count_deadline_defaults: bool = False


class AuditConfig(ContractModel):
    sample_rate: BasisPoints = 500
    window_days: _PositiveInt = 30
    floor_per_window: _NonNegativeInt = 1
    new_agent_first_n: _NonNegativeInt = 3
    flagged_rate: BasisPoints = 5000


class CalibrationConfig(ContractModel):
    signal_window: DurationText = "30d"


class IndependenceConfig(ContractModel):
    process: Literal["strict", "off"] = "strict"


class SandboxConfig(ContractModel):
    runner: Literal["subprocess", "container"] = "subprocess"
    timeout: DurationText = "60s"
    memory_mb: _PositiveInt = 512
    allow_unisolated: bool = False

    @model_validator(mode="before")
    @classmethod
    def normalize_container_isolation(cls, value: object) -> object:
        if (
            isinstance(value, Mapping)
            and value.get("runner") == "container"
            and isinstance(value.get("allow_unisolated", False), bool)
        ):
            return {**value, "allow_unisolated": False}
        return value


class StoreConfig(ContractModel):
    path: _ConfigPath = ".assay/assay.db"
    inline_max_bytes: _NonNegativeInt = 1_048_576
    busy_timeout: DurationText = "5s"


class SigningConfig(ContractModel):
    backend: SigningBackend = "file"
    key_dir: _ConfigPath = ".assay/keys"


class McpHttpConfig(ContractModel):
    bind: _HostPort = "127.0.0.1"


class McpConfig(ContractModel):
    transport: Literal["stdio", "streamable-http"] = "stdio"
    http: McpHttpConfig = Field(default_factory=McpHttpConfig)


BUILTIN_SECRET_PATTERNS: Final[tuple[str, ...]] = (
    r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]{16,}\b",
    r"\bAKIA[0-9A-Z]{16}\b",
    (
        r"(?i)\b(?:api[_-]?key|secret|token)[ \t]*[:=][ \t]*['\"]?"
        r"[A-Za-z0-9._~+/=-]{16,}"
    ),
    (
        r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----[\s\S]*?"
        r"-----END (?:RSA |EC |OPENSSH |)PRIVATE KEY-----"
    ),
)


class RedactionConfig(ContractModel):
    patterns: tuple[str, ...] = BUILTIN_SECRET_PATTERNS

    @model_validator(mode="after")
    def validate_patterns(self) -> Self:
        if len(self.patterns) != len(set(self.patterns)):
            raise ValueError("redaction patterns must be unique")
        for pattern in self.patterns:
            try:
                re.compile(pattern)
            except re.error as error:
                raise ValueError("redaction pattern is not valid") from error
        return self


class TelemetryConfig(ContractModel):
    otel: bool = False


class AssayConfig(ContractModel):
    actor: Annotated[str, BeforeValidator(_normalize_actor)] | None = None
    workspace: WorkspaceConfig = Field(default_factory=WorkspaceConfig)
    identity: IdentityConfig = Field(default_factory=IdentityConfig)
    dod: DodConfig = Field(default_factory=DodConfig)
    judge: JudgeConfig = Field(default_factory=JudgeConfig)
    rubric: RubricConfig = Field(default_factory=RubricConfig)
    assessment: AssessmentConfig = Field(default_factory=AssessmentConfig)
    evidence: EvidenceConfig = Field(default_factory=EvidenceConfig)
    provenance: ProvenanceConfig = Field(default_factory=ProvenanceConfig)
    readback: ReadbackConfig = Field(default_factory=ReadbackConfig)
    resolvers: ResolverConfig = Field(default_factory=ResolverConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    escalation: EscalationConfig = Field(default_factory=EscalationConfig)
    followup: FollowupConfig = Field(default_factory=FollowupConfig)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    scorecard: ScorecardConfig = Field(default_factory=ScorecardConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    calibration: CalibrationConfig = Field(default_factory=CalibrationConfig)
    independence: IndependenceConfig = Field(default_factory=IndependenceConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    store: StoreConfig = Field(default_factory=StoreConfig)
    signing: SigningConfig = Field(default_factory=SigningConfig)
    mcp: McpConfig = Field(default_factory=McpConfig)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)

    @model_validator(mode="after")
    def validate_workspace_contract(self) -> Self:
        ephemeral = self.workspace.mode == "ephemeral"
        if ephemeral and self.dod.trusted_ref is None:
            raise ValueError("ephemeral mode requires dod.trusted_ref")
        if ephemeral != (self.signing.backend == "ci-secret"):
            raise ValueError("ci-secret signing is valid exactly in ephemeral mode")

        path_values = (
            self.store.path,
            self.signing.key_dir,
            self.identity.allowed_signers,
            self.identity.trusted_keys,
            self.dod.trusted_root,
        )
        if self.workspace.trust_tier == "co-located" and any(
            value is not None and PurePath(value).is_absolute() for value in path_values
        ):
            raise ValueError(
                "co-located configuration paths must be workspace-relative"
            )
        return self


class BudgetInput(ContractModel):
    tokens: _NonNegativeInt | None = None
    wallclock_minutes: DecimalInput | None = None
    cost: DecimalInput | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_explicit_nulls(cls, value: object) -> object:
        _reject_present_nulls(value, ("tokens", "wallclock_minutes", "cost"))
        return value


class NormalizedTaskPolicyOverrides(ContractModel):
    budget: BudgetInput | None = None
    provenance: Literal["optional", "required", "retained"] | None = None
    audit_sample_rate: BasisPoints | None = None
    followup_allowed: bool | None = None
    readback_expected_within: DurationText | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_explicit_nulls(cls, value: object) -> object:
        _reject_present_nulls(
            value,
            (
                "budget",
                "provenance",
                "audit_sample_rate",
                "followup_allowed",
                "readback_expected_within",
            ),
        )
        return value


def _reject_present_nulls(value: object, fields: Sequence[str]) -> None:
    if not isinstance(value, Mapping):
        return
    for field in fields:
        if field in value and value[field] is None:
            raise ValueError(f"{field} must be omitted rather than null")


class EffectiveJudgePolicy(ContractModel):
    provider: str | None
    model: str | None
    base_url_origin: str | None
    distinct_model: Literal["warn", "strict"]
    variants: _PositiveInt
    min_confidence: BasisPoints
    on_low_confidence: Literal["record", "escalate"]
    on_injection: Literal["open", "fail", "record"]
    max_evidence_tokens: _PositiveInt
    token_budget: _PositiveInt


class EffectiveAuditPolicy(ContractModel):
    sample_rate: BasisPoints
    window_days: _PositiveInt
    floor_per_window: _NonNegativeInt
    new_agent_first_n: _NonNegativeInt
    flagged_rate: BasisPoints


class EffectivePolicy(ContractModel):
    workspace: WorkspaceConfig
    judge: EffectiveJudgePolicy
    rubric: RubricConfig
    assessment: AssessmentConfig
    evidence: EvidenceConfig
    provenance: ProvenanceConfig
    readback: ReadbackConfig
    budget: BudgetConfig
    escalation: EscalationConfig
    followup: FollowupConfig
    policy: PolicyConfig
    audit: EffectiveAuditPolicy
    calibration: CalibrationConfig
    independence: IndependenceConfig
    sandbox: SandboxConfig


class EffectiveTaskPolicy(ContractModel):
    budget: Budget
    provenance: Literal["optional", "required", "retained"]
    audit: AuditPolicy
    followup: FollowupPolicy
    readback_expected_within: DurationText


ConfigLayerValue: TypeAlias = ExtractedValue


class ConfigLayers(ContractModel):
    file: FrozenMapping[str, ConfigLayerValue] = Field(default_factory=dict)
    environment: FrozenMapping[str, ConfigLayerValue] = Field(default_factory=dict)
    cli: FrozenMapping[str, ConfigLayerValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_flat_known_leaves(self) -> Self:
        for layer in (self.file, self.environment, self.cli):
            for key in layer:
                if key not in CONFIG_LEAVES:
                    raise ValueError(f"unknown configuration leaf: {key}")
        return self


class LoadedConfig(ContractModel):
    config: AssayConfig
    effective_policy: EffectivePolicy
    task_policy: EffectiveTaskPolicy
    source_by_leaf: FrozenMapping[str, PolicySource]


CONFIG_LEAVES: Final[tuple[str, ...]] = (
    "actor",
    "workspace.mode",
    "workspace.trust_tier",
    "identity.require_signature",
    "identity.allowed_signers",
    "identity.trusted_keys",
    "dod.trusted_root",
    "dod.trusted_ref",
    "judge.provider",
    "judge.model",
    "judge.base_url",
    "judge.distinct_model",
    "judge.variants",
    "judge.min_confidence",
    "judge.on_low_confidence",
    "judge.on_injection",
    "judge.max_evidence_tokens",
    "judge.token_budget",
    "rubric.always_run",
    "assessment.max_retries",
    "assessment.escalate_after",
    "evidence.time_tolerance",
    "evidence.undeclared",
    "evidence.max_extract_bytes",
    "evidence.max_snapshot_bytes",
    "provenance.mode",
    "provenance.max_bytes",
    "readback.expected_within",
    "resolvers.https.allow_hosts",
    "resolvers.credentials",
    "budget.tokens",
    "budget.wallclock_minutes",
    "budget.cost",
    "budget.on_breach",
    "escalation.deadline",
    "escalation.default",
    "followup.allowed",
    "followup.require_signoff",
    "policy.max_rework",
    "policy.min_n",
    "scorecard.weights.first_pass_acceptance",
    "scorecard.weights.post_acceptance_failure",
    "scorecard.weights.cost_ratio",
    "scorecard.weights.latency_ratio",
    "scorecard.weights.rubric_score",
    "scorecard.weights.protocol_adherence",
    "scorecard.count_deadline_defaults",
    "audit.sample_rate",
    "audit.window_days",
    "audit.floor_per_window",
    "audit.new_agent_first_n",
    "audit.flagged_rate",
    "calibration.signal_window",
    "independence.process",
    "sandbox.runner",
    "sandbox.timeout",
    "sandbox.memory_mb",
    "sandbox.allow_unisolated",
    "store.path",
    "store.inline_max_bytes",
    "store.busy_timeout",
    "signing.backend",
    "signing.key_dir",
    "mcp.transport",
    "mcp.http.bind",
    "redaction.patterns",
    "telemetry.otel",
)

RESERVED_SECRET_ENVIRONMENT_NAMES: Final[tuple[str, str]] = (
    "ASSAY_SIGNING_KEY",
    "ASSAY_MCP_TOKEN_<ROLE>",
)


def _environment_name(leaf: str) -> str:
    return (
        "ASSAY_ACTOR" if leaf == "actor" else f"ASSAY_{leaf.replace('.', '_').upper()}"
    )


_environment_names = {leaf: _environment_name(leaf) for leaf in CONFIG_LEAVES}
if len(_environment_names) != len(set(_environment_names.values())):
    raise RuntimeError("configuration leaves collide after environment-name conversion")
CONFIG_ENVIRONMENT_NAMES: Final[Mapping[str, str]] = MappingProxyType(
    _environment_names
)


def environment_name_for_leaf(leaf: str) -> EnvironmentName:
    """Return the canonical environment variable name for a known config leaf."""
    try:
        return CONFIG_ENVIRONMENT_NAMES[leaf]
    except KeyError as error:
        raise ValueError("unknown configuration leaf") from error


_DEFAULT_CONFIG: Final[dict[str, object]] = {
    "actor": None,
    "workspace": {"mode": "persistent", "trust_tier": "co-located"},
    "identity": {
        "require_signature": [],
        "allowed_signers": None,
        "trusted_keys": None,
    },
    "dod": {"trusted_root": None, "trusted_ref": None},
    "judge": {
        "provider": None,
        "model": None,
        "base_url": None,
        "distinct_model": "warn",
        "variants": 2,
        "min_confidence": Decimal("0.6"),
        "on_low_confidence": "record",
        "on_injection": "open",
        "max_evidence_tokens": 32_000,
        "token_budget": 250_000,
    },
    "rubric": {"always_run": False},
    "assessment": {"max_retries": 2, "escalate_after": 3},
    "evidence": {
        "time_tolerance": "5m",
        "undeclared": "accept",
        "max_extract_bytes": 10_485_760,
        "max_snapshot_bytes": 1_048_576,
    },
    "provenance": {"mode": "optional", "max_bytes": 8_388_608},
    "readback": {"expected_within": "24h"},
    "resolvers": {"https": {"allow_hosts": []}, "credentials": {}},
    "budget": {
        "tokens": None,
        "wallclock_minutes": None,
        "cost": None,
        "on_breach": "escalate",
    },
    "escalation": {"deadline": "72h", "default": "reject"},
    "followup": {"allowed": False, "require_signoff": False},
    "policy": {"max_rework": 2, "min_n": 5},
    "scorecard": {
        "weights": {
            "first_pass_acceptance": 1,
            "post_acceptance_failure": 1,
            "cost_ratio": 1,
            "latency_ratio": 1,
            "rubric_score": 1,
            "protocol_adherence": 1,
        },
        "count_deadline_defaults": False,
    },
    "audit": {
        "sample_rate": Decimal("0.05"),
        "window_days": 30,
        "floor_per_window": 1,
        "new_agent_first_n": 3,
        "flagged_rate": Decimal("0.5"),
    },
    "calibration": {"signal_window": "30d"},
    "independence": {"process": "strict"},
    "sandbox": {
        "runner": "subprocess",
        "timeout": "60s",
        "memory_mb": 512,
        "allow_unisolated": False,
    },
    "store": {
        "path": ".assay/assay.db",
        "inline_max_bytes": 1_048_576,
        "busy_timeout": "5s",
    },
    "signing": {"backend": "file", "key_dir": ".assay/keys"},
    "mcp": {"transport": "stdio", "http": {"bind": "127.0.0.1"}},
    "redaction": {"patterns": list(BUILTIN_SECRET_PATTERNS)},
    "telemetry": {"otel": False},
}


def config_default_values() -> dict[str, object]:
    """Return a detached copy of the AD §7.16 source-form defaults."""
    return copy.deepcopy(_DEFAULT_CONFIG)


def _nested_value(root: Mapping[str, object], dotted: str) -> object:
    current: object = root
    for component in dotted.split("."):
        if not isinstance(current, Mapping):
            raise TypeError(f"default path is not a mapping: {dotted}")
        current = current[component]
    return current


_DEFAULT_LEAVES: Final[Mapping[str, object]] = MappingProxyType(
    {leaf: _nested_value(_DEFAULT_CONFIG, leaf) for leaf in CONFIG_LEAVES}
)
_RATE_LEAVES: Final[frozenset[str]] = frozenset(
    {"judge.min_confidence", "audit.sample_rate", "audit.flagged_rate"}
)
_TASK_LEAF_FIELDS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "budget.tokens": ("budget", "tokens"),
        "budget.wallclock_minutes": ("budget", "wallclock_minutes"),
        "budget.cost": ("budget", "cost"),
        "provenance.mode": ("provenance",),
        "audit.sample_rate": ("audit_sample_rate",),
        "followup.allowed": ("followup_allowed",),
        "readback.expected_within": ("readback_expected_within",),
    }
)


def _rate_to_basis_points(value: object) -> int:
    if isinstance(value, bool | float):
        raise PydanticCustomError(
            "decimal_input",
            "rate must be an exact decimal from zero to one",
        )
    if isinstance(value, DecimalLexeme):
        decimal = Decimal(value.text)
    elif isinstance(value, Decimal):
        decimal = value
    elif isinstance(value, int):
        if value not in {0, 1}:
            raise ValueError("integer rates are zero or one at the input boundary")
        decimal = Decimal(value)
    else:
        raise PydanticCustomError(
            "decimal_input",
            "rate must be a typed decimal or integer zero/one",
        )
    if not decimal.is_finite() or decimal < 0 or decimal > 1:
        raise ValueError("rate must be in the inclusive range zero to one")
    exponent = decimal.as_tuple().exponent
    assert isinstance(exponent, int)
    if max(0, -exponent) > 4:
        raise ValueError("rate supports at most four fractional digits")
    scaled = decimal * 10_000
    if scaled != scaled.to_integral_value():
        raise ValueError("rate is not exactly representable in basis points")
    return validate_canonical_integer(int(scaled))


def _task_value(
    task_overrides: NormalizedTaskPolicyOverrides,
    leaf: str,
) -> object | None:
    path = _TASK_LEAF_FIELDS.get(leaf)
    if path is None:
        return None
    value: object = task_overrides
    for component in path:
        if value is None:
            return None
        value = getattr(value, component)
    return value


def _assign_nested(root: dict[str, object], dotted: str, value: object) -> None:
    components = dotted.split(".")
    current = root
    for component in components[:-1]:
        child = current.setdefault(component, {})
        if not isinstance(child, dict):
            raise TypeError(f"configuration path collides: {dotted}")
        current = child
    current[components[-1]] = value


def resolve_config(
    layers: ConfigLayers,
    *,
    task_overrides: NormalizedTaskPolicyOverrides | None = None,
) -> LoadedConfig:
    """Resolve already-parsed layers without reading files, environment, or secrets."""
    from assay.contract.entities import AuditPolicy, Budget, FollowupPolicy

    EffectiveTaskPolicy.model_rebuild(
        _types_namespace={
            "AuditPolicy": AuditPolicy,
            "Budget": Budget,
            "FollowupPolicy": FollowupPolicy,
        }
    )
    task = task_overrides or NormalizedTaskPolicyOverrides()
    resolved: dict[str, object] = {}
    source_by_leaf: dict[str, PolicySource] = {}

    for leaf in CONFIG_LEAVES:
        task_value = _task_value(task, leaf)
        candidates: tuple[tuple[PolicySource, bool, object | None], ...] = (
            ("cli", leaf in layers.cli, layers.cli.get(leaf)),
            ("environment", leaf in layers.environment, layers.environment.get(leaf)),
            ("task", task_value is not None, task_value),
            ("file", leaf in layers.file, layers.file.get(leaf)),
            ("builtin", True, _DEFAULT_LEAVES[leaf]),
        )
        for source, present, candidate in candidates:
            if present:
                try:
                    value = (
                        _rate_to_basis_points(candidate)
                        if leaf in _RATE_LEAVES
                        and source != "task"
                        and candidate is not None
                        else candidate
                    )
                except ValueError as error:
                    error_type = (
                        error
                        if isinstance(error, PydanticCustomError)
                        else PydanticCustomError("value_error", str(error))
                    )
                    line_error = InitErrorDetails(
                        type=error_type,
                        loc=tuple(leaf.split(".")),
                        input=candidate,
                    )
                    raise ValidationError.from_exception_data(
                        AssayConfig.__name__,
                        [line_error],
                    ) from error
                _assign_nested(resolved, leaf, value)
                source_by_leaf[leaf] = source
                break

    config = AssayConfig.model_validate(resolved)
    effective_policy = EffectivePolicy(
        workspace=config.workspace,
        judge=EffectiveJudgePolicy(
            provider=config.judge.provider,
            model=config.judge.model,
            base_url_origin=config.judge.base_url,
            distinct_model=config.judge.distinct_model,
            variants=config.judge.variants,
            min_confidence=config.judge.min_confidence,
            on_low_confidence=config.judge.on_low_confidence,
            on_injection=config.judge.on_injection,
            max_evidence_tokens=config.judge.max_evidence_tokens,
            token_budget=config.judge.token_budget,
        ),
        rubric=config.rubric,
        assessment=config.assessment,
        evidence=config.evidence,
        provenance=config.provenance,
        readback=config.readback,
        budget=config.budget,
        escalation=config.escalation,
        followup=config.followup,
        policy=config.policy,
        audit=EffectiveAuditPolicy(
            sample_rate=config.audit.sample_rate,
            window_days=config.audit.window_days,
            floor_per_window=config.audit.floor_per_window,
            new_agent_first_n=config.audit.new_agent_first_n,
            flagged_rate=config.audit.flagged_rate,
        ),
        calibration=config.calibration,
        independence=config.independence,
        sandbox=config.sandbox,
    )
    task_policy = EffectiveTaskPolicy(
        budget=Budget(
            tokens=config.budget.tokens,
            wallclock_minutes=config.budget.wallclock_minutes,
            cost=config.budget.cost,
        ),
        provenance=config.provenance.mode,
        audit=AuditPolicy(sample_rate=config.audit.sample_rate),
        followup=FollowupPolicy(allowed=config.followup.allowed),
        readback_expected_within=config.readback.expected_within,
    )
    return LoadedConfig(
        config=config,
        effective_policy=effective_policy,
        task_policy=task_policy,
        source_by_leaf=source_by_leaf,
    )


__all__ = [
    "BUILTIN_SECRET_PATTERNS",
    "CONFIG_ENVIRONMENT_NAMES",
    "CONFIG_LEAVES",
    "RESERVED_SECRET_ENVIRONMENT_NAMES",
    "AssayConfig",
    "AssessmentConfig",
    "AuditConfig",
    "BudgetConfig",
    "BudgetInput",
    "CalibrationConfig",
    "ConfigLayerValue",
    "ConfigLayers",
    "DodConfig",
    "EffectiveAuditPolicy",
    "EffectiveJudgePolicy",
    "EffectivePolicy",
    "EffectiveTaskPolicy",
    "EnvironmentName",
    "EscalationConfig",
    "EvidenceConfig",
    "FollowupConfig",
    "HttpsResolverConfig",
    "IdentityConfig",
    "IndependenceConfig",
    "JudgeConfig",
    "LoadedConfig",
    "McpConfig",
    "McpHttpConfig",
    "NormalizedTaskPolicyOverrides",
    "PolicyConfig",
    "PolicySource",
    "ProvenanceConfig",
    "ReadbackConfig",
    "RedactionConfig",
    "ResolverConfig",
    "RubricConfig",
    "SandboxConfig",
    "ScorecardConfig",
    "ScorecardWeights",
    "SigningBackend",
    "SigningConfig",
    "StoreConfig",
    "TelemetryConfig",
    "TrustTier",
    "WorkspaceConfig",
    "WorkspaceMode",
    "config_default_values",
    "environment_name_for_leaf",
    "resolve_config",
]
