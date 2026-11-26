"""Pure task-file normalization and immutable template resolution."""

from __future__ import annotations

import importlib.metadata
import importlib.resources
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import jmespath  # type: ignore[import-untyped]
from pydantic import ValidationError

from assay._internal.cel import (
    build_type_environment,
    has_dynamic_dependency,
    references_root,
    rewrite_expression,
    validate_matches_contract,
)
from assay.actors import Actor
from assay.checks import CheckRunner
from assay.config.models import (
    ConfigLayers,
    NormalizedTaskPolicyOverrides,
    PolicySource,
    resolve_config,
)
from assay.contract.assertions import (
    PortableCelArtifact,
    domain_digest,
)
from assay.contract.dod import (
    CanonicalTaskFile,
    CriterionInput,
    NormalizedRegistration,
    ResolvedTemplate,
    ShorthandTaskFile,
    TaskFile,
    TemplateReference,
    TemplateRegistry,
    _decode_task_file_document,
    validation_failed_from_pydantic,
)
from assay.contract.entities import (
    CompiledCriterion,
    ContextBinding,
    Criterion,
    DefinitionOfDone,
    DodCompilation,
    EvidenceAlias,
    GuardDependencyPlan,
    ReadbackContract,
    ReadbackSourceDecl,
    SourceDecl,
    Task,
    TaskPolicySources,
)
from assay.contract.primitives import JsonValue, TaskId
from assay.contract.standards import (
    compilation_digest,
    dod_body,
    dod_body_hash,
    standard_identity,
    template_body_hash,
)
from assay.errors import (
    ConfigurationError,
    InputError,
    StateConflict,
    ValidationFailed,
)

_CEL_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PLACEHOLDER = re.compile(r"\{([^{}]+)\}")
_ARTIFACT_PREFIX = b"ASSAY-CEL-ARTIFACT-V1\x00"
_RESERVED_ROOTS = frozenset({"context", "outcome", "task", "proposal", "committed"})
_CEL_WORDS = frozenset(
    {
        "all",
        "as",
        "bool",
        "bytes",
        "contains",
        "double",
        "duration",
        "dyn",
        "else",
        "endsWith",
        "exists",
        "exists_one",
        "false",
        "filter",
        "has",
        "if",
        "in",
        "int",
        "list",
        "map",
        "matches",
        "null",
        "size",
        "startsWith",
        "string",
        "timestamp",
        "true",
        "uint",
    }
)


class _NormalizationFault(Exception):
    def __init__(self, kind: str, pointer: str = "/document") -> None:
        super().__init__(kind)
        self.kind = kind
        self.pointer = pointer


def _validation_fault(kind: str, pointer: str = "/document") -> ValidationFailed:
    return ValidationFailed(
        "validation_failed",
        field=pointer,
        context={
            "error_count": 1,
            "errors": ({"pointer": pointer, "type": kind},),
        },
    )


def _utf8_sorted(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(set(values), key=lambda item: item.encode("utf-8")))


def _load_canonical_template(
    text: str,
    *,
    reference: TemplateReference,
    source: Literal["builtin", "entry-point"],
) -> ResolvedTemplate:
    task_file = load_task_file(text)
    if not isinstance(task_file.root, CanonicalTaskFile):
        raise TypeError("templates must use canonical task-file form")
    document = task_file.root
    if document.dod.extends is not None:
        raise _NormalizationFault("nested_extends", "/document/dod/extends")
    resolved = ResolvedTemplate(
        reference=reference,
        document=document,
        source=source,
        body_sha256=template_body_hash(document),
    )
    return resolved


class _ImmutableTemplateCache:
    def __init__(self) -> None:
        self._body_by_reference: dict[tuple[str, str], str] = {}

    def remember(self, template: ResolvedTemplate) -> ResolvedTemplate:
        key = (template.reference.ref, template.reference.version)
        previous = self._body_by_reference.setdefault(key, template.body_sha256)
        if previous != template.body_sha256:
            raise StateConflict(
                "state_conflict",
                context={"conflict": "template_body"},
            )
        return template


class MappingTemplateRegistry(_ImmutableTemplateCache):
    """Deterministic in-memory registry used by hosts and contract tests."""

    def __init__(self, documents: Mapping[str, str]) -> None:
        super().__init__()
        self._documents = documents

    def resolve(self, reference: TemplateReference) -> ResolvedTemplate:
        try:
            text = self._documents[reference.text]
        except KeyError:
            raise ConfigurationError(
                "pack_not_found",
                context={"pack": reference.ref.split("/", 1)[0]},
            ) from None
        source: Literal["builtin", "entry-point"] = (
            "builtin" if reference.is_builtin else "entry-point"
        )
        return self.remember(
            _load_canonical_template(
                text,
                reference=reference,
                source=source,
            )
        )


class PackageTemplateRegistry(_ImmutableTemplateCache):
    """Resolve shipped templates and ``assay.packs`` package entry points."""

    def __init__(
        self,
        *,
        builtin_root: Traversable | Path | None = None,
        entry_points: Sequence[importlib.metadata.EntryPoint] | None = None,
    ) -> None:
        super().__init__()
        self._builtin_root = (
            builtin_root
            if builtin_root is not None
            else importlib.resources.files("assay").joinpath("packs")
        )
        discovered = (
            tuple(importlib.metadata.entry_points(group="assay.packs"))
            if entry_points is None
            else tuple(entry_points)
        )
        self._entry_points = {entry.name: entry for entry in discovered}
        if len(self._entry_points) != len(discovered):
            raise ValueError("assay.packs entry-point names must be unique")

    def resolve(self, reference: TemplateReference) -> ResolvedTemplate:
        source: Literal["builtin", "entry-point"]
        if reference.is_builtin:
            _, domain, name = reference.ref.split("/")
            path = self._builtin_root.joinpath(
                domain,
                name,
                f"{reference.version}.yaml",
            )
            source = "builtin"
        else:
            pack, name = reference.ref.split("/")
            try:
                entry_point = self._entry_points[pack]
            except KeyError:
                raise ConfigurationError(
                    "pack_not_found",
                    context={"pack": pack},
                ) from None
            source = "entry-point"
        try:
            if not reference.is_builtin:
                module = entry_point.load()
                path = importlib.resources.files(module).joinpath(
                    name,
                    f"{reference.version}.yaml",
                )
            text = path.read_text(encoding="utf-8")
        except (ModuleNotFoundError, OSError):
            raise ConfigurationError(
                "pack_not_found",
                context={"pack": reference.ref.split("/", 1)[0]},
            ) from None
        return self.remember(
            _load_canonical_template(
                text,
                reference=reference,
                source=source,
            )
        )


def load_task_file(document: str) -> TaskFile:
    """Parse one task document with the shared hardened YAML loader."""
    decoded = _decode_task_file_document(document)
    if not isinstance(decoded, Mapping):
        raise _validation_fault("model_type")
    if "config" in decoded:
        raise _validation_fault("config_map_forbidden", "/document/config")
    dotted_policy = next(
        (
            key
            for key in decoded
            if isinstance(key, str)
            and any(
                key.startswith(f"{policy}.")
                for policy in ("budget", "provenance", "audit", "followup")
            )
        ),
        None,
    )
    if dotted_policy is not None:
        root = dotted_policy.split(".", 1)[0]
        kind = "duplicate_policy" if root in decoded else "dotted_policy_forbidden"
        raise _validation_fault(kind, "/document")
    try:
        return TaskFile.model_validate(decoded)
    except ValidationError as error:
        raise validation_failed_from_pydantic(error) from None


def _expand_shorthand(task_file: ShorthandTaskFile) -> CanonicalTaskFile:
    value = task_file.model_dump(
        mode="python",
        by_alias=True,
        exclude_unset=True,
        exclude={"definition_of_done"},
    )
    value["dod"] = {
        "reason": "initial registration",
        "criteria": task_file.definition_of_done,
    }
    return CanonicalTaskFile.model_validate(value)


def _merge_criteria(
    base: Sequence[object],
    override: Sequence[object],
) -> list[object]:
    merged = list(base)
    positions: dict[object, int] = {}
    for index, item in enumerate(merged):
        if not isinstance(item, Mapping) or "id" not in item:
            raise ValueError("template criterion is malformed")
        identifier = item["id"]
        if identifier in positions:
            raise ValueError("template criterion identifiers must be unique")
        positions[identifier] = index
    seen: set[object] = set()
    for item in override:
        if not isinstance(item, Mapping) or "id" not in item:
            raise ValueError("task criterion is malformed")
        identifier = item["id"]
        if identifier in seen:
            raise ValueError("task criterion identifiers must be unique")
        seen.add(identifier)
        if identifier in positions:
            merged[positions[identifier]] = item
        else:
            positions[identifier] = len(merged)
            merged.append(item)
    return merged


def _deep_merge(
    base: object, override: object, *, path: tuple[str, ...] = ()
) -> object:
    if isinstance(base, Mapping) and isinstance(override, Mapping):
        merged = dict(base)
        for key, value in override.items():
            if (
                path == ("dod",)
                and key == "criteria"
                and key in merged
                and isinstance(merged[key], Sequence)
                and isinstance(value, Sequence)
            ):
                merged[key] = _merge_criteria(merged[key], value)
            elif key in merged:
                merged[key] = _deep_merge(
                    merged[key],
                    value,
                    path=(*path, str(key)),
                )
            else:
                merged[key] = value
        return merged
    return override


def _merge_template(
    task_file: CanonicalTaskFile,
    template: ResolvedTemplate | None,
) -> CanonicalTaskFile:
    task_value = task_file.model_dump(
        mode="python",
        by_alias=True,
        exclude_unset=True,
    )
    merged: object
    if template is None:
        merged = task_value
    else:
        template_value = template.document.model_dump(
            mode="python",
            by_alias=True,
            exclude_unset=True,
            exclude={"task"},
        )
        merged = _deep_merge(template_value, task_value)
    if not isinstance(merged, dict):
        raise TypeError("task files are mappings")
    dod = merged.get("dod")
    if not isinstance(dod, Mapping):
        raise TypeError("canonical task document requires dod")
    normalized_dod = dict(dod)
    normalized_dod.pop("extends", None)
    merged["dod"] = normalized_dod
    return CanonicalTaskFile.model_validate(merged)


def _normalize_source(source: SourceDecl) -> SourceDecl:
    if source.mutable is not None:
        return source
    scheme = source.source.split(":", 1)[0]
    return source.model_copy(update={"mutable": scheme == "https"})


def _normalize_readback_source(source: ReadbackSourceDecl) -> ReadbackSourceDecl:
    if source.mutable is not None:
        return source
    scheme = source.source.split(":", 1)[0]
    return source.model_copy(update={"mutable": scheme == "https"})


def _basis_points(value: str) -> int:
    decimal = Decimal(value)
    if decimal < 0 or decimal > 1:
        raise ValueError("rate must be between zero and one")
    exponent = decimal.as_tuple().exponent
    assert isinstance(exponent, int)
    if max(0, -exponent) > 4:
        raise ValueError("rate supports at most four fractional digits")
    scaled = decimal * 10_000
    if scaled != scaled.to_integral_value():
        raise ValueError("rate is not exactly representable in basis points")
    return int(scaled)


def _recorded_criterion(value: CriterionInput) -> Criterion:
    return Criterion.model_validate(
        {
            "id": value.id,
            "check": value.check,
            "assert": value.assert_,
            "rubric": value.rubric,
            "threshold": (
                None if value.threshold is None else _basis_points(value.threshold)
            ),
            "evidence": value.evidence,
            "gating": value.gating,
            "binding": value.binding,
            "when": value.when,
            "min_state": value.min_state,
            "on_timeout": value.on_timeout,
            "deadline": value.deadline,
            "runner": value.runner,
            "runner_sha256": value.runner_sha256,
        }
    )


def _policy_overrides(task_file: CanonicalTaskFile) -> NormalizedTaskPolicyOverrides:
    value: dict[str, object] = {}
    if task_file.budget is not None:
        budget = task_file.budget.model_dump(mode="python", exclude_unset=True)
        if budget:
            value["budget"] = budget
    if task_file.provenance is not None:
        value["provenance"] = task_file.provenance
    if task_file.audit is not None and task_file.audit.sample_rate is not None:
        value["audit_sample_rate"] = _basis_points(task_file.audit.sample_rate)
    if task_file.followup is not None and task_file.followup.allowed is not None:
        value["followup_allowed"] = task_file.followup.allowed
    if (
        task_file.dod.readback is not None
        and task_file.dod.readback.expected_within is not None
    ):
        value["readback_expected_within"] = task_file.dod.readback.expected_within
    return NormalizedTaskPolicyOverrides.model_validate(value)


def _alias_names(
    task_file: CanonicalTaskFile,
    criteria: Sequence[Criterion],
    *,
    retained_provenance: bool,
) -> tuple[EvidenceAlias, ...]:
    names: list[str] = list(task_file.dod.evidence)
    for criterion in criteria:
        names.extend(name for name in criterion.evidence if name not in names)
    if task_file.dod.readback is not None:
        names.extend(
            name for name in task_file.dod.readback.evidence if name not in names
        )
    aliases: list[EvidenceAlias] = []
    alias_to_original: dict[str, str] = {}
    for original in names:
        alias = original.replace("-", "_")
        if _CEL_IDENTIFIER.fullmatch(alias) is None:
            raise _NormalizationFault(
                "reserved_name",
                "/document/dod/evidence",
            )
        if alias in _RESERVED_ROOTS or alias in _CEL_WORDS:
            raise _NormalizationFault(
                "reserved_name",
                "/document/dod/evidence",
            )
        if alias == "provenance" and not retained_provenance:
            raise _NormalizationFault(
                "reserved_name",
                "/document/dod/evidence",
            )
        previous = alias_to_original.setdefault(alias, original)
        if previous != original:
            raise _NormalizationFault(
                "alias_collision",
                "/document/dod/evidence",
            )
        aliases.append(EvidenceAlias(original=original, alias=alias))
    return tuple(aliases)


def _compile_expression(
    source: str,
    *,
    evidence_aliases: Sequence[EvidenceAlias],
    context_identifiers: Sequence[str],
    readback: bool,
    runner: CheckRunner,
    pointer: str,
) -> PortableCelArtifact:
    aliases = tuple(item.alias for item in evidence_aliases)
    environment = build_type_environment(
        expression_kind="readback" if readback else "assert",
        evidence_identifiers=aliases,
        context_identifiers=() if readback else tuple(context_identifiers),
    )
    try:
        rewritten = (
            source
            if readback
            else rewrite_expression(source, evidence=tuple(evidence_aliases))
        )
        artifact = runner.compile(rewritten, environment)
    except (RuntimeError, ValueError) as error:
        message = str(error)
        if "Syntax error" in message:
            kind = "cel_syntax"
        elif "undeclared reference" in message:
            kind = "cel_unknown_root"
        elif "dynamic dependency" in message:
            kind = "dynamic_dependency"
        elif ".matches(" in source and "Invalid string literal" in message:
            kind = "matches_pattern"
        else:
            kind = "cel_type"
        raise _NormalizationFault(kind, pointer) from None
    try:
        validate_matches_contract(artifact)
    except (re.error, ValueError):
        raise _NormalizationFault("matches_pattern", pointer) from None
    dependency_roots = (
        ("proposal", "committed")
        if readback
        else (*aliases, "context", "outcome", "task")
    )
    if has_dynamic_dependency(artifact, dependency_roots):
        raise _NormalizationFault("dynamic_dependency", pointer)
    if source == artifact.source and rewritten == artifact.rewritten:
        return artifact
    value = artifact.model_dump(
        mode="json",
        by_alias=True,
        exclude={"artifact_digest"},
    )
    value["source"] = source
    value["rewritten"] = rewritten
    value["artifact_digest"] = domain_digest(_ARTIFACT_PREFIX, value)
    return PortableCelArtifact.model_validate(value)


@dataclass(frozen=True)
class _ContextDependencies:
    evidence: frozenset[str]
    context: frozenset[str]


def _context_dependency_graph(
    context: Mapping[str, ContextBinding],
    aliases: Mapping[str, str],
) -> tuple[dict[str, _ContextDependencies], tuple[str, ...]]:
    graph: dict[str, _ContextDependencies] = {}
    for name, binding in context.items():
        if _CEL_IDENTIFIER.fullmatch(name) is None:
            raise ValueError("context names must be CEL identifiers")
        evidence: set[str] = set()
        context_dependencies: set[str] = set()
        if binding.resolver == "https":
            assert binding.url is not None
            parsed = urlsplit(binding.url)
            if (
                parsed.scheme != "https"
                or parsed.hostname is None
                or "{" in parsed.netloc
                or "}" in parsed.netloc
            ):
                raise _NormalizationFault(
                    "value_error",
                    f"/document/dod/context/{name}/url",
                )
            for placeholder in _PLACEHOLDER.findall(binding.url):
                root = placeholder.split(".", 1)[0]
                if root == "context":
                    parts = placeholder.split(".")
                    if len(parts) < 2:
                        raise ValueError("context interpolation requires a member")
                    context_dependencies.add(parts[1])
                elif root in aliases:
                    evidence.add(aliases[root])
                elif root == "provenance":
                    raise _NormalizationFault(
                        "provenance_reference",
                        "/document/dod/context",
                    )
                else:
                    raise ValueError("context interpolation has an unknown root")
            if binding.url.count("{") != binding.url.count("}"):
                raise ValueError("context interpolation braces are not balanced")
        if binding.select is not None:
            try:
                jmespath.compile(binding.select)
            except jmespath.exceptions.JMESPathError:
                raise _NormalizationFault(
                    "value_error",
                    f"/document/dod/context/{name}/select",
                ) from None
        graph[name] = _ContextDependencies(
            evidence=frozenset(evidence),
            context=frozenset(context_dependencies),
        )

    indegree = {name: 0 for name in graph}
    children: dict[str, set[str]] = {name: set() for name in graph}
    for name, relation in graph.items():
        for dependency in relation.context:
            if dependency not in graph:
                raise ValueError("context dependency is not declared")
            indegree[name] += 1
            children[dependency].add(name)
    ready = sorted(
        (name for name, degree in indegree.items() if degree == 0),
        key=lambda item: item.encode("utf-8"),
    )
    order: list[str] = []
    while ready:
        name = ready.pop(0)
        order.append(name)
        for child in sorted(children[name], key=lambda item: item.encode("utf-8")):
            indegree[child] -= 1
            if indegree[child] == 0:
                ready.append(child)
                ready.sort(key=lambda item: item.encode("utf-8"))
    if len(order) != len(graph):
        raise _NormalizationFault("cycle", "/document/dod/context")
    return graph, tuple(order)


def _context_closure(
    roots: Iterable[str],
    graph: Mapping[str, _ContextDependencies],
    order: Sequence[str],
) -> tuple[tuple[str, ...], frozenset[str]]:
    needed: set[str] = set()
    pending = list(roots)
    while pending:
        name = pending.pop()
        if name not in graph:
            raise ValueError("expression references unknown context")
        if name in needed:
            continue
        needed.add(name)
        pending.extend(graph[name].context)
    context_order = tuple(name for name in order if name in needed)
    evidence = frozenset(
        evidence_name for name in needed for evidence_name in graph[name].evidence
    )
    return context_order, evidence


def _compiled_criteria(
    criteria: Sequence[Criterion],
    *,
    aliases: Sequence[EvidenceAlias],
    context: Mapping[str, ContextBinding],
    runner: CheckRunner,
) -> tuple[CompiledCriterion, ...]:
    original_by_alias = {item.alias: item.original for item in aliases}
    context_graph, context_order = _context_dependency_graph(
        context,
        original_by_alias,
    )
    compiled: list[CompiledCriterion] = []
    for index, criterion in enumerate(criteria):
        criterion_pointer = f"/document/dod/criteria/{index}"
        criterion_aliases = tuple(
            item for item in aliases if item.original in criterion.evidence
        )
        assertion = (
            _compile_expression(
                criterion.assert_,
                evidence_aliases=criterion_aliases,
                context_identifiers=tuple(context),
                readback=False,
                runner=runner,
                pointer=f"{criterion_pointer}/assert",
            )
            if criterion.check == "deterministic"
            and criterion.runner is None
            and criterion.assert_ is not None
            else None
        )
        guard = (
            _compile_expression(
                criterion.when,
                evidence_aliases=criterion_aliases,
                context_identifiers=tuple(context),
                readback=False,
                runner=runner,
                pointer=f"{criterion_pointer}/when",
            )
            if criterion.when is not None
            else None
        )
        guard_context_roots = () if guard is None else guard.direct_context_roots
        assertion_context_roots = (
            () if assertion is None else assertion.direct_context_roots
        )
        stage_a_context, stage_a_context_evidence = _context_closure(
            guard_context_roots,
            context_graph,
            context_order,
        )
        guard_evidence = frozenset(
            original_by_alias[name]
            for name in (() if guard is None else guard.direct_evidence_roots)
        )
        stage_a_evidence = guard_evidence | stage_a_context_evidence
        stage_b_context_all, stage_b_context_evidence = _context_closure(
            assertion_context_roots,
            context_graph,
            context_order,
        )
        declared = frozenset(criterion.evidence)
        if not (stage_a_evidence | stage_b_context_evidence) <= declared:
            kind = (
                "guard_stage_b_dependency" if guard is not None else "cel_unknown_root"
            )
            raise _NormalizationFault(kind, criterion_pointer)
        stage_b_context = tuple(
            name for name in stage_b_context_all if name not in stage_a_context
        )
        stage_b_evidence = (declared | stage_b_context_evidence) - stage_a_evidence
        dependencies = GuardDependencyPlan(
            criterion_id=criterion.id,
            guard_evidence_roots=_utf8_sorted(guard_evidence),
            guard_context_roots=guard_context_roots,
            stage_a_evidence=_utf8_sorted(stage_a_evidence),
            stage_a_context_order=stage_a_context,
            stage_b_evidence=_utf8_sorted(stage_b_evidence),
            stage_b_context_order=stage_b_context,
        )
        compiled.append(
            CompiledCriterion(
                criterion=criterion,
                assertion=assertion,
                guard=guard,
                guard_dependencies=dependencies,
            )
        )
    return tuple(compiled)


def _policy_sources(
    source_by_leaf: Mapping[str, PolicySource],
) -> TaskPolicySources:
    return TaskPolicySources(
        budget_tokens=source_by_leaf["budget.tokens"],
        budget_wallclock_minutes=source_by_leaf["budget.wallclock_minutes"],
        budget_cost=source_by_leaf["budget.cost"],
        provenance=source_by_leaf["provenance.mode"],
        audit_sample_rate=source_by_leaf["audit.sample_rate"],
        followup_allowed=source_by_leaf["followup.allowed"],
        readback_expected_within=source_by_leaf["readback.expected_within"],
    )


def _normalize_task_file(
    document: str,
    *,
    task_id_override: TaskId | None,
    actor: Actor,
    next_version: int,
    recorded_at: datetime,
    template_registry: TemplateRegistry,
    config_layers: ConfigLayers,
    runner: CheckRunner,
) -> NormalizedRegistration:
    """Normalize task YAML without I/O, persistence, or policy parser defaults."""
    loaded_file = load_task_file(document).root
    task_file = (
        _expand_shorthand(loaded_file)
        if isinstance(loaded_file, ShorthandTaskFile)
        else loaded_file
    )
    if (task_file.task is None) == (task_id_override is None):
        raise _NormalizationFault("task_id_xor", "/document/task")
    task_id = task_file.task if task_file.task is not None else task_id_override
    assert task_id is not None

    template = None
    if task_file.dod.extends is not None:
        try:
            reference = TemplateReference.from_string(task_file.dod.extends)
        except ValidationError as error:
            kind = error.errors(
                include_url=False,
                include_context=False,
                include_input=False,
            )[0]["type"]
            raise _NormalizationFault(kind, "/document/dod/extends") from None
        except ValueError:
            raise _NormalizationFault(
                "template_reference",
                "/document/dod/extends",
            ) from None
        template = template_registry.resolve(reference)
    merged = _merge_template(task_file, template)
    if not merged.dod.criteria:
        raise ValueError("normalized DoD requires at least one criterion")
    criteria = tuple(_recorded_criterion(item) for item in merged.dod.criteria)
    overrides = _policy_overrides(merged)
    resolved_config = resolve_config(config_layers, task_overrides=overrides)

    evidence = {
        name: _normalize_source(source) for name, source in merged.dod.evidence.items()
    }
    retained = resolved_config.task_policy.provenance == "retained"
    if retained != ("provenance" in evidence):
        requirement = "requires" if retained else "forbids"
        raise ValueError(
            f"effective provenance policy {requirement} provenance evidence"
        )
    if any("provenance" in criterion.evidence for criterion in criteria):
        raise _NormalizationFault(
            "provenance_reference",
            "/document/dod/criteria",
        )
    for index, criterion in enumerate(criteria):
        if (
            criterion.assert_ is not None
            and "provenance" in criterion.assert_
            and references_root(criterion.assert_, "provenance")
        ) or (
            criterion.when is not None
            and "provenance" in criterion.when
            and references_root(criterion.when, "provenance")
        ):
            raise _NormalizationFault(
                "provenance_reference",
                f"/document/dod/criteria/{index}",
            )

    readback = None
    if merged.dod.readback is not None:
        if "provenance" in merged.dod.readback.evidence or (
            "provenance" in merged.dod.readback.assert_
            and references_root(merged.dod.readback.assert_, "provenance")
        ):
            raise _NormalizationFault(
                "provenance_reference",
                "/document/dod/readback",
            )
        readback = ReadbackContract.model_validate(
            {
                "evidence": {
                    name: _normalize_readback_source(source)
                    for name, source in merged.dod.readback.evidence.items()
                },
                "assert": merged.dod.readback.assert_,
                "expected_within": (
                    resolved_config.task_policy.readback_expected_within
                ),
            }
        )
    if (merged.binding or any(item.binding for item in criteria)) and readback is None:
        raise _NormalizationFault(
            "binding_without_readback",
            "/document/dod/readback",
        )
    if any(item.runner is not None for item in criteria) and (
        resolved_config.effective_policy.sandbox.runner == "subprocess"
        and not resolved_config.effective_policy.sandbox.allow_unisolated
    ):
        raise _NormalizationFault(
            "unisolated_runner",
            "/document/dod/criteria",
        )

    aliases = _alias_names(
        merged,
        criteria,
        retained_provenance=retained,
    )
    compiled = _compiled_criteria(
        criteria,
        aliases=aliases,
        context=merged.dod.context,
        runner=runner,
    )
    readback_artifact = (
        None
        if readback is None
        else _compile_expression(
            readback.assert_,
            evidence_aliases=tuple(
                item for item in aliases if item.original in readback.evidence
            ),
            context_identifiers=(),
            readback=True,
            runner=runner,
            pointer="/document/dod/readback/assert",
        )
    )
    compilation = DodCompilation(
        evidence_aliases=aliases,
        criteria=compiled,
        readback=readback_artifact,
        compilation_digest=compilation_digest(
            evidence_aliases=aliases,
            criteria=compiled,
            readback=readback_artifact,
        ),
    )
    standard = standard_identity(criteria, template=template)
    normalized_body = dod_body(
        task_id=task_id,
        reason=merged.dod.reason,
        evidence=evidence,
        context=merged.dod.context,
        criteria=criteria,
        readback=readback,
        compilation=compilation,
    )
    definition = DefinitionOfDone(
        task_id=task_id,
        version=next_version,
        author=actor,
        reason=merged.dod.reason,
        recorded_at=recorded_at,
        standard=standard,
        evidence=evidence,
        context=merged.dod.context,
        criteria=criteria,
        readback=readback,
        compilation=compilation,
        body_hash=dod_body_hash(normalized_body),
    )
    task = Task(
        task_id=task_id,
        task_type=merged.task_type,
        work_type=merged.work_type,
        assigned_to=merged.assigned_to,
        binding=merged.binding,
        budget=resolved_config.task_policy.budget,
        provenance=resolved_config.task_policy.provenance,
        audit=resolved_config.task_policy.audit,
        followup=resolved_config.task_policy.followup,
        policy_sources=_policy_sources(resolved_config.source_by_leaf),
        registered_at=recorded_at,
        current_dod_version=next_version,
    )
    standard_body: JsonValue = tuple(
        item.model_dump(mode="json", by_alias=True) for item in criteria
    )
    return NormalizedRegistration(
        task=task,
        dod=definition,
        normalized_body=normalized_body,
        standard_body=standard_body,
        standard=standard,
        template=template,
        task_policy_overrides=overrides,
    )


def normalize_task_file(
    document: str,
    *,
    task_id_override: TaskId | None,
    actor: Actor,
    next_version: int,
    recorded_at: datetime,
    template_registry: TemplateRegistry,
    config_layers: ConfigLayers,
    runner: CheckRunner,
) -> NormalizedRegistration:
    """Normalize task YAML and expose only the closed registration error taxonomy."""
    try:
        return _normalize_task_file(
            document,
            task_id_override=task_id_override,
            actor=actor,
            next_version=next_version,
            recorded_at=recorded_at,
            template_registry=template_registry,
            config_layers=config_layers,
            runner=runner,
        )
    except (InputError, ValidationFailed, ConfigurationError, StateConflict):
        raise
    except _NormalizationFault as error:
        raise _validation_fault(error.kind, error.pointer) from None
    except ValidationError as error:
        raise validation_failed_from_pydantic(error) from None
    except (RuntimeError, ValueError):
        raise _validation_fault("value_error") from None


__all__ = [
    "MappingTemplateRegistry",
    "PackageTemplateRegistry",
    "load_task_file",
    "normalize_task_file",
]
