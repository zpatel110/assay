"""Reusable plugin conformance checks (LLD-01 §7.4)."""

from __future__ import annotations

import ast
import re
import threading
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, StringConstraints

from assay.checks import CheckRunner
from assay.errors import ErrorDetail, InternalError
from assay.extractors.models import Extractor
from assay.resolvers.context import ContextResolver
from assay.resolvers.models import EvidenceResolver
from assay.signers import Signer
from assay.stores import StateStore, StoreOpenRequest

ProtocolName = Literal[
    "CheckRunner",
    "JudgeProvider",
    "EvidenceResolver",
    "Extractor",
    "ContextResolver",
    "Signer",
    "StateStore",
]
PluginName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")]
_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_PRINTABLE = re.compile(r"^[\x20-\x7e]{1,64}$")

_MEMBERS: dict[str, tuple[str, ...]] = {
    "CheckRunner": (
        "name",
        "version",
        "artifact_versions",
        "compile",
        "check_compatibility",
        "execute",
    ),
    "JudgeProvider": ("name",),
    "EvidenceResolver": ("name", "version", "schemes", "matches", "resolve"),
    "Extractor": ("media_types", "extract"),
    "ContextResolver": ("name", "resolve"),
    "Signer": ("key_id", "unlock", "public_key", "sign"),
    "StateStore": (
        "append",
        "compare_and_append",
        "events",
        "get",
        "query",
        "rebuild",
        "backup",
    ),
}
_STABLE: dict[str, tuple[str, ...]] = {
    "CheckRunner": ("name", "version"),
    "JudgeProvider": ("name",),
    "EvidenceResolver": ("name", "version", "schemes"),
    "Extractor": ("media_types",),
    "ContextResolver": ("name",),
    "Signer": ("key_id",),
    "StateStore": (),
}
_NAMED = frozenset(
    {"CheckRunner", "JudgeProvider", "EvidenceResolver", "ContextResolver"}
)
_FORBIDDEN = (
    "assay._internal",
    "assay.resolvers",
    "assay.extractors",
    "assay.store",
    "assay.signing",
    "assay.pipeline",
    "assay.intake",
    "assay.facades",
)


class ConformanceCase(BaseModel):
    case_id: str
    protocol: ProtocolName
    passed: bool
    failure: ErrorDetail | None = None


class ConformanceReport(BaseModel):
    protocol: ProtocolName
    plugin_name: PluginName
    cases: tuple[ConformanceCase, ...]
    passed: bool


def check_runner_conformance(
    factory: Callable[[], CheckRunner], /, *, name: PluginName
) -> ConformanceReport:
    return _suite("CheckRunner", name, _ignore_case(factory))


def judge_provider_conformance(
    factory: Callable[[], object], /, *, name: PluginName
) -> ConformanceReport:
    return _suite("JudgeProvider", name, _ignore_case(factory))


def evidence_resolver_conformance(
    factory: Callable[[], EvidenceResolver],
    /,
    *,
    name: PluginName,
    workspace_root: Path,
) -> ConformanceReport:
    del workspace_root
    return _suite("EvidenceResolver", name, _ignore_case(factory))


def extractor_conformance(
    factory: Callable[[], Extractor], /, *, name: PluginName
) -> ConformanceReport:
    return _suite("Extractor", name, _ignore_case(factory))


def context_resolver_conformance(
    factory: Callable[[], ContextResolver], /, *, name: PluginName
) -> ConformanceReport:
    return _suite("ContextResolver", name, _ignore_case(factory))


def signer_conformance(
    factory: Callable[[], Signer], /, *, name: PluginName
) -> ConformanceReport:
    return _suite("Signer", name, _ignore_case(factory))


def state_store_conformance(
    factory: Callable[[StoreOpenRequest], StateStore],
    /,
    *,
    name: PluginName,
    tmp_dir: Path,
) -> ConformanceReport:
    def build(case_id: str) -> StateStore:
        root = tmp_dir / case_id
        return factory(
            StoreOpenRequest(
                workspace_root=root,
                path=root / ".assay" / "assay.db",
                busy_timeout_ms=5000,
                inline_max_bytes=1_048_576,
            )
        )

    return _suite("StateStore", name, build)


def assert_conformant(report: ConformanceReport, /) -> None:
    failed = [case.case_id for case in report.cases if not case.passed]
    if failed:
        raise AssertionError("failed conformance cases: " + ", ".join(failed))


def _ignore_case(factory: Callable[[], object]) -> Callable[[str], object]:
    def build(case_id: str) -> object:
        del case_id
        return factory()

    return build


def _suite(
    protocol: ProtocolName, name: str, open_plugin: Callable[[str], object]
) -> ConformanceReport:
    case_ids = ["structural", "name_stable", "concurrent_calls", "no_internal_imports"]
    builders = [_structural, _stable, _concurrent, _imports]
    if protocol in _NAMED:
        case_ids.append("name_matches")
        builders.append(lambda protocol, plugin: _name_matches(protocol, plugin, name))
    cases = [
        builder(protocol, open_plugin(case_id))
        for case_id, builder in zip(case_ids, builders, strict=True)
    ]
    return ConformanceReport(
        protocol=protocol,
        plugin_name=name,
        cases=tuple(cases),
        passed=all(case.passed for case in cases),
    )


def _case(
    protocol: ProtocolName, case_id: str, passed: bool, detail: str
) -> ConformanceCase:
    failure = None
    if not passed:
        failure = InternalError(
            "internal_error", context={"exception_type": detail[:64] or "protocol"}
        ).detail
    return ConformanceCase(
        case_id=case_id, protocol=protocol, passed=passed, failure=failure
    )


def _structural(protocol: ProtocolName, plugin: object) -> ConformanceCase:
    missing = [member for member in _MEMBERS[protocol] if not hasattr(plugin, member)]
    return _case(protocol, "structural", not missing, "protocol")


def _snapshot(protocol: ProtocolName, plugin: object) -> dict[str, object]:
    return {name: getattr(plugin, name) for name in _STABLE[protocol]}


def _patterns_ok(protocol: ProtocolName, values: dict[str, object]) -> bool:
    if "name" in values and (
        not isinstance(values["name"], str)
        or _NAME_RE.fullmatch(values["name"]) is None
    ):
        return False
    if protocol == "EvidenceResolver":
        version = values.get("version")
        if not isinstance(version, str) or _PRINTABLE.fullmatch(version) is None:
            return False
    return True


def _invoke(protocol: ProtocolName, plugin: object) -> None:
    if protocol == "CheckRunner":
        plugin.check_compatibility(None)  # type: ignore[attr-defined]
    elif protocol == "EvidenceResolver":
        plugin.matches(None, None)  # type: ignore[attr-defined]
    elif protocol == "Extractor":
        plugin.extract(None)  # type: ignore[attr-defined]
    elif protocol == "ContextResolver":
        plugin.resolve(None)  # type: ignore[attr-defined]
    elif protocol == "Signer":
        plugin.public_key()  # type: ignore[attr-defined]
    elif protocol == "StateStore":
        plugin.events()  # type: ignore[attr-defined]
    else:
        _ = plugin.name  # type: ignore[attr-defined]


def _stable(protocol: ProtocolName, plugin: object) -> ConformanceCase:
    try:
        before = _snapshot(protocol, plugin)
        _invoke(protocol, plugin)
        after = _snapshot(protocol, plugin)
    except Exception:  # noqa: BLE001 - a failing plugin is a failed case
        return _case(protocol, "name_stable", False, "protocol")
    passed = before == after and _patterns_ok(protocol, before)
    return _case(protocol, "name_stable", passed, "protocol")


def _concurrent(protocol: ProtocolName, plugin: object) -> ConformanceCase:
    errors: list[BaseException] = []

    def read() -> None:
        try:
            _invoke(protocol, plugin)
        except Exception as error:  # noqa: BLE001 - a failing plugin is a failed case
            errors.append(error)

    threads = [threading.Thread(target=read) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return _case(protocol, "concurrent_calls", not errors, "protocol")


def _imports(protocol: ProtocolName, plugin: object) -> ConformanceCase:
    module_name = type(plugin).__module__
    module = __import__(module_name, fromlist=["__file__"])
    path = getattr(module, "__file__", None)
    if not isinstance(path, str):
        return _case(protocol, "no_internal_imports", False, "import")
    source = Path(path)
    package = (
        source.parent
        if source.name == "__init__.py" or (source.parent / "__init__.py").is_file()
        else None
    )
    files = sorted(package.rglob("*.py")) if package is not None else [source]
    forbidden = False
    for source in files:
        tree = ast.parse(source.read_text(encoding="utf-8"))
        forbidden = forbidden or _forbidden_imports(tree)
    return _case(protocol, "no_internal_imports", not forbidden, "import")


def _forbidden_imports(tree: ast.AST) -> bool:
    forbidden = False
    for node in ast.walk(tree):
        modules: Iterable[str]
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules = [node.module or ""]
        else:
            continue
        forbidden = forbidden or any(
            name == prefix or name.startswith(prefix + ".")
            for name in modules
            for prefix in _FORBIDDEN
        )
    return forbidden


def _name_matches(protocol: ProtocolName, plugin: object, name: str) -> ConformanceCase:
    return _case(
        protocol, "name_matches", getattr(plugin, "name", None) == name, "protocol"
    )


__all__ = [
    "ConformanceCase",
    "ConformanceReport",
    "PluginName",
    "ProtocolName",
    "assert_conformant",
    "check_runner_conformance",
    "context_resolver_conformance",
    "evidence_resolver_conformance",
    "extractor_conformance",
    "judge_provider_conformance",
    "signer_conformance",
    "state_store_conformance",
]
