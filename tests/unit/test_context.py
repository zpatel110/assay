from __future__ import annotations

import hashlib
import inspect
import json
from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from assay import ValidationFailed
from assay.contract.entities import ContextBinding
from assay.resolvers.context import (
    ContextRequest,
    ContextResult,
    caller,
    https,
    resolve_ordered_context,
    static,
)


def _sha256_jcs(value: Any) -> str:
    canonical = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _request(
    *,
    name: str,
    binding: ContextBinding,
    extracted: Mapping[str, Any] | None = None,
    resolved_context: Mapping[str, Any] | None = None,
    static_values: Mapping[str, Any] | None = None,
    timeout_ms: int = 5_000,
) -> ContextRequest:
    return ContextRequest(
        name=name,
        binding=binding,
        timeout_ms=timeout_ms,
        extracted=dict(extracted or {}),
        resolved_context=dict(resolved_context or {}),
        static_values=dict(static_values or {}),
    )


def _resolver(candidate: Any) -> Any:
    if hasattr(candidate, "resolve") and hasattr(candidate, "name"):
        return candidate
    if callable(candidate):
        resolved = candidate()
        if hasattr(resolved, "resolve") and hasattr(resolved, "name"):
            return resolved
    raise AssertionError(f"unexpected context resolver shape: {candidate!r}")


def _call_resolve_ordered_context(
    *,
    order: Sequence[str],
    bindings: Mapping[str, ContextBinding],
    extracted: Mapping[str, Any],
    caller_values: Mapping[str, Any],
    prior_context: Mapping[str, Any],
) -> Any:
    resolver_registry = {
        _resolver(static).name: _resolver(static),
        _resolver(caller).name: _resolver(caller),
        _resolver(https).name: _resolver(https),
    }
    options: dict[str, Any] = {
        "order": tuple(order),
        "context_order": tuple(order),
        "stage_order": tuple(order),
        "bindings": dict(bindings),
        "context_bindings": dict(bindings),
        "binding_map": dict(bindings),
        "extracted": dict(extracted),
        "extracted_evidence": dict(extracted),
        "evidence": dict(extracted),
        "caller_values": dict(caller_values),
        "caller_context": dict(caller_values),
        "static_values": dict(caller_values),
        "prior_context": dict(prior_context),
        "resolved_context": dict(prior_context),
        "existing_context": dict(prior_context),
        "context": dict(prior_context),
        "resolvers": resolver_registry,
        "resolver_registry": resolver_registry,
        "context_resolvers": resolver_registry,
    }
    signature = inspect.signature(resolve_ordered_context)
    kwargs: dict[str, Any] = {}
    for param in signature.parameters.values():
        if (
            param.kind
            in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.KEYWORD_ONLY,
            )
            and param.name in options
        ):
            kwargs[param.name] = options[param.name]
    return resolve_ordered_context(**kwargs)


def _ordered_names(resolved: Any) -> tuple[str, ...]:
    if isinstance(resolved, Mapping):
        return tuple(resolved.keys())
    if isinstance(resolved, Sequence) and not isinstance(resolved, (str, bytes)):
        names: list[str] = []
        for item in resolved:
            if hasattr(item, "name"):
                names.append(str(item.name))
                continue
            if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str):
                names.append(item[0])
        if names:
            return tuple(names)
    if hasattr(resolved, "context_values"):
        return _ordered_names(resolved.context_values)
    raise AssertionError(f"could not infer ordered names from {type(resolved)!r}")


def test_builtin_context_resolvers_have_required_protocol_shape() -> None:
    for candidate, expected_name in (
        (static, "static"),
        (caller, "caller"),
        (https, "https"),
    ):
        resolver = _resolver(candidate)
        assert resolver.name == expected_name
        assert callable(resolver.resolve)


def test_static_context_uses_selected_value_hash_preimage() -> None:
    resolver = _resolver(static)
    selected = {"tier": "gold", "active": True, "count": 2}
    request = _request(
        name="account",
        binding=ContextBinding(resolver="static", value=selected),
    )
    result = resolver.resolve(request)
    assert isinstance(result, ContextResult)
    assert result.value == selected
    assert result.response_sha256 == _sha256_jcs(selected)
    assert result.resolver == "static"
    assert result.effective_source == "static:account"


def test_static_context_preserves_string_and_integer_literals() -> None:
    resolver = _resolver(static)
    selected = {"code": "1", "n": 1, "z": 0, "flag": "true", "word": "false"}
    request = _request(
        name="flags",
        binding=ContextBinding(resolver="static", value=selected),
    )
    result = resolver.resolve(request)
    assert isinstance(result, ContextResult)
    assert result.value == selected
    assert result.value["code"] == "1"
    assert result.value["n"] == 1
    assert result.value["z"] == 0
    assert result.value["flag"] == "true"
    assert result.value["word"] == "false"
    assert result.response_sha256 == _sha256_jcs(selected)


def test_missing_caller_value_is_context_value_missing() -> None:
    resolver = _resolver(caller)
    request = _request(
        name="region",
        binding=ContextBinding(resolver="caller", value="region"),
        static_values={},
    )
    with pytest.raises(ValidationFailed) as raised:
        resolver.resolve(request)
    assert raised.value.code == "context_value_missing"


def test_resolve_ordered_context_honors_supplied_stage_order() -> None:
    bindings = {
        "first": ContextBinding(resolver="static", value="alpha"),
        "second": ContextBinding(resolver="static", value="beta"),
    }
    ordered = _call_resolve_ordered_context(
        order=("second", "first"),
        bindings=bindings,
        extracted={},
        caller_values={},
        prior_context={},
    )
    assert _ordered_names(ordered) == ("second", "first")


def test_resolve_ordered_context_rejects_duplicate_context_name() -> None:
    bindings = {"first": ContextBinding(resolver="static", value="alpha")}
    with pytest.raises((ValidationFailed, ValueError, AssertionError)) as raised:
        _call_resolve_ordered_context(
            order=("first", "first"),
            bindings=bindings,
            extracted={},
            caller_values={},
            prior_context={},
        )
    if isinstance(raised.value, ValidationFailed):
        assert raised.value.code == "validation_failed"
