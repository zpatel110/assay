"""Pure runtime configuration loading from caller-supplied inputs (LLD-02 §8)."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import cast

from assay.contract.primitives import DecimalLexeme, validate_canonical_integer
from assay.errors import AssayError, ConfigurationError, validate_field_ref

from .models import (
    CONFIG_ENVIRONMENT_NAMES,
    CONFIG_LEAVES,
    ConfigLayers,
    ConfigLayerValue,
)

_INTEGER_TOKEN = re.compile(r"^-?(?:0|[1-9][0-9]*(?:_[0-9]+)*)$")
_DECIMAL_TOKEN = re.compile(r"^-?(?:0|[1-9][0-9]*)\.[0-9]+$")

_BOOLEAN_LEAVES = frozenset(
    {
        "rubric.always_run",
        "followup.allowed",
        "followup.require_signoff",
        "scorecard.count_deadline_defaults",
        "sandbox.allow_unisolated",
        "telemetry.otel",
    }
)
_INTEGER_LEAVES = frozenset(
    {
        "judge.variants",
        "judge.max_evidence_tokens",
        "judge.token_budget",
        "assessment.max_retries",
        "assessment.escalate_after",
        "evidence.max_extract_bytes",
        "evidence.max_snapshot_bytes",
        "provenance.max_bytes",
        "budget.tokens",
        "policy.max_rework",
        "policy.min_n",
        "audit.window_days",
        "audit.floor_per_window",
        "audit.new_agent_first_n",
        "sandbox.memory_mb",
        "store.inline_max_bytes",
    }
)
_RATE_LEAVES = frozenset(
    {"judge.min_confidence", "audit.sample_rate", "audit.flagged_rate"}
)
_DECIMAL_LEAVES = frozenset(
    {
        "budget.wallclock_minutes",
        "budget.cost",
        "scorecard.weights.first_pass_acceptance",
        "scorecard.weights.post_acceptance_failure",
        "scorecard.weights.cost_ratio",
        "scorecard.weights.latency_ratio",
        "scorecard.weights.rubric_score",
        "scorecard.weights.protocol_adherence",
    }
)
_SEQUENCE_LEAVES = frozenset(
    {
        "identity.require_signature",
        "resolvers.https.allow_hosts",
        "redaction.patterns",
    }
)
_MAPPING_LEAVES = frozenset({"resolvers.credentials"})
_NULLABLE_LEAVES = frozenset(
    {
        "actor",
        "identity.allowed_signers",
        "identity.trusted_keys",
        "dod.trusted_root",
        "dod.trusted_ref",
        "judge.provider",
        "judge.model",
        "judge.base_url",
        "budget.tokens",
        "budget.wallclock_minutes",
        "budget.cost",
    }
)
_TYPED_LEAVES = (
    _BOOLEAN_LEAVES
    | _INTEGER_LEAVES
    | _RATE_LEAVES
    | _DECIMAL_LEAVES
    | _SEQUENCE_LEAVES
    | _MAPPING_LEAVES
)
_STRING_LEAVES = frozenset(CONFIG_LEAVES) - _TYPED_LEAVES
_KNOWN_SECTIONS = frozenset(
    leaf.split(".", 1)[0] for leaf in CONFIG_LEAVES if "." in leaf
)
_KNOWN_PREFIXES = frozenset(
    ".".join(parts[:index])
    for leaf in CONFIG_LEAVES
    for parts in (leaf.split("."),)
    for index in range(1, len(parts))
)
_CONFIG_KEY = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$")


def _error(*, field: str | None, key: str, reason: str) -> ConfigurationError:
    if _CONFIG_KEY.fullmatch(key) is None:
        field = None
        key = "config"
    elif field is not None:
        try:
            validate_field_ref(field)
        except ValueError:
            field = None
            key = "config"
    return ConfigurationError(
        "configuration_error",
        field=field,
        context={"key": key, "reason": reason},
    )


def _decode_json_container(token: str) -> object:
    def decimal(text: str) -> DecimalLexeme:
        return DecimalLexeme(text=text)

    def reject_constant(_: str) -> object:
        raise ValueError("non-finite number")

    return json.loads(
        token,
        parse_float=decimal,
        parse_constant=reject_constant,
    )


def _convert_token(leaf: str, token: str) -> ConfigLayerValue:
    if leaf in _BOOLEAN_LEAVES:
        if token == "true":
            return True
        if token == "false":
            return False
        raise ValueError("boolean token")
    if leaf in _INTEGER_LEAVES:
        if _INTEGER_TOKEN.fullmatch(token) is None:
            raise ValueError("integer token")
        return validate_canonical_integer(int(token.replace("_", ""), 10))
    if leaf in _RATE_LEAVES | _DECIMAL_LEAVES:
        if _INTEGER_TOKEN.fullmatch(token) is not None:
            return validate_canonical_integer(int(token.replace("_", ""), 10))
        if _DECIMAL_TOKEN.fullmatch(token) is not None:
            return DecimalLexeme(text=token)
        raise ValueError("decimal token")
    if leaf in _SEQUENCE_LEAVES:
        value = _decode_json_container(token)
        if not isinstance(value, list):
            raise ValueError("array token")
        return cast(ConfigLayerValue, value)
    if leaf in _MAPPING_LEAVES:
        value = _decode_json_container(token)
        if not isinstance(value, dict):
            raise ValueError("object token")
        return cast(ConfigLayerValue, value)
    return token


def _convert_value(leaf: str, value: object) -> ConfigLayerValue:
    _validate_extracted_value(value)
    if value is None:
        if leaf in _NULLABLE_LEAVES:
            return None
        raise ValueError("null value")
    if isinstance(value, str):
        return _convert_token(leaf, value)
    if leaf in _BOOLEAN_LEAVES:
        if isinstance(value, bool):
            return value
        raise ValueError("boolean value")
    if leaf in _INTEGER_LEAVES:
        if isinstance(value, int) and not isinstance(value, bool):
            return validate_canonical_integer(value)
        raise ValueError("integer value")
    if leaf in _RATE_LEAVES | _DECIMAL_LEAVES:
        if isinstance(value, DecimalLexeme):
            return value
        if isinstance(value, int) and not isinstance(value, bool):
            return validate_canonical_integer(value)
        raise ValueError("decimal value")
    if leaf in _SEQUENCE_LEAVES:
        if isinstance(value, tuple | list):
            return cast(ConfigLayerValue, value)
        raise ValueError("array value")
    if leaf in _MAPPING_LEAVES:
        if isinstance(value, Mapping):
            return cast(ConfigLayerValue, value)
        raise ValueError("object value")
    if leaf in _STRING_LEAVES:
        raise ValueError("string value")
    raise ValueError("unknown leaf")


def _validate_extracted_value(value: object) -> None:
    if value is None or isinstance(value, bool | str | DecimalLexeme):
        return
    if isinstance(value, int):
        validate_canonical_integer(value)
        return
    if isinstance(value, float):
        raise TypeError("binary float value")
    if isinstance(value, tuple | list):
        for item in value:
            _validate_extracted_value(item)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("mapping key")
            _validate_extracted_value(item)
        return
    raise TypeError("unsupported value")


def _flatten_file(
    value: Mapping[str, object],
    *,
    prefix: str = "",
) -> dict[str, ConfigLayerValue]:
    flattened: dict[str, ConfigLayerValue] = {}
    for name, item in value.items():
        dotted = f"{prefix}.{name}" if prefix else name
        field = f"config:{dotted}"
        if dotted in CONFIG_LEAVES:
            try:
                flattened[dotted] = _convert_value(dotted, item)
            except (TypeError, ValueError):
                raise _error(
                    field=field,
                    key=dotted,
                    reason="invalid_value",
                ) from None
            continue
        if dotted not in _KNOWN_PREFIXES:
            raise _error(field=field, key=dotted, reason="unknown_key")
        if not isinstance(item, Mapping):
            raise _error(field=field, key=dotted, reason="invalid_value")
        flattened.update(_flatten_file(item, prefix=dotted))
    return flattened


def _load_file(file_bytes: bytes | None) -> dict[str, ConfigLayerValue]:
    if file_bytes is None:
        return {}
    try:
        text = file_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise _error(
            field="config:config",
            key="config",
            reason="not_utf8",
        ) from None
    try:
        from assay.contract.dod import decode_yaml_document

        document = decode_yaml_document(text, parameter="config")
    except AssayError:
        raise _error(
            field="config:config",
            key="config",
            reason="malformed",
        ) from None
    if not isinstance(document, Mapping):
        raise _error(
            field="config:config",
            key="config",
            reason="invalid_value",
        )
    return _flatten_file(document)


def _is_reserved_secret(name: str) -> bool:
    return name == "ASSAY_SIGNING_KEY" or name.startswith("ASSAY_MCP_TOKEN_")


def _unknown_environment_key(name: str) -> str | None:
    for section in _KNOWN_SECTIONS:
        if name.startswith(f"ASSAY_{section.upper()}_"):
            suffix = name.removeprefix(f"ASSAY_{section.upper()}_").lower()
            return f"{section}.{suffix}"
    return None


def _load_environment(
    environment: Mapping[str, str],
) -> dict[str, ConfigLayerValue]:
    by_name = {name: leaf for leaf, name in CONFIG_ENVIRONMENT_NAMES.items()}
    loaded: dict[str, ConfigLayerValue] = {}
    for name, token in environment.items():
        if _is_reserved_secret(name):
            continue
        leaf = by_name.get(name)
        if leaf is None:
            unknown = _unknown_environment_key(name)
            if unknown is not None:
                raise _error(
                    field=f"env:{name}",
                    key=unknown,
                    reason="unknown_key",
                )
            continue
        try:
            loaded[leaf] = _convert_token(leaf, token)
        except (TypeError, ValueError):
            raise _error(
                field=f"env:{name}",
                key=leaf,
                reason="invalid_value",
            ) from None
    return loaded


def _load_overrides(
    overrides: Mapping[str, ConfigLayerValue],
) -> dict[str, ConfigLayerValue]:
    loaded: dict[str, ConfigLayerValue] = {}
    for leaf, value in overrides.items():
        if not isinstance(leaf, str):
            raise _error(field=None, key="config", reason="unknown_key")
        field = f"config:{leaf}"
        if leaf not in CONFIG_LEAVES:
            raise _error(field=field, key=leaf, reason="unknown_key")
        try:
            loaded[leaf] = _convert_value(leaf, value)
        except (TypeError, ValueError):
            raise _error(
                field=field,
                key=leaf,
                reason="invalid_value",
            ) from None
    return loaded


def load_config_layers(
    *,
    file_bytes: bytes | None,
    environment: Mapping[str, str],
    cli_overrides: Mapping[str, ConfigLayerValue],
) -> ConfigLayers:
    """Load flat layers without reading files, process environment, or secrets."""
    return ConfigLayers(
        file=_load_file(file_bytes),
        environment=_load_environment(environment),
        cli=_load_overrides(cli_overrides),
    )


__all__ = ["load_config_layers"]
