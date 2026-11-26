"""Runtime composition over caller-supplied configuration inputs."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, cast

from pydantic import ValidationError

from assay.actors import Actor, caller_actor
from assay.config import load_config_layers
from assay.config.models import (
    CONFIG_ENVIRONMENT_NAMES,
    CONFIG_LEAVES,
    AssayConfig,
    ConfigLayers,
    ConfigLayerValue,
    LoadedConfig,
    resolve_config,
)
from assay.contract.primitives import duration_milliseconds
from assay.errors import ActorSource, ConfigurationError, RuntimeConfigurationFailure
from assay.store.bootstrap import bootstrap_workspace
from assay.store.sqlite import SqliteStateStore, open_sqlite_store
from assay.stores import StoreOpenRequest

if TYPE_CHECKING:
    from assay.facades import Assessor


def resolve_constructor_actor(
    *,
    layers: ConfigLayers,
    actor: Actor | str | None = None,
    actor_source: ActorSource = "assessor",
) -> Actor | None:
    """Resolve an explicit constructor actor, then override/environment/file actor."""
    resolved = None if actor is None else caller_actor(actor, source=actor_source)
    winner_selected = actor is not None

    if "actor" in layers.cli:
        value = layers.cli["actor"]
        parsed = (
            None if value is None else caller_actor(cast(str, value), source="config")
        )
        if not winner_selected:
            resolved = parsed
            winner_selected = True

    if "actor" in layers.environment:
        value = layers.environment["actor"]
        parsed = (
            None
            if value is None
            else caller_actor(cast(str, value), source="environment")
        )
        if not winner_selected:
            resolved = parsed
            winner_selected = True

    if "actor" in layers.file:
        value = layers.file["actor"]
        parsed = (
            None if value is None else caller_actor(cast(str, value), source="config")
        )
        if not winner_selected:
            resolved = parsed

    return resolved


def _source_field(layers: ConfigLayers, leaf: str) -> str | None:
    if leaf in layers.cli:
        return f"config:{leaf}"
    if leaf in layers.environment:
        return f"env:{CONFIG_ENVIRONMENT_NAMES[leaf]}"
    if leaf in layers.file:
        return f"config:{leaf}"
    return None


def _configuration_error(
    error: ValidationError,
    *,
    layers: ConfigLayers,
) -> ConfigurationError:
    first = error.errors(include_url=False)[0]
    components = tuple(item for item in first["loc"] if isinstance(item, str))
    leaf = ".".join(components)
    if leaf not in CONFIG_LEAVES:
        leaf = "config"
    return ConfigurationError(
        "configuration_error",
        field=_source_field(layers, leaf) if leaf != "config" else None,
        context={"key": leaf, "reason": "invalid_value"},
    )


def resolve_runtime_config(layers: ConfigLayers) -> LoadedConfig:
    """Resolve runtime layers and map model failures to the typed config error."""
    resolve_constructor_actor(layers=layers)
    try:
        return resolve_config(layers)
    except ValidationError as error:
        raise _configuration_error(error, layers=layers) from None


def open_workspace_store(root: Path, config: AssayConfig) -> SqliteStateStore:
    """Open the configured store, bootstrapping a persistent file-key genesis."""
    store = open_sqlite_store(
        StoreOpenRequest(
            workspace_root=root,
            path=root / config.store.path,
            busy_timeout_ms=duration_milliseconds(config.store.busy_timeout),
            inline_max_bytes=config.store.inline_max_bytes,
        )
    )
    if store.observe_bootstrap() is None:
        if config.workspace.mode != "persistent" or config.signing.backend != "file":
            raise RuntimeConfigurationFailure(
                "signer_unavailable",
                context={
                    "backend": config.signing.backend,
                    "reason": "backend_load_failed",
                },
            )
        bootstrap_workspace(
            store,
            key_dir=root / config.signing.key_dir,
            trust_tier=config.workspace.trust_tier,
        )
    return store


def compose_assessor(
    workspace: str | Path,
    *,
    file_bytes: bytes | None,
    environment: Mapping[str, str],
    config_overrides: Mapping[str, ConfigLayerValue] | None = None,
    actor: Actor | str | None = None,
    actor_source: ActorSource = "assessor",
) -> Assessor:
    """Construct an Assessor without discovering files or reading process state."""
    from assay.facades import Assessor

    layers = load_config_layers(
        file_bytes=file_bytes,
        environment=environment,
        cli_overrides=config_overrides or {},
    )
    return Assessor._from_layers(
        workspace,
        layers=layers,
        actor=actor,
        actor_source=actor_source,
    )


__all__ = [
    "compose_assessor",
    "open_workspace_store",
    "resolve_constructor_actor",
    "resolve_runtime_config",
]
