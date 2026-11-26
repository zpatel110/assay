"""Separated-tier protected-path probe (LLD-08 §4)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Final, Literal

from assay._internal.composition import resolve_runtime_config
from assay.config import load_config_layers
from assay.config.models import AssayConfig, ConfigLayers
from assay.errors import WARNING_REGISTRY, ErrorDetail, InternalError
from assay.events.payloads import WorkspaceOpenedV1
from assay.stores import StateStore

_CONFIG_PATH: Final = Path(".assay") / "config.yaml"
_INIT_STORE_PATH: Final = Path(".assay") / "assay.db"
_INIT_KEY_DIR: Final = Path(".assay") / "keys"
_KEY_SUFFIX: Final = ".key"

_State = Literal["writable", "unverified"] | None
_SeparationCode = Literal["separation_writable_path", "separation_unverified"]
_CODES: Final[dict[str, _SeparationCode]] = {
    "writable": "separation_writable_path",
    "unverified": "separation_unverified",
}


def workspace_config(
    root: Path, layers: ConfigLayers | None = None
) -> AssayConfig | None:
    """Resolve ``layers`` with the workspace config file when no file layer is set.

    Returns ``None`` when no file layer is set and the workspace file cannot be read.
    """
    selected = ConfigLayers() if layers is None else layers
    if not selected.file:
        try:
            file_bytes = (root / _CONFIG_PATH).read_bytes()
        except OSError:
            return None
        file_layer = load_config_layers(
            file_bytes=file_bytes, environment={}, cli_overrides={}
        ).file
        selected = selected.model_copy(update={"file": file_layer})
    return resolve_runtime_config(selected).config


def workspace_opened(store: StateStore) -> WorkspaceOpenedV1:
    """Return the persisted ``workspace.opened`` payload of an open store."""
    for event in store.events():
        if event.type == "workspace.opened":
            return WorkspaceOpenedV1.model_validate(event.payload)
    raise InternalError("internal_error")


def persisted_trust_tier(
    store: StateStore,
) -> Literal["co-located", "separated"] | None:
    """Return the tier recorded on ``workspace.opened``, if that event exists."""
    for event in store.events():
        if event.type == "workspace.opened":
            return WorkspaceOpenedV1.model_validate(event.payload).trust_tier
    return None


def _path_state(path: Path) -> _State:
    try:
        path.stat()
    except PermissionError:
        return "unverified"
    except OSError:
        return None
    return "writable" if os.access(path, os.W_OK) else None


def _private_key_state(key_dir: Path) -> _State:
    try:
        candidates = [
            entry for entry in key_dir.iterdir() if entry.name.endswith(_KEY_SUFFIX)
        ]
    except PermissionError:
        return "unverified"
    except OSError:
        return None
    states = [_path_state(candidate) for candidate in candidates]
    if "writable" in states:
        return "writable"
    if "unverified" in states:
        return "unverified"
    return None


def _warning(code: _SeparationCode, category: str) -> ErrorDetail:
    return ErrorDetail(
        code=code,
        message=WARNING_REGISTRY[code].summary,
        retryable=False,
        context={"path_category": category},
    )


def probe_separation(root: Path, config: AssayConfig | None) -> tuple[ErrorDetail, ...]:
    """Check protected path categories in fixed order without mutating any path.

    A ``None`` config means the workspace config file could not be read: the init
    default store and key paths are probed, and allowed signers and trusted root
    are skipped because their paths are unknown.
    """
    store_path = _INIT_STORE_PATH if config is None else Path(config.store.path)
    key_dir = _INIT_KEY_DIR if config is None else Path(config.signing.key_dir)
    states: list[tuple[str, _State]] = [
        ("store", _path_state(root / store_path)),
        ("active_private_key", _private_key_state(root / key_dir)),
        ("config", _path_state(root / _CONFIG_PATH)),
    ]
    if config is not None and config.identity.allowed_signers is not None:
        states.append(
            ("allowed_signers", _path_state(root / config.identity.allowed_signers))
        )
    if config is not None and config.dod.trusted_root is not None:
        states.append(("trusted_root", _path_state(root / config.dod.trusted_root)))
    return tuple(
        _warning(_CODES[state], category)
        for category, state in states
        if state is not None
    )


__all__ = [
    "persisted_trust_tier",
    "probe_separation",
    "workspace_config",
    "workspace_opened",
]
