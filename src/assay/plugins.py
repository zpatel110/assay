"""Entry-point discovery for the eight plugin groups (LLD-01 §6.3)."""

from __future__ import annotations

import importlib.metadata
import logging
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

from assay.errors import PLUGIN_GROUPS, AssayError, ConfigurationError, PluginFailure

_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_LOG = logging.getLogger("assay.plugins")
_ALWAYS = frozenset({"assay.resolvers", "assay.context_resolvers", "assay.extractors"})
_NAMED = frozenset(
    {
        "assay.runners",
        "assay.judges",
        "assay.resolvers",
        "assay.context_resolvers",
    }
)
_BUILTINS: dict[str, frozenset[str]] = {
    "assay.runners": frozenset({"cel-expr-python"}),
    "assay.judges": frozenset({"fake"}),
    "assay.resolvers": frozenset({"file", "https", "git", "gh-artifact"}),
    "assay.context_resolvers": frozenset({"static", "caller", "https"}),
    "assay.extractors": frozenset({"json", "yaml"}),
    "assay.signers": frozenset({"file", "keyring", "ci-secret"}),
    "assay.stores": frozenset({"sqlite"}),
    "assay.packs": frozenset(),
}
_EXTRACTOR_TYPES = frozenset(
    {
        "application/json",
        "application/junit+xml",
        "application/sarif+json",
        "application/yaml",
        "application/x-yaml",
        "text/csv",
        "text/plain",
        "text/yaml",
    }
)
_RESOLVER_SCHEMES = frozenset({"file", "https", "git", "gh-artifact"})


@dataclass(frozen=True, slots=True)
class LoadedPlugins:
    """Plugins constructed from entry points, in construction order."""

    resolvers: tuple[object, ...] = ()
    context_resolvers: tuple[object, ...] = ()
    extractors: tuple[object, ...] = ()
    judges: tuple[object, ...] = ()
    created: tuple[tuple[str, str, object], ...] = field(default_factory=tuple)


def load_plugins(
    *,
    judge_provider: str | None = None,
    entries: Iterable[importlib.metadata.EntryPoint] | None = None,
) -> LoadedPlugins:
    """Inventory every group, then load the groups composition selects."""
    discovered = _inventory(entries)
    selected = set(_ALWAYS)
    if judge_provider not in {None, *_BUILTINS["assay.judges"]}:
        selected.add("assay.judges")
    if (
        judge_provider is not None
        and judge_provider not in _BUILTINS["assay.judges"]
        and not any(item.name == judge_provider for item in discovered["assay.judges"])
    ):
        raise _missing("assay.judges", judge_provider)
    created: list[tuple[str, str, object]] = []
    loaded: dict[str, list[object]] = {group: [] for group in selected}
    for group in (
        "assay.judges",
        "assay.resolvers",
        "assay.context_resolvers",
        "assay.extractors",
    ):
        if group not in selected:
            continue
        for item in discovered[group]:
            if group == "assay.judges" and item.name != judge_provider:
                continue
            plugin = _load_one(group, item)
            loaded[group].append(plugin)
            created.append((group, item.name, plugin))
    _reject_capability_duplicates(created)
    return LoadedPlugins(
        resolvers=tuple(loaded["assay.resolvers"]),
        context_resolvers=tuple(loaded["assay.context_resolvers"]),
        extractors=tuple(loaded["assay.extractors"]),
        judges=tuple(loaded.get("assay.judges", ())),
        created=tuple(created),
    )


def close_plugins(created: Sequence[tuple[str, str, object]]) -> None:
    """Close factory-created plugins in reverse order. The first failure is raised last."""
    first: PluginFailure | None = None
    for group, name, plugin in reversed(created):
        closer = getattr(plugin, "close", None)
        if not callable(closer):
            continue
        try:
            closer()
        except Exception as error:  # noqa: BLE001 - a plugin close must not escape
            _LOG.warning(
                "plugin close failed",
                extra={"exception_type": type(error).__qualname__},
            )
            if first is None:
                first = PluginFailure(
                    "plugin_failure",
                    context={
                        "group": group,
                        "name": name,
                        "method": "close",
                        "exception_type": type(error).__qualname__,
                    },
                )
                first.__cause__ = error
    if first is not None:
        raise first


def call_plugin(
    group: str, name: str, method: str, function: Callable[[], object]
) -> object:
    """Let an AssayError through and wrap any other plugin exception."""
    try:
        return function()
    except AssayError:
        raise
    except Exception as error:
        failure = PluginFailure(
            "plugin_failure",
            context={
                "group": group,
                "name": name,
                "method": method,
                "exception_type": type(error).__qualname__,
            },
        )
        failure.__cause__ = error
        raise failure from error


def _inventory(
    entries: Iterable[importlib.metadata.EntryPoint] | None,
) -> dict[str, list[importlib.metadata.EntryPoint]]:
    found: dict[str, list[importlib.metadata.EntryPoint]] = {
        group: [] for group in PLUGIN_GROUPS
    }
    source = entries if entries is not None else _installed()
    for item in source:
        if item.group not in PLUGIN_GROUPS:
            continue
        if _NAME.fullmatch(item.name) is None:
            raise ConfigurationError(
                "plugin_invalid",
                context={"group": item.group, "reason": "name_invalid"},
            )
        if any(other.name == item.name for other in found[item.group]):
            raise _duplicate(item.group, item.name)
        if item.name in _BUILTINS[item.group]:
            raise _duplicate(item.group, item.name)
        found[item.group].append(item)
    return found


def _installed() -> list[importlib.metadata.EntryPoint]:
    points = importlib.metadata.entry_points()
    return [item for group in PLUGIN_GROUPS for item in points.select(group=group)]


def _load_one(group: str, item: importlib.metadata.EntryPoint) -> object:
    try:
        factory = item.load()
    except Exception:  # noqa: BLE001 - an import error is plugin_invalid
        raise _invalid(group, item.name, "import") from None
    try:
        plugin = factory() if group != "assay.stores" else factory
    except Exception:  # noqa: BLE001 - a factory error is plugin_invalid
        raise _invalid(group, item.name, "factory") from None
    if not _matches_protocol(group, plugin):
        raise _invalid(group, item.name, "protocol")
    if group in _NAMED and getattr(plugin, "name", None) != item.name:
        raise _invalid(group, item.name, "name_mismatch")
    return plugin


def _matches_protocol(group: str, plugin: object) -> bool:
    required = {
        "assay.resolvers": ("name", "version", "schemes", "matches", "resolve"),
        "assay.context_resolvers": ("name", "resolve"),
        "assay.extractors": ("media_types", "extract"),
        "assay.judges": ("name",),
        "assay.runners": ("name", "version", "compile", "execute"),
        "assay.signers": ("key_id", "unlock", "public_key", "sign"),
        "assay.stores": ("append", "compare_and_append", "events", "get", "query"),
    }[group]
    return all(hasattr(plugin, member) for member in required)


def _reject_capability_duplicates(created: list[tuple[str, str, object]]) -> None:
    schemes = set(_RESOLVER_SCHEMES)
    context_names = set(_BUILTINS["assay.context_resolvers"])
    media = set(_EXTRACTOR_TYPES)
    for group, name, plugin in created:
        if group == "assay.resolvers":
            claimed = set(getattr(plugin, "schemes", ()))
            if claimed & schemes:
                raise _duplicate(group, name)
            schemes |= claimed
        elif group == "assay.context_resolvers":
            plugin_name = str(getattr(plugin, "name", ""))
            if plugin_name in context_names:
                raise _duplicate(group, name)
            context_names.add(plugin_name)
        elif group == "assay.extractors":
            claimed = set(getattr(plugin, "media_types", ()))
            if claimed & media:
                raise _duplicate(group, name)
            media |= claimed


def apply_overrides(
    loaded: LoadedPlugins,
    *,
    check_runners: Iterable[object] = (),
    judges: Iterable[object] = (),
    evidence_resolvers: Iterable[object] = (),
    context_resolvers: Iterable[object] = (),
    extractors: Iterable[object] = (),
) -> LoadedPlugins:
    """Use explicit instances in place of a discovered plugin with the same identity."""
    runners = tuple(check_runners)
    explicit_judges = tuple(judges)
    resolvers = tuple(evidence_resolvers)
    contexts = tuple(context_resolvers)
    explicit_extractors = tuple(extractors)
    _reject_same_name("assay.runners", runners)
    _reject_same_name("assay.judges", explicit_judges)
    _reject_same_name("assay.context_resolvers", contexts)
    _reject_same_name("assay.resolvers", resolvers)
    _reject_resolver_schemes(resolvers)
    _reject_extractor_media(explicit_extractors)
    return LoadedPlugins(
        resolvers=_merge(loaded.resolvers, resolvers, _resolver_overlaps),
        context_resolvers=_merge(loaded.context_resolvers, contexts, _name_overlaps),
        extractors=_merge(loaded.extractors, explicit_extractors, _media_overlaps),
        judges=_merge(loaded.judges, explicit_judges, _name_overlaps),
        created=loaded.created,
    )


def _merge(
    discovered: tuple[object, ...],
    explicit: tuple[object, ...],
    overlaps: Callable[[object, object], bool],
) -> tuple[object, ...]:
    kept = [
        item
        for item in discovered
        if not any(overlaps(item, other) for other in explicit)
    ]
    return explicit + tuple(kept)


def _name_overlaps(discovered: object, explicit: object) -> bool:
    return getattr(discovered, "name", None) == getattr(explicit, "name", None)


def _resolver_overlaps(discovered: object, explicit: object) -> bool:
    if _name_overlaps(discovered, explicit):
        return True
    return bool(
        set(getattr(discovered, "schemes", ())) & set(getattr(explicit, "schemes", ()))
    )


def _media_overlaps(discovered: object, explicit: object) -> bool:
    return bool(
        set(getattr(discovered, "media_types", ()))
        & set(getattr(explicit, "media_types", ()))
    )


def _reject_same_name(group: str, plugins: tuple[object, ...]) -> None:
    seen: set[str] = set()
    for plugin in plugins:
        name = getattr(plugin, "name", None)
        if not isinstance(name, str):
            continue
        if name in seen:
            raise _duplicate(group, name)
        seen.add(name)


def _reject_resolver_schemes(plugins: tuple[object, ...]) -> None:
    seen: set[str] = set()
    for plugin in plugins:
        for scheme in getattr(plugin, "schemes", ()):
            if not isinstance(scheme, str):
                continue
            if scheme in seen:
                raise _duplicate("assay.resolvers", _conflict_name(plugin, scheme))
            seen.add(scheme)


def _reject_extractor_media(plugins: tuple[object, ...]) -> None:
    seen: set[str] = set()
    for plugin in plugins:
        for media in getattr(plugin, "media_types", ()):
            if not isinstance(media, str):
                continue
            if media in seen:
                raise _duplicate("assay.extractors", _conflict_name(plugin, media))
            seen.add(media)


def _conflict_name(plugin: object, token: str) -> str:
    name = getattr(plugin, "name", None)
    if isinstance(name, str) and _NAME.fullmatch(name):
        return name
    return token


def _missing(group: str, name: str) -> ConfigurationError:
    return ConfigurationError(
        "plugin_not_found", context={"group": group, "name": name}
    )


def _duplicate(group: str, name: str) -> ConfigurationError:
    context: dict[str, str] = {"group": group}
    if _NAME.fullmatch(name):
        context["name"] = name
    return ConfigurationError("plugin_duplicate", context=context)


def _invalid(group: str, name: str, reason: str) -> ConfigurationError:
    return ConfigurationError(
        "plugin_invalid",
        context={"group": group, "name": name, "reason": reason},
    )


__all__ = [
    "LoadedPlugins",
    "apply_overrides",
    "call_plugin",
    "close_plugins",
    "load_plugins",
]
