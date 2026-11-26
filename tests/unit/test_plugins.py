"""Plugin discovery and the reusable conformance helpers."""

from __future__ import annotations

import sys
from importlib.metadata import EntryPoint
from pathlib import Path

import pytest

from assay.errors import ConfigurationError, PluginFailure
from assay.plugins import (
    LoadedPlugins,
    apply_overrides,
    call_plugin,
    close_plugins,
    load_plugins,
)
from assay.testing import (
    assert_conformant,
    check_runner_conformance,
    context_resolver_conformance,
    evidence_resolver_conformance,
    extractor_conformance,
    judge_provider_conformance,
    signer_conformance,
    state_store_conformance,
)

_FIXTURE = Path(__file__).parents[1] / "fixtures" / "fake_plugin" / "src"
sys.path.insert(0, str(_FIXTURE))


def _entry(group: str, name: str, value: str) -> EntryPoint:
    return EntryPoint(name=name, value=value, group=group)


def test_a_third_party_context_resolver_is_conformant(tmp_path: Path) -> None:
    from fake_plugin import (
        context_factory,
        extractor_factory,
        judge_factory,
        resolver_factory,
        runner_factory,
        signer_factory,
        store_factory,
    )

    reports = [
        context_resolver_conformance(context_factory, name="demo-context"),
        evidence_resolver_conformance(
            resolver_factory, name="demo-resolver", workspace_root=tmp_path
        ),
        extractor_conformance(extractor_factory, name="demo-extractor"),
        judge_provider_conformance(judge_factory, name="demo-judge"),
        check_runner_conformance(runner_factory, name="demo-runner"),
        signer_conformance(signer_factory, name="demo-signer"),
        state_store_conformance(store_factory, name="demo-store", tmp_dir=tmp_path),
    ]
    for report in reports:
        assert report.passed is True
        assert_conformant(report)


def test_discovery_loads_the_fixture_without_its_internals() -> None:
    loaded = load_plugins(
        entries=[
            _entry(
                "assay.context_resolvers", "demo-context", "fake_plugin:context_factory"
            ),
            _entry("assay.resolvers", "demo-resolver", "fake_plugin:resolver_factory"),
            _entry(
                "assay.extractors", "demo-extractor", "fake_plugin:extractor_factory"
            ),
            _entry("assay.runners", "custom-runner", "fake_plugin:context_factory"),
            _entry("assay.packs", "demo-pack", "fake_plugin:context_factory"),
        ]
    )
    assert [type(item).__name__ for item in loaded.context_resolvers] == ["DemoContext"]
    assert loaded.resolvers[0].schemes == ("demo",)  # type: ignore[attr-defined]
    assert loaded.extractors[0].media_types == ("application/x-demo",)  # type: ignore[attr-defined]


def test_duplicate_and_malformed_plugins_fail_clearly() -> None:
    with pytest.raises(ConfigurationError) as invalid:
        load_plugins(
            entries=[_entry("assay.resolvers", "Bad", "fake_plugin:resolver_factory")]
        )
    assert invalid.value.code == "plugin_invalid"
    assert invalid.value.detail.context["reason"] == "name_invalid"
    with pytest.raises(ConfigurationError) as duplicate:
        load_plugins(
            entries=[
                _entry("assay.packs", "demo-pack", "fake_plugin:context_factory"),
                _entry("assay.packs", "demo-pack", "fake_plugin:context_factory"),
            ]
        )
    assert duplicate.value.code == "plugin_duplicate"
    with pytest.raises(ConfigurationError) as builtin:
        load_plugins(
            entries=[_entry("assay.resolvers", "file", "fake_plugin:resolver_factory")]
        )
    assert builtin.value.code == "plugin_duplicate"
    with pytest.raises(ConfigurationError) as media:
        load_plugins(
            entries=[
                _entry("assay.extractors", "overlap", "fake_plugin:json_extractor")
            ]
        )
    assert media.value.code == "plugin_duplicate"
    with pytest.raises(ConfigurationError) as missing:
        load_plugins(judge_provider="demo-judge", entries=[])
    assert missing.value.code == "plugin_not_found"


def test_an_import_or_protocol_failure_names_the_reason() -> None:
    with pytest.raises(ConfigurationError) as imported:
        load_plugins(
            entries=[_entry("assay.resolvers", "missing", "fake_plugin:does_not_exist")]
        )
    assert imported.value.detail.context["reason"] == "import"
    with pytest.raises(ConfigurationError) as mismatch:
        load_plugins(
            entries=[
                _entry(
                    "assay.context_resolvers",
                    "other-name",
                    "fake_plugin:context_factory",
                )
            ]
        )
    assert mismatch.value.detail.context["reason"] == "name_mismatch"


def test_a_plugin_exception_becomes_plugin_failure_and_close_continues() -> None:
    with pytest.raises(PluginFailure) as failure:
        call_plugin("assay.resolvers", "demo-resolver", "resolve", lambda: 1 / 0)
    assert failure.value.detail.context["exception_type"] == "ZeroDivisionError"

    class Broken:
        def close(self) -> None:
            raise RuntimeError("close")

    class Fine:
        def close(self) -> None:
            Fine.closed = True

    Fine.closed = False
    with pytest.raises(PluginFailure):
        close_plugins(
            [
                ("assay.resolvers", "fine", Fine()),
                ("assay.resolvers", "broken", Broken()),
            ]
        )
    assert Fine.closed is True


def test_name_stable_rejects_a_changed_name_and_an_illegal_version(
    tmp_path: Path,
) -> None:
    from fake_plugin.bad_version import factory as bad_version
    from fake_plugin.unstable import factory as unstable

    changed = context_resolver_conformance(unstable, name="unstable")
    illegal = evidence_resolver_conformance(
        bad_version, name="bad-version", workspace_root=tmp_path
    )
    assert [case.case_id for case in changed.cases if not case.passed] == [
        "name_stable"
    ]
    assert [case.case_id for case in illegal.cases if not case.passed] == [
        "name_stable"
    ]


def test_a_sibling_module_importing_internals_fails() -> None:
    root = Path(__file__).parents[1] / "fixtures" / "leaky_plugin"
    sys.path.insert(0, str(root))
    from leaky_plugin import factory

    report = context_resolver_conformance(factory, name="leaky")
    assert [case.case_id for case in report.cases if not case.passed] == [
        "no_internal_imports"
    ]


def test_each_store_case_opens_its_own_workspace(tmp_path: Path) -> None:
    from fake_plugin import store_factory

    seen: list[object] = []

    def factory(request: object) -> object:
        seen.append(request)
        return store_factory(request)

    report = state_store_conformance(factory, name="demo-store", tmp_dir=tmp_path)
    assert report.passed is True
    assert {request.workspace_root.name for request in seen} == {  # type: ignore[attr-defined]
        "structural",
        "name_stable",
        "concurrent_calls",
        "no_internal_imports",
    }
    assert all(
        request.busy_timeout_ms == 5000  # type: ignore[attr-defined]
        and request.inline_max_bytes == 1_048_576  # type: ignore[attr-defined]
        and request.path == request.workspace_root / ".assay" / "assay.db"  # type: ignore[attr-defined]
        for request in seen
    )


def test_explicit_instances_replace_discovered_plugins(tmp_path: Path) -> None:
    from fake_plugin import DemoContext

    from assay.facades import Assessor

    class Named:
        def __init__(self, name: str) -> None:
            self.name = name

    with pytest.raises(ConfigurationError) as duplicate:
        Assessor(tmp_path, check_runners=[Named("same"), Named("same")])  # type: ignore[list-item]
    assert duplicate.value.code == "plugin_duplicate"

    loaded = load_plugins(
        entries=[
            _entry(
                "assay.context_resolvers", "demo-context", "fake_plugin:context_factory"
            )
        ]
    )
    explicit = DemoContext()
    selected = apply_overrides(loaded, context_resolvers=[explicit])
    assert selected.context_resolvers == (explicit,)
    assert any(isinstance(plugin, DemoContext) for _, _, plugin in selected.created)
    DemoContext.closed = False  # type: ignore[attr-defined]

    def remember(self: DemoContext) -> None:
        type(self).closed = True  # type: ignore[attr-defined]

    DemoContext.close = remember  # type: ignore[method-assign]
    close_plugins(selected.created)
    assert DemoContext.closed is True  # type: ignore[attr-defined]
    DemoContext.close = lambda self: None  # type: ignore[method-assign]

    assessor = Assessor(tmp_path, context_resolvers=[explicit])
    assert assessor._context_resolvers[0] is explicit
    assert all(plugin is not explicit for _, _, plugin in assessor._owned)
    assessor.close()


def test_explicit_scheme_and_media_duplicates_fail() -> None:
    class Resolver:
        def __init__(self, name: str) -> None:
            self.name = name
            self.schemes = ("demo",)

    class Extractor:
        media_types = ("application/x-demo",)

    class Judge:
        def __init__(self, name: str) -> None:
            self.name = name

    with pytest.raises(ConfigurationError) as schemes:
        apply_overrides(
            LoadedPlugins(),
            evidence_resolvers=[Resolver("one"), Resolver("two")],
        )
    assert schemes.value.code == "plugin_duplicate"
    with pytest.raises(ConfigurationError) as media:
        apply_overrides(LoadedPlugins(), extractors=[Extractor(), Extractor()])
    assert media.value.code == "plugin_duplicate"
    with pytest.raises(ConfigurationError) as judges:
        apply_overrides(LoadedPlugins(), judges=[Judge("JUDGE"), Judge("JUDGE")])
    assert judges.value.code == "plugin_duplicate"


def test_a_one_shot_explicit_iterable_still_replaces_the_plugin(tmp_path: Path) -> None:
    from fake_plugin import DemoContext

    from assay.facades import Assessor

    explicit = DemoContext()

    def once() -> object:
        yield explicit

    assessor = Assessor(tmp_path, context_resolvers=once())  # type: ignore[arg-type]
    assert assessor._context_resolvers[0] is explicit
    assessor.close()
