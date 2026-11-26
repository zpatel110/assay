import importlib.util
import tomllib
from importlib import metadata, resources
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

import assay
from assay.cli import AssayApp, app, main

DISTRIBUTION = "assay"
REPO_ROOT = Path(__file__).resolve().parents[2]
EXTRAS = {"anthropic", "openai", "otel", "container", "keyring"}
TEST_TAXONOMY = {"unit", "integration", "conformance", "scenario", "live"}
TEST_DIRECTORIES = {
    "unit": "unit",
    "integration": "integration",
    "conformance": "conformance",
    "scenarios": "scenario",
    "live": "live",
}
CORE_REQUIREMENTS = [
    "cel-expr-python==0.1.4",
    "cryptography==50.0.2",
    "jmespath==1.0.1",
    "protobuf==6.33.5",
    "pydantic==2.14.3",
    "pyyaml==6.0.3",
    "rfc8785==0.1.4",
    "typer==0.29.1",
    "typing-extensions==4.16.0",
]
EXTRA_REQUIREMENTS = {
    "anthropic": ["anthropic>=2.8"],
    "openai": ["openai>=3.51"],
    "otel": ["opentelemetry-api>=1.45", "opentelemetry-sdk>=1.45"],
    "container": [],
    "keyring": ["keyring>=25.7"],
}

runner = CliRunner()


class _CollectedItem:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.markers: list[Any] = []

    def add_marker(self, marker: Any) -> None:
        self.markers.append(marker)


def _requirements_by_extra() -> dict[str | None, list[str]]:
    extras = metadata.metadata(DISTRIBUTION).get_all("Provides-Extra") or []
    grouped: dict[str | None, list[str]] = {None: [], **{e: [] for e in extras}}
    for line in metadata.requires(DISTRIBUTION) or []:
        requirement, _, marker = (part.strip() for part in line.partition(";"))
        extra = marker.removeprefix("extra == ").strip("'\"") if marker else None
        grouped.setdefault(extra, []).append(requirement)
    return grouped


def test_package_version_matches_distribution_metadata() -> None:
    assert assay.__version__ == metadata.version(DISTRIBUTION)


def test_distribution_requires_python_311_or_newer() -> None:
    assert metadata.metadata(DISTRIBUTION)["Requires-Python"] == ">=3.11"


def test_distribution_declares_the_architecture_extras() -> None:
    declared = set(metadata.metadata(DISTRIBUTION).get_all("Provides-Extra") or [])
    assert declared == EXTRAS


def test_core_requirements_are_exactly_the_pinned_runtime_set() -> None:
    assert _requirements_by_extra()[None] == CORE_REQUIREMENTS


def test_each_extra_declares_exactly_its_architecture_requirements() -> None:
    grouped = _requirements_by_extra()
    del grouped[None]
    assert grouped == EXTRA_REQUIREMENTS


def test_assay_console_script_loads_the_environment_boundary() -> None:
    (entry_point,) = metadata.entry_points(group="console_scripts", name="assay")
    assert entry_point.load() is main
    assert isinstance(app, AssayApp)


def test_shipped_app_has_init_and_task_register_commands() -> None:
    assert [info.name for info in app.registered_commands] == [
        "init",
        "assess",
        "resolve",
        "signal",
        "rebuild",
        "backup",
        "export",
        "verify",
        "rank",
    ]
    assert [
        getattr(info.callback, "__assay_operation__", None)
        for info in app.registered_commands
    ] == [
        "init",
        "assess",
        "resolve",
        "signal",
        "rebuild",
        "backup",
        "export",
        "verify",
        None,
    ]
    assert [info.name for info in app.registered_groups] == [
        "task",
        "outcome",
        "verdict",
        "escalation",
        "audit",
        "followup",
        "key",
        "schema",
        "scorecard",
        "report",
        "calibrate",
    ]
    markers = {
        (group.name, info.name): getattr(info.callback, "__assay_operation__", None)
        for group in app.registered_groups
        if group.typer_instance is not None
        for info in group.typer_instance.registered_commands
    }
    assert markers["task", "register"] == "task.register"
    assert markers["task", "cancel"] == "task.cancel"
    assert markers["scorecard", "show"] == "scorecard.show"
    assert markers["calibrate", "run"] == "calibrate.run"


def test_package_has_pep561_typed_marker() -> None:
    assert resources.files("assay").joinpath("py.typed").is_file()


def test_pytest_registers_the_test_taxonomy() -> None:
    config = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text("utf-8"))
    pytest_config = config["tool"]["pytest"]["ini_options"]
    registered = {
        marker.partition(":")[0].strip() for marker in pytest_config["markers"]
    }
    assert registered == TEST_TAXONOMY
    assert "--strict-markers" in pytest_config["addopts"]


def test_collection_marks_tests_from_each_taxonomy_directory() -> None:
    conftest_path = REPO_ROOT / "tests" / "conftest.py"
    spec = importlib.util.spec_from_file_location("assay_test_taxonomy", conftest_path)
    assert spec is not None and spec.loader is not None
    conftest = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(conftest)
    items = [
        _CollectedItem(REPO_ROOT / "tests" / directory / "test_example.py")
        for directory in TEST_DIRECTORIES
    ]

    conftest.pytest_collection_modifyitems(items)

    assert [[marker.name for marker in item.markers] for item in items] == [
        [marker] for marker in TEST_DIRECTORIES.values()
    ]


def test_help_exits_zero_and_names_the_program() -> None:
    result = runner.invoke(app, ["--help"], prog_name="assay")
    assert result.exit_code == 0
    assert "Usage: assay" in result.output


def test_version_option_prints_the_package_version() -> None:
    result = runner.invoke(app, ["--version"], prog_name="assay")
    assert result.exit_code == 0
    assert result.output.strip() == f"assay {assay.__version__}"
