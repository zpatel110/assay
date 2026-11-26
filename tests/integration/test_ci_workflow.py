import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
SCHEMA_GOLDEN_TEST = REPO_ROOT / "tests" / "conformance" / "test_schema_golden.py"
LICENSE_CHECKER = REPO_ROOT / "scripts" / "check_dependency_licenses.py"
REQUIRED_JOBS = {
    "cel-platform",
    "package",
    "schema-golden",
    "license",
    "offline-core",
}
CHECKOUT_V7_SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"


def _workflow() -> dict[str, Any]:
    assert WORKFLOW_PATH.is_file()
    loaded = yaml.safe_load(WORKFLOW_PATH.read_text("utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _run_commands(job: dict[str, Any]) -> list[str]:
    return [
        step["run"]
        for step in job["steps"]
        if isinstance(step, dict) and isinstance(step.get("run"), str)
    ]


def _schema_golden_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "schema_golden_check", SCHEMA_GOLDEN_TEST
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ci_workflow_is_valid_yaml_with_pull_request_and_release_push() -> None:
    workflow = _workflow()
    assert set(workflow["on"]) == {"pull_request", "push"}
    assert workflow["on"]["push"]["branches"] == ["release/r1"]
    assert workflow["permissions"] == {"contents": "read"}


def test_ci_names_linux_and_macos_jobs() -> None:
    jobs = _workflow()["jobs"]
    assert jobs["linux"]["name"] == "Linux"
    assert jobs["linux"]["runs-on"] == "ubuntu-latest"
    assert jobs["macos"]["name"] == "macOS"
    assert jobs["macos"]["runs-on"] == "macos-latest"


def test_ci_contains_the_required_foundation_jobs() -> None:
    jobs = _workflow()["jobs"]
    assert REQUIRED_JOBS <= jobs.keys()


def test_ci_required_jobs_run_their_owned_checks() -> None:
    jobs = _workflow()["jobs"]
    package_commands = _run_commands(jobs["package"])
    schema_commands = _run_commands(jobs["schema-golden"])
    license_commands = _run_commands(jobs["license"])
    offline_commands = "\n".join(_run_commands(jobs["offline-core"]))

    assert any(command.strip() == "uv build" for command in package_commands)
    assert any(
        "pytest tests/integration/test_distribution_install.py" in command
        for command in package_commands
    )
    assert jobs["package"]["runs-on"] == "${{ matrix.os }}"
    assert jobs["package"]["strategy"]["matrix"]["os"] == [
        "ubuntu-latest",
        "macos-latest",
    ]
    assert any(
        "pytest tests/conformance/test_schema_golden.py" in command
        for command in schema_commands
    )
    assert any(
        command.strip() == "uv run --frozen python scripts/check_dependency_licenses.py"
        for command in license_commands
    )
    assert any(
        command.strip() == "uv sync --locked --all-extras --dev"
        for command in license_commands
    )
    assert "uv sync --locked --no-dev" in offline_commands
    assert "import assay" in offline_commands
    assert "anthropic" in offline_commands
    assert "openai" in offline_commands
    assert "opentelemetry" in offline_commands
    assert "keyring" in offline_commands
    assert "assay --help" in offline_commands


def test_linux_and_macos_keep_their_required_checks() -> None:
    jobs = _workflow()["jobs"]
    linux_commands = "\n".join(_run_commands(jobs["linux"]))
    macos_commands = "\n".join(_run_commands(jobs["macos"]))

    for job_name in ("linux", "macos"):
        assert "uv sync --locked --all-extras" in _run_commands(jobs[job_name])
    assert "ruff check ." in linux_commands
    assert "ruff format --check ." in linux_commands
    assert "mypy src" in linux_commands
    for commands in (linux_commands, macos_commands):
        assert 'pytest -m "not live"' in commands
        assert "--ignore=tests/integration/test_distribution_install.py" in commands


def test_ci_runs_cel_platform_goldens_on_hosted_linux_x86_64_and_arm64() -> None:
    job = _workflow()["jobs"]["cel-platform"]
    commands = "\n".join(_run_commands(job))

    assert job["name"] == "CEL platform (${{ matrix.platform }})"
    assert job["runs-on"] == "${{ matrix.runner }}"
    assert job["strategy"]["matrix"]["include"] == [
        {
            "platform": "Linux x86_64",
            "runner": "ubuntu-latest",
        },
        {
            "platform": "Linux arm64",
            "runner": "ubuntu-24.04-arm",
        },
    ]
    assert "uv sync --locked" in commands
    assert "pytest tests/integration/test_cel_runners.py" in commands


def test_ci_test_steps_are_offline_after_dependency_sync() -> None:
    for job_name, job in _workflow()["jobs"].items():
        for step in job["steps"]:
            if "pytest" not in step.get("run", ""):
                continue
            if job_name == "package":
                assert "UV_OFFLINE" not in step.get("env", {})
                continue
            assert step.get("env", {}).get("UV_OFFLINE") == "true"


def test_schema_golden_guard_fails_if_a_committed_schema_drifts(
    tmp_path: Path,
) -> None:
    schema_golden = _schema_golden_module()
    schemas = tmp_path / "schemas"
    shutil.copytree(schema_golden.SCHEMAS, schemas)
    openapi = schemas / "openapi.json"
    openapi.write_bytes(openapi.read_bytes() + b"\n")

    with pytest.raises(AssertionError, match="schema drift"):
        schema_golden.assert_schema_tree_matches(schemas, schema_golden.SCHEMAS)


def test_all_jobs_use_no_secrets_credentials_or_outbound_services() -> None:
    jobs = _workflow()["jobs"]
    outbound_command = re.compile(
        r"(^|\s)(curl|wget|nc|ssh|telnet|docker\s+login|gh\s+api)(\s|$)",
        re.IGNORECASE,
    )
    for job in jobs.values():
        assert "services" not in job
        assert "secrets" not in str(job).lower()
        for step in job["steps"]:
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step.get("with", {}).get("persist-credentials") is False
            command = step.get("run", "")
            assert "http://" not in command
            assert "https://" not in command
            assert outbound_command.search(command) is None


def test_all_checkout_actions_are_pinned_to_the_current_v7_commit() -> None:
    for job in _workflow()["jobs"].values():
        checkout_steps = [
            step
            for step in job["steps"]
            if step.get("uses", "").startswith("actions/checkout@")
        ]
        assert checkout_steps
        assert all(
            step["uses"] == f"actions/checkout@{CHECKOUT_V7_SHA}"
            for step in checkout_steps
        )


def test_real_dependency_license_check_passes() -> None:
    completed = subprocess.run(
        [sys.executable, str(LICENSE_CHECKER)],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
