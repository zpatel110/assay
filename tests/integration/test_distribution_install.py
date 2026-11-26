import json
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
USER_STATE_VARS = (
    "HOME",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "UV_CACHE_DIR",
    "PIP_CACHE_DIR",
    "PIPX_HOME",
    "PIPX_BIN_DIR",
    "PIPX_MAN_DIR",
)


def _isolated_env(workdir: Path) -> dict[str, str]:
    """Environment whose home, caches, and tool locations all live in workdir.

    Interpreters are always passed explicitly, so uv must not download one.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"}
        and not key.startswith(("UV_", "PIP_", "PIPX_", "XDG_"))
    }
    for var in USER_STATE_VARS:
        location = workdir / "user-state" / var.lower()
        location.mkdir(parents=True, exist_ok=True)
        env[var] = str(location)
    env["UV_PYTHON_DOWNLOADS"] = "never"
    env["PIP_CONFIG_FILE"] = os.devnull
    return env


def _run_capturing(
    args: list[str | Path], cwd: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(arg) for arg in args],
        check=False,
        cwd=cwd,
        env=_isolated_env(cwd),
        capture_output=True,
        text=True,
        timeout=600,
    )


def _run(args: list[str | Path], cwd: Path) -> str:
    completed = _run_capturing(args, cwd)
    assert completed.returncode == 0, (
        f"{args} exited {completed.returncode}\n"
        f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
    )
    return completed.stdout


def test_subprocesses_keep_user_state_under_the_test_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("UV_CACHE_DIR", "/leaked/uv-cache")
    monkeypatch.setenv("PIP_INDEX_URL", "https://leaked.invalid/simple")
    dump_user_state = (
        "import json, os; print(json.dumps({k: v for k, v in os.environ.items()"
        " if k == 'HOME' or k.startswith(('UV_', 'PIP_', 'PIPX_', 'XDG_'))}))"
    )
    env = json.loads(_run([sys.executable, "-c", dump_user_state], cwd=tmp_path))
    assert "PIP_INDEX_URL" not in env
    for var in USER_STATE_VARS:
        assert Path(env[var]).is_relative_to(tmp_path), var


@pytest.fixture(scope="module")
def dists(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    workdir = tmp_path_factory.mktemp("build")
    out_dir = workdir / "dist"
    _run(
        ["uv", "build", "--python", sys.executable, "--out-dir", out_dir, REPO_ROOT],
        cwd=workdir,
    )
    (wheel,) = out_dir.glob("assay-*-py3-none-any.whl")
    (sdist,) = out_dir.glob("assay-*.tar.gz")
    return {"wheel": wheel, "sdist": sdist}


def _install_in_clean_venv(dist: Path, workdir: Path) -> Path:
    venv = workdir / "venv"
    _run(["uv", "venv", "--python", sys.executable, venv], cwd=workdir)
    python = venv / "bin" / "python"
    _run(["uv", "pip", "install", "--python", python, dist], cwd=workdir)
    return venv


def _assert_installed_assay_works(venv: Path, workdir: Path) -> None:
    imported_from = _run(
        [venv / "bin" / "python", "-c", "import assay; print(assay.__file__)"],
        cwd=workdir,
    )
    assert Path(imported_from.strip()).is_relative_to(venv)
    help_text = _run([venv / "bin" / "assay", "--help"], cwd=workdir)
    assert "Usage: assay" in help_text
    probe = _run_capturing([venv / "bin" / "assay", "probe", "--json"], cwd=workdir)
    assert probe.returncode == 2, probe.stderr
    assert probe.stderr == ""
    envelope = json.loads(probe.stdout)
    assert envelope["operation"] == "cli"
    assert envelope["error"]["code"] == "cli_usage"
    assert envelope["error"]["context"] == {"reason": "no_such_command"}
    initialized = _run_capturing(
        [
            venv / "bin" / "assay",
            "init",
            "--as",
            "human:installer@example.com",
            "--json",
        ],
        cwd=workdir,
    )
    assert initialized.returncode == 0, initialized.stderr
    assert initialized.stderr == ""
    assert json.loads(initialized.stdout)["operation"] == "init"
    assert (workdir / ".assay" / "task.yaml").is_file()
    assert len(tuple((workdir / ".assay" / "keys").glob("ed25519-*.key"))) == 1
    assert (workdir / ".assay" / "assay.db").is_file()


def test_wheel_contains_package_and_typed_marker(dists: dict[str, Path]) -> None:
    names = zipfile.ZipFile(dists["wheel"]).namelist()
    assert "assay/__init__.py" in names
    assert "assay/py.typed" in names
    assert "assay/store/sqlite/migrations/001_initial.sql" in names
    assert "assay/packs/software/delivery/1.yaml" in names
    assert "assay/packs/software/discovery/1.yaml" in names
    assert "assay/packs/business-ops/billing-dispute/1.yaml" in names
    assert "assay/packs/applied-science/churn-experiment/1.yaml" in names
    assert not any(name.startswith("tests/") for name in names)


def test_sdist_ships_only_package_tests_and_project_files(
    dists: dict[str, Path],
) -> None:
    with tarfile.open(dists["sdist"]) as sdist:
        top_level = {Path(name).parts[1] for name in sdist.getnames()[1:]}
    assert top_level == {
        ".gitignore",
        "LICENSE",
        "PKG-INFO",
        "README.md",
        "pyproject.toml",
        "src",
        "tests",
    }


def test_wheel_installs_in_clean_venv_and_runs_help(
    dists: dict[str, Path], tmp_path: Path
) -> None:
    venv = _install_in_clean_venv(dists["wheel"], tmp_path)
    _assert_installed_assay_works(venv, tmp_path)


def test_sdist_installs_in_clean_venv_and_runs_help(
    dists: dict[str, Path], tmp_path: Path
) -> None:
    venv = _install_in_clean_venv(dists["sdist"], tmp_path)
    _assert_installed_assay_works(venv, tmp_path)


def test_pipx_installs_wheel_and_runs_help(
    dists: dict[str, Path], tmp_path: Path
) -> None:
    _run(
        [sys.executable, "-m", "pipx", "install", "--python", sys.executable]
        + [dists["wheel"]],
        cwd=tmp_path,
    )
    pipx_bin = Path(_isolated_env(tmp_path)["PIPX_BIN_DIR"])
    help_text = _run([pipx_bin / "assay", "--help"], cwd=tmp_path)
    assert "Usage: assay" in help_text
