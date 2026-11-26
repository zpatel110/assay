import json
import logging
import os
import sqlite3
import subprocess
import sys
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from probe import PROBE_SPEC, ProbeFacade, ProbeRequest, ProbeResult
from typer.main import get_command

from assay import OperationResult, to_result
from assay.cli import create_app, run
from assay.contract.dod import decode_yaml_document
from assay.contract.normalize import load_task_file

REPO_ROOT = Path(__file__).resolve().parents[2]
PROBE_CLI = REPO_ROOT / "tests" / "support" / "probe_cli.py"
SHIPPED_CLI = "from assay.cli import main; main()"


def _source_environment() -> dict[str, str]:
    environment = os.environ.copy()
    source = str(REPO_ROOT / "src")
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        source if existing is None else f"{source}{os.pathsep}{existing}"
    )
    return environment


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PROBE_CLI), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )


def _shipped_cli(
    cwd: Path,
    *args: str,
    stdout: int | None = None,
    environment: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    process_environment = _source_environment()
    process_environment.update(environment or {})
    return subprocess.run(
        [sys.executable, "-c", SHIPPED_CLI, *args],
        cwd=cwd,
        env=process_environment,
        stdout=stdout if stdout is not None else subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )


def _envelope(stdout: str) -> dict[str, Any]:
    assert stdout.endswith("\n") and stdout.count("\n") == 1, stdout
    envelope: dict[str, Any] = json.loads(stdout)
    return envelope


@pytest.mark.parametrize("outcome", ["ok", "accepted", "rejected", "escalated"])
def test_library_call_and_cli_command_return_same_result(outcome: str) -> None:
    request = ProbeRequest(outcome=outcome, note="same")  # type: ignore[arg-type]
    library_result = ProbeFacade(actor="orchestrator:host").probe(request)
    library_envelope = to_result(
        PROBE_SPEC, lambda: ProbeFacade(actor="orchestrator:host").probe(request)
    )

    completed = _cli(
        "probe",
        "--outcome",
        outcome,
        "--note",
        "same",
        "--as",
        "orchestrator:host",
        "--json",
    )

    envelope = _envelope(completed.stdout)
    assert completed.stderr == ""
    assert envelope["data"] == library_result.model_dump(mode="json")
    assert ProbeResult.model_validate(envelope["data"]) == library_result
    assert completed.returncode == library_envelope.exit_code
    parsed = OperationResult[ProbeResult].model_validate(
        envelope, context={"spec": PROBE_SPEC}
    )
    assert parsed == library_envelope


def test_usage_and_runtime_exit_codes_in_a_real_process() -> None:
    usage = _cli("probe", "--outcome", "not_found", "--as", "human:h", "--json")
    assert usage.returncode == 2
    assert _envelope(usage.stdout)["error"]["code"] == "not_found"
    runtime = _cli("probe", "--outcome", "store_failure", "--as", "human:h", "--json")
    assert runtime.returncode == 1
    assert _envelope(runtime.stdout)["error"]["code"] == "store_failure"
    interrupted = _cli("probe", "--outcome", "interrupt", "--as", "human:h", "--json")
    assert interrupted.returncode == 1
    error = _envelope(interrupted.stdout)["error"]
    assert (error["code"], error["retryable"]) == ("interrupted", True)


def test_json_envelope_on_stdout_with_empty_stderr() -> None:
    for args in (
        ("probe", "--as", "worker:w1", "--json"),
        ("probe", "--outcome", "rejected", "--as", "worker:w1", "--json"),
        ("probe", "--outcome", "crash", "--as", "worker:w1", "--json"),
        ("probe", "--json"),
    ):
        completed = _cli(*args)
        envelope = _envelope(completed.stdout)
        assert envelope["schema"] == "assay/v0.1"
        assert completed.stderr == ""
        exit_code = OperationResult.model_validate(
            envelope, context={"spec": PROBE_SPEC}
        ).exit_code
        assert completed.returncode == exit_code


def test_human_mode_error_goes_to_stderr() -> None:
    completed = _cli("probe", "--outcome", "task_cancelled", "--as", "human:h")
    assert completed.returncode == 2
    assert completed.stdout == ""
    assert completed.stderr.splitlines() == [
        "error[task_cancelled]: The task is cancelled.",
        "task_id=acme#42",
    ]
    ok = _cli("probe", "--as", "human:h")
    assert ok.returncode == 0
    assert ok.stderr == ""
    assert "outcome: ok" in ok.stdout.splitlines()


@pytest.mark.parametrize(
    ("failed_stream", "json_mode"),
    [
        ("stdout", False),
        ("stdout", True),
        ("stderr", False),
        ("both", False),
    ],
    ids=["stdout-human", "stdout-json", "stderr-human", "both-human"],
)
def test_closed_pipe_exits_with_one_output_failure(
    failed_stream: str, json_mode: bool
) -> None:
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    args = [
        sys.executable,
        str(PROBE_CLI),
        "probe",
        "--as",
        "human:h",
    ]
    if failed_stream == "stderr":
        args.extend(["--outcome", "not_found"])
    if json_mode:
        args.append("--json")
    try:
        completed = subprocess.run(
            args,
            cwd=REPO_ROOT,
            stdout=write_fd if failed_stream in {"stdout", "both"} else subprocess.PIPE,
            stderr=write_fd if failed_stream in {"stderr", "both"} else subprocess.PIPE,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
    finally:
        os.close(write_fd)
    assert completed.returncode == 1
    combined_output = (completed.stdout or "") + (completed.stderr or "")
    assert "Exception ignored" not in combined_output
    assert "Traceback" not in combined_output
    if failed_stream == "both":
        return
    output = completed.stderr if failed_stream == "stdout" else completed.stdout
    lines = output.splitlines()
    assert len(lines) == 1
    if json_mode:
        envelope = json.loads(lines[0])
        assert envelope["operation"] == "test.probe"
        assert envelope["error"]["code"] == "output_failure"
        assert envelope["error"]["context"] == {"stream": failed_stream}
    else:
        assert lines == ["error[output_failure]: The result could not be written."]


def test_init_subprocess_is_idempotent_and_preserves_edited_config(
    tmp_path: Path,
) -> None:
    args = (
        "init",
        "--task-type",
        "software-change",
        "--work-type",
        "delivery",
        "--pack",
        "software",
        "--json",
    )
    first = _shipped_cli(
        tmp_path,
        *args,
        environment={"ASSAY_ACTOR": "human:owner"},
    )
    assert first.returncode == 0
    assert first.stderr == ""
    first_envelope = _envelope(first.stdout)
    assert first_envelope["operation"] == "init"
    assert first_envelope["data"]["created_paths"] == [
        ".assay",
        ".assay/.gitignore",
        ".assay/config.yaml",
        ".assay/task.yaml",
    ]
    keys = tmp_path / ".assay" / "keys"
    key_files = {path.name: path.read_bytes() for path in keys.iterdir()}
    genesis = _event_rows(tmp_path)
    config = tmp_path / ".assay" / "config.yaml"
    config.write_text("# edited by the user\nactor: human:edited\n", "utf-8")

    second = _shipped_cli(
        tmp_path,
        *args,
        environment={"ASSAY_ACTOR": "human:owner"},
    )
    assert second.returncode == 0
    assert second.stderr == ""
    second_envelope = _envelope(second.stdout)
    assert second_envelope["data"]["created_paths"] == []
    assert (
        second_envelope["data"]["existing_paths"]
        == first_envelope["data"]["created_paths"]
    )
    assert config.read_text("utf-8") == "# edited by the user\nactor: human:edited\n"
    assert [(seq, event_type) for seq, event_type, _ in genesis] == [
        (1, "key.created"),
        (2, "workspace.opened"),
    ]
    assert _event_rows(tmp_path) == genesis
    assert {path.name: path.read_bytes() for path in keys.iterdir()} == key_files
    assert len(key_files) == 2


def _event_rows(workspace: Path) -> list[tuple[int, str, str]]:
    with closing(sqlite3.connect(workspace / ".assay" / "assay.db")) as connection:
        return connection.execute(
            "SELECT seq, type, hash FROM events ORDER BY seq"
        ).fetchall()


@pytest.mark.parametrize(
    ("environment", "as_actor", "config_actor", "expected_actor"),
    [
        (
            {"ASSAY_ACTOR": "human:environment"},
            None,
            None,
            "human:environment",
        ),
        (
            {"ASSAY_ACTOR": "worker:environment"},
            "human:cli-owner",
            None,
            "human:cli-owner",
        ),
        ({}, None, "orchestrator:configured", "orchestrator:configured"),
    ],
)
def test_init_composes_explicit_environment_config_and_call_actor(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    environment: dict[str, str],
    as_actor: str | None,
    config_actor: str | None,
    expected_actor: str,
) -> None:
    monkeypatch.chdir(tmp_path)
    if config_actor is not None:
        assay_dir = tmp_path / ".assay"
        assay_dir.mkdir()
        (assay_dir / "config.yaml").write_text(
            f"actor: {config_actor}\n",
            encoding="utf-8",
        )
    argv = ["init", "--json"]
    if as_actor is not None:
        argv.extend(["--as", as_actor])
    caplog.set_level(logging.DEBUG, logger="assay.operation")

    code = run(argv, app=create_app(environment=environment))

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    assert _envelope(captured.out)["status"] == "ok"
    records = [
        record
        for record in caplog.records
        if getattr(record, "assay_operation", {}).get("operation") == "init"
    ]
    assert len(records) == 1
    operation = records[0].assay_operation
    kind, actor_id = expected_actor.split(":", 1)
    assert (operation["actor.kind"], operation["actor.id"]) == (kind, actor_id)
    config = decode_yaml_document(
        (tmp_path / ".assay" / "config.yaml").read_text(encoding="utf-8"),
        parameter="CONFIG_FILE",
    )
    assert isinstance(config, dict)
    if config_actor is None:
        assert config["actor"] == expected_actor


def test_init_without_any_actor_reports_actor_required(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ASSAY_ACTOR", "worker:process")

    code = run(["init", "--json"], app=create_app(environment={}))

    captured = capsys.readouterr()
    assert code == 2
    assert captured.err == ""
    envelope = _envelope(captured.out)
    assert envelope["error"]["code"] == "actor_required"
    assert not (tmp_path / ".assay").exists()


@pytest.mark.parametrize(
    ("task_type", "expected_exit"),
    [("", 0), ("   ", 2)],
)
def test_init_subprocess_handles_blank_task_type_without_partial_workspace(
    tmp_path: Path,
    task_type: str,
    expected_exit: int,
) -> None:
    completed = _shipped_cli(
        tmp_path,
        "init",
        "--task-type",
        task_type,
        "--as",
        "human:owner@example.com",
        "--json",
    )

    assert completed.returncode == expected_exit
    assert completed.stderr == ""
    envelope = _envelope(completed.stdout)
    if task_type == "":
        task = load_task_file(
            (tmp_path / ".assay" / "task.yaml").read_text("utf-8")
        ).root
        assert task.task_type == "software-change"
        assert (
            "The scaffolded task uses the selected template's task type."
            in envelope["data"]["guidance"]
        )
    else:
        assert envelope["error"]["code"] == "validation_failed"
        assert not (tmp_path / ".assay").exists()


def test_init_closed_stdout_exits_with_one_output_failure(tmp_path: Path) -> None:
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        completed = _shipped_cli(
            tmp_path,
            "init",
            "--as",
            "human:owner@example.com",
            "--json",
            stdout=write_fd,
        )
    finally:
        os.close(write_fd)

    assert completed.returncode == 1
    assert completed.stdout is None
    lines = completed.stderr.splitlines()
    assert len(lines) == 1
    envelope = json.loads(lines[0])
    assert envelope["operation"] == "init"
    assert envelope["error"]["code"] == "output_failure"
    assert envelope["error"]["context"] == {"stream": "stdout"}


def test_parse_error_envelope_in_json_mode() -> None:
    completed = _cli("probe", "--bogus", "--json")
    assert completed.returncode == 2
    assert completed.stderr == ""
    envelope = _envelope(completed.stdout)
    assert envelope["operation"] == "cli"
    assert envelope["error"]["code"] == "cli_usage"
    assert envelope["error"]["context"] == {"reason": "no_such_option"}
    assert "--bogus" not in completed.stdout
    bare = _cli()
    assert bare.returncode == 2
    assert "Usage: assay" in bare.stdout
    assert bare.stderr == ""


def test_cli_inventory_includes_outcome_submit_command() -> None:
    root = get_command(create_app(environment={}))
    outcome = root.commands.get("outcome")
    assert outcome is not None
    assert outcome.commands.get("submit") is not None


def test_rank_command_is_registered() -> None:
    root = get_command(create_app(environment={}))
    assert root.commands.get("rank") is not None


def test_sentinel_absent_from_process_output(tmp_path: Path) -> None:
    sentinel = f"ASSAY-SENTINEL-{uuid.uuid4()}"
    yaml_file = tmp_path / "secret.yaml"
    yaml_file.write_text(f"outcome: ok\nnote: {{{sentinel}\n", "utf-8")
    runs = [
        ("probe", "--outcome", "crash", "--note", sentinel, "--as", "human:h"),
        (
            "probe",
            "--outcome",
            "crash",
            "--note",
            sentinel,
            "--as",
            "human:h",
            "--json",
        ),
        ("probe", "--as", sentinel, "--json"),
        ("probe", "--as", f"worker:{sentinel}\u0007"),
        ("probe-input", str(yaml_file), "--json"),
        ("probe-input", str(yaml_file)),
        ("probe", f"--{sentinel}"),
    ]
    for args in runs:
        completed = _cli(*args)
        assert completed.returncode in {1, 2}, args
        assert sentinel not in completed.stdout, args
        assert sentinel not in completed.stderr, args
        assert "Traceback" not in completed.stdout + completed.stderr, args
