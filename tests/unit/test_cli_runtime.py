import io
import json
import logging
import os
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any, Literal

import pytest
import typer
from probe import PROBE_SPEC, ProbeFacade, ProbeRequest, ProbeResult
from probe_cli import app as probe_app

import assay
from assay import (
    ERROR_REGISTRY,
    ConfigurationError,
    InputError,
    OperationResult,
    ValidationFailed,
    to_result,
)
from assay.cli import app as shipped_app
from assay.cli import run
from assay.cli._runtime import decode_input, envelope_line
from assay.config import CONFIG_LEAVES, ConfigLayers, resolve_config
from assay.contract.dod import (
    CanonicalTaskFile,
    TemplateReference,
    decode_yaml_document,
)
from assay.contract.entities import Key
from assay.contract.normalize import PackageTemplateRegistry, load_task_file
from assay.store.sqlite import open_sqlite_store

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "conventions"
VECTORS = json.loads((FIXTURES / "error_registry_vectors.json").read_text("utf-8"))
INJECTABLE = [
    code for code, spec in ERROR_REGISTRY.items() if spec.category != "decision"
]


def _invoke(
    capsys: pytest.CaptureFixture[str], argv: list[str]
) -> tuple[int, str, str]:
    code = run(argv, app=probe_app)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _envelope(stdout: str) -> dict[str, Any]:
    assert stdout.endswith("\n")
    assert stdout.count("\n") == 1
    envelope: dict[str, Any] = json.loads(stdout)
    return envelope


def _nested_value(document: dict[str, Any], dotted: str) -> Any:
    value: Any = document
    for component in dotted.split("."):
        value = value[component]
    return value


@pytest.mark.parametrize(
    ("work_type", "requested_task_type", "expected_task_type"),
    [
        ("delivery", "software-change", "software-change"),
        ("discovery", "software-discovery", "software-discovery"),
        ("delivery", "", "software-change"),
        ("delivery", "   ", None),
    ],
)
@pytest.mark.parametrize("mode", ["persistent", "ephemeral"])
def test_initialize_workspace_scaffolds_each_work_type_and_initial_pack(
    tmp_path: Path,
    work_type: str,
    requested_task_type: str,
    expected_task_type: str | None,
    mode: Literal["persistent", "ephemeral"],
) -> None:
    workspace = tmp_path / "workspace"
    request = assay.InitializeWorkspaceRequest(
        task_type=requested_task_type,
        work_type=work_type,
        pack="software",
        mode=mode,
    )
    if expected_task_type is None:
        with pytest.raises(ValidationFailed):
            assay.initialize_workspace(
                workspace,
                request,
                actor="human:owner@example.com",
            )
        assert not workspace.exists()
        return

    result = assay.initialize_workspace(
        workspace,
        request,
        actor="human:owner@example.com",
    )

    assert result.created_paths == (
        ".assay",
        ".assay/.gitignore",
        ".assay/config.yaml",
        ".assay/task.yaml",
    )
    assert result.existing_paths == ()
    assert result.mode == mode
    assert result.trust_tier == "co-located"
    if requested_task_type == "":
        assert (
            "The scaffolded task uses the selected template's task type."
            in result.guidance
        )

    config = decode_yaml_document(
        (workspace / ".assay" / "config.yaml").read_text("utf-8"),
        parameter="CONFIG_FILE",
    )
    assert isinstance(config, dict)
    assert all(_nested_value(config, leaf) is not ... for leaf in CONFIG_LEAVES)
    assert config["actor"] == "human:owner@example.com"
    file_layer = {leaf: _nested_value(config, leaf) for leaf in CONFIG_LEAVES}
    assert all(
        not isinstance(file_layer[leaf], str)
        for leaf in (
            "judge.min_confidence",
            "audit.sample_rate",
            "audit.flagged_rate",
        )
    )
    resolved = resolve_config(ConfigLayers(file=file_layer))
    assert resolved.config.workspace.mode == mode
    assert resolved.config.dod.trusted_ref == (
        "SET_TO_PROTECTED_REF" if mode == "ephemeral" else None
    )
    assert resolved.config.signing.backend == (
        "ci-secret" if mode == "ephemeral" else "file"
    )
    assert resolved.config.judge.min_confidence == 6000
    assert resolved.config.audit.sample_rate == 500
    assert resolved.config.audit.flagged_rate == 5000

    loaded = load_task_file(
        (workspace / ".assay" / "task.yaml").read_text("utf-8")
    ).root
    assert isinstance(loaded, CanonicalTaskFile)
    assert loaded.task is None
    assert loaded.task_type == expected_task_type
    assert loaded.work_type == work_type
    assert loaded.dod.extends == f"packs/software/{work_type}@1"

    template = PackageTemplateRegistry().resolve(
        TemplateReference.from_string(f"packs/software/{work_type}@1")
    )
    assert template.document.work_type == work_type
    assert template.document.dod.criteria

    assert (workspace / ".assay" / ".gitignore").read_text("utf-8") == (
        "assay.db*\nkeys/\n"
    )
    keys = workspace / ".assay" / "keys"
    if mode == "persistent":
        private_keys = tuple(keys.glob("ed25519-*.key"))
        assert len(private_keys) == 1
        assert private_keys[0].stat().st_mode & 0o777 == 0o600
        assert (workspace / ".assay" / "assay.db").is_file()
    else:
        assert not keys.exists()
        assert not tuple((workspace / ".assay").glob("assay.db*"))
    tracked = [
        path
        for path in workspace.rglob("*")
        if path.is_file()
        and keys not in path.parents
        and not path.name.startswith("assay.db")
    ]
    assert [path.relative_to(workspace).as_posix() for path in sorted(tracked)] == [
        ".assay/.gitignore",
        ".assay/config.yaml",
        ".assay/task.yaml",
    ]
    contents = "\n".join(path.read_text("utf-8") for path in tracked)
    assert "-----BEGIN PRIVATE KEY-----" not in contents
    assert "-----BEGIN OPENSSH PRIVATE KEY-----" not in contents


def test_separated_and_ephemeral_init_names_ruleset_guidance(
    tmp_path: Path,
) -> None:
    ruleset_sentence = (
        "Use a required-workflow ruleset so pull-request code cannot change "
        "the evidence workflow."
    )
    paid_plan_sentence = "A required-workflow ruleset may require a paid hosting plan."
    fallback_sentence = (
        "The fallback is a workflow_run workflow triggered from a protected branch."
    )
    required_sentences = (
        ruleset_sentence,
        paid_plan_sentence,
        fallback_sentence,
    )

    persistent_separated = tmp_path / "persistent-separated"
    separated_result = assay.initialize_workspace(
        persistent_separated,
        assay.InitializeWorkspaceRequest(mode="persistent", tier="separated"),
        actor="human:owner@example.com",
    )
    assert separated_result.trust_tier == "separated"
    assert all(sentence in separated_result.guidance for sentence in required_sentences)
    assert (
        "Start the worker process without .assay or those protected categories visible."
        in separated_result.guidance
    )
    separated_config = decode_yaml_document(
        (persistent_separated / ".assay" / "config.yaml").read_text("utf-8"),
        parameter="CONFIG_FILE",
    )
    assert separated_config["workspace"]["trust_tier"] == "separated"

    separated_store = open_sqlite_store(
        assay.StoreOpenRequest(
            workspace_root=persistent_separated,
            path=persistent_separated / ".assay" / "assay.db",
            busy_timeout_ms=5_000,
            inline_max_bytes=1_048_576,
        )
    )
    opened = next(
        event for event in separated_store.events() if event.type == "workspace.opened"
    )
    assert opened.payload["trust_tier"] == "separated"

    ephemeral_colocated = tmp_path / "ephemeral-colocated"
    ephemeral_result = assay.initialize_workspace(
        ephemeral_colocated,
        assay.InitializeWorkspaceRequest(mode="ephemeral", tier="co-located"),
        actor="human:owner@example.com",
    )
    assert ephemeral_result.trust_tier == "co-located"
    assert all(sentence in ephemeral_result.guidance for sentence in required_sentences)
    assert (
        "Start the worker process without .assay or those protected categories visible."
        not in ephemeral_result.guidance
    )
    ephemeral_config = decode_yaml_document(
        (ephemeral_colocated / ".assay" / "config.yaml").read_text("utf-8"),
        parameter="CONFIG_FILE",
    )
    assert ephemeral_config["workspace"]["trust_tier"] == "co-located"

    persistent_colocated = tmp_path / "persistent-colocated"
    colocated_result = assay.initialize_workspace(
        persistent_colocated,
        assay.InitializeWorkspaceRequest(mode="persistent", tier="co-located"),
        actor="human:owner@example.com",
    )
    assert colocated_result.trust_tier == "co-located"
    assert ruleset_sentence not in colocated_result.guidance
    colocated_config = decode_yaml_document(
        (persistent_colocated / ".assay" / "config.yaml").read_text("utf-8"),
        parameter="CONFIG_FILE",
    )
    assert colocated_config["workspace"]["trust_tier"] == "co-located"


def test_worker_cannot_initialize_workspace(tmp_path: Path) -> None:
    workspace = tmp_path / "worker-init"

    with pytest.raises(assay.OperationForbidden) as caught:
        assay.initialize_workspace(
            workspace,
            assay.InitializeWorkspaceRequest(),
            actor="worker:worker-1",
        )

    assert caught.value.code == "operation_forbidden"
    assert not (workspace / ".assay").exists()


def test_initialize_workspace_checks_pack_before_creating_workspace(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "missing-pack"

    with pytest.raises(ConfigurationError) as caught:
        assay.initialize_workspace(
            workspace,
            assay.InitializeWorkspaceRequest(pack="missing-pack"),
            actor="human:owner@example.com",
        )

    assert caught.value.code == "pack_not_found"
    assert not workspace.exists()

    for name, actor in (
        ("invalid-actor", "not an actor"),
        ("reserved-actor", "assay:system"),
    ):
        workspace = tmp_path / name

        with pytest.raises(assay.InvalidActor):
            assay.initialize_workspace(
                workspace,
                assay.InitializeWorkspaceRequest(),
                actor=actor,
            )

        assert not workspace.exists()


def test_initialize_workspace_gitignore_excludes_keys_and_database(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    assay.initialize_workspace(
        workspace,
        assay.InitializeWorkspaceRequest(),
        actor="human:owner@example.com",
    )
    subprocess.run(
        ["git", "init", "--quiet", str(workspace)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=True,
    )

    for path in (".assay/keys/example.key", ".assay/assay.db"):
        ignored = subprocess.run(
            [
                "git",
                "-C",
                str(workspace),
                "check-ignore",
                "--quiet",
                "--no-index",
                "--",
                path,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
            check=False,
        )
        assert ignored.returncode == 0, path


def test_initialize_workspace_is_idempotent_and_preserves_user_edits(
    tmp_path: Path,
) -> None:
    request = assay.InitializeWorkspaceRequest(task_type="software-change")
    first = assay.initialize_workspace(
        tmp_path, request, actor="human:owner@example.com"
    )
    keys = tmp_path / ".assay" / "keys"
    key_files = {path.name: path.read_bytes() for path in keys.iterdir()}
    store = open_sqlite_store(
        assay.StoreOpenRequest(
            workspace_root=tmp_path,
            path=tmp_path / ".assay" / "assay.db",
            busy_timeout_ms=5_000,
            inline_max_bytes=1_048_576,
        )
    )
    genesis = list(store.events())
    config = tmp_path / ".assay" / "config.yaml"
    config.write_text("# user-owned config\nactor: human:edited\n", "utf-8")

    second = assay.initialize_workspace(
        tmp_path, request, actor="human:other@example.com"
    )

    assert first.created_paths
    assert second.created_paths == ()
    assert second.existing_paths == (
        ".assay",
        ".assay/.gitignore",
        ".assay/config.yaml",
        ".assay/task.yaml",
    )
    assert config.read_text("utf-8") == "# user-owned config\nactor: human:edited\n"
    assert [(event.seq, event.type) for event in genesis] == [
        (1, "key.created"),
        (2, "workspace.opened"),
    ]
    assert list(store.events()) == genesis
    assert {path.name: path.read_bytes() for path in keys.iterdir()} == key_files
    (active,) = store.query(Key, active=True)
    assert genesis[0].payload["key_id"] == active.key_id
    assert f"ed25519-{active.key_id}.key" in key_files


def test_shipped_init_command_uses_operation_renderer(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    code = run(
        [
            "init",
            "--task-type",
            "software-change",
            "--work-type",
            "delivery",
            "--pack",
            "software",
            "--as",
            "human:owner@example.com",
            "--json",
        ],
        app=shipped_app,
    )
    captured = capsys.readouterr()
    envelope = _envelope(captured.out)
    assert code == 0
    assert captured.err == ""
    assert envelope["operation"] == "init"
    assert envelope["status"] == "ok"
    assert envelope["data"]["created_paths"][-1] == ".assay/task.yaml"


@pytest.mark.parametrize(
    "token",
    [
        ".nan",
        ".NaN",
        ".NAN",
        ".inf",
        ".Inf",
        ".INF",
        "-.inf",
        "+.inf",
        "-.Inf",
        "+.Inf",
        "-.INF",
        "+.INF",
    ],
)
def test_decode_input_rejects_yaml_non_finite_numbers(token: str) -> None:
    with pytest.raises(InputError) as caught:
        decode_input("REQUEST_FILE", f"value: {token}\n", format="yaml")
    assert caught.value.code == "input_malformed"
    assert caught.value.detail.field == "REQUEST_FILE"
    assert caught.value.detail.context == {
        "parameter": "REQUEST_FILE",
        "format": "yaml",
        "line": 1,
        "column": 8,
    }


def test_decode_input_rejects_top_level_empty_audit_value() -> None:
    with pytest.raises(InputError) as caught:
        decode_input("REQUEST_FILE", "audit:\n", format="yaml")
    assert caught.value.code == "input_malformed"
    assert caught.value.detail.field == "REQUEST_FILE"
    assert caught.value.detail.context == {
        "parameter": "REQUEST_FILE",
        "format": "yaml",
        "line": 1,
        "column": 7,
    }


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_decode_input_keeps_rejecting_json_non_finite_numbers(token: str) -> None:
    with pytest.raises(InputError) as caught:
        decode_input("REQUEST_FILE", f'{{"value": {token}}}', format="json")
    assert caught.value.code == "input_malformed"
    assert caught.value.detail.context == {
        "parameter": "REQUEST_FILE",
        "format": "json",
    }


def test_decode_input_preserves_finite_numbers_and_ordinary_strings() -> None:
    assert decode_input(
        "REQUEST_FILE",
        'fraction: 1.25\ninteger: 2\nword: nan\nquoted: ".nan"\n',
        format="yaml",
    ) == {
        "fraction": "1.25",
        "integer": 2,
        "word": "nan",
        "quoted": ".nan",
    }


class _CapturingHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def assay_logs() -> Iterator[_CapturingHandler]:
    handler = _CapturingHandler()
    logger = logging.getLogger("assay")
    previous = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    try:
        yield handler
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous)


@pytest.mark.parametrize("code", INJECTABLE)
def test_every_registry_error_maps_to_envelope_and_exit(
    capsys: pytest.CaptureFixture[str], code: str
) -> None:
    row = next(v for v in VECTORS["vectors"] if v["code"] == code)
    exit_code, out, err = _invoke(
        capsys, ["probe", "--outcome", code, "--as", VECTORS["probe_actor"], "--json"]
    )
    assert exit_code == row["exit"] == ERROR_REGISTRY[code].exit_code
    assert out == row["envelope"] + "\n"
    assert err == ""


@pytest.mark.parametrize("code", ["decision_rejected", "decision_escalated"])
def test_probe_rejects_decision_error_codes(
    capsys: pytest.CaptureFixture[str], code: str
) -> None:
    with pytest.raises(ValueError):
        ProbeRequest(outcome=code)  # type: ignore[arg-type]
    exit_code, out, _ = _invoke(
        capsys, ["probe", "--outcome", code, "--as", "human:h", "--json"]
    )
    envelope = _envelope(out)
    assert exit_code == 2
    assert envelope["operation"] == "test.probe"
    assert envelope["error"]["code"] == "validation_failed"
    assert envelope["error"]["field"] == "/outcome"


@pytest.mark.parametrize(
    ("outcome", "exit_expected"), [("accepted", 0), ("rejected", 10), ("escalated", 20)]
)
def test_decision_envelopes_and_exits(
    capsys: pytest.CaptureFixture[str], outcome: str, exit_expected: int
) -> None:
    exit_code, out, err = _invoke(
        capsys, ["probe", "--outcome", outcome, "--as", "orchestrator:host", "--json"]
    )
    envelope = _envelope(out)
    assert exit_code == exit_expected
    assert envelope["status"] == "decision"
    assert envelope["decision"] == outcome
    assert "error" not in envelope
    assert envelope["data"] == {
        "outcome": outcome,
        "actor": {"kind": "orchestrator", "id": "host"},
        "note": "",
    }
    assert err == ""


@pytest.mark.parametrize(
    "vector",
    json.loads((FIXTURES / "cli_parse_vectors.json").read_text("utf-8")),
    ids=lambda vector: vector["name"],
)
def test_parse_time_vectors(
    capsys: pytest.CaptureFixture[str], vector: dict[str, Any]
) -> None:
    exit_code, out, err = _invoke(capsys, vector["argv"])
    assert exit_code == vector["expect_exit"]
    for token in vector.get("absent", []):
        assert token not in out
        assert token not in err
    if vector["stdout"] == "envelope":
        envelope = _envelope(out)
        assert envelope["operation"] == vector["expect_operation"]
        assert envelope["status"] == "error"
        error = envelope["error"]
        assert error["code"] == vector["expect_code"]
        assert error["field"] == vector["expect_field"]
        assert error["context"].get("reason") == vector["expect_reason"]
        assert error["context"].get("parameter") == vector["expect_parameter"]
        assert "data" not in envelope
        assert envelope["warnings"] == []
    elif vector["stdout"] == "help":
        assert "Usage: assay" in out
    elif vector["stdout"] == "version":
        assert out == f"assay {assay.__version__}\n"
    else:
        assert out == ""
    if vector["stderr"] == "error":
        lines = err.splitlines()
        assert lines[0].startswith(f"error[{vector['expect_code']}]: ")
        if vector["expect_field"] is not None:
            assert f"field: {vector['expect_field']}" in lines
        if vector["expect_reason"] is not None:
            assert f"reason={vector['expect_reason']}" in lines
    else:
        assert err == ""


def test_request_building_failures_use_command_operation(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    directory = tmp_path / "dir"
    directory.mkdir()
    latin1 = tmp_path / "latin1.yaml"
    latin1.write_bytes(b"outcome: caf\xe9\n")
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("outcome: [ok\n", "utf-8")
    bad_json = tmp_path / "bad.json"
    bad_json.write_text('{"outcome": "ok"\n  ]', "utf-8")
    not_mapping = tmp_path / "list.json"
    not_mapping.write_text("[1, 2]", "utf-8")
    cases: list[tuple[list[str], str, dict[str, Any], str | None]] = [
        (
            ["probe", "--as", "worker", "--json"],
            "invalid_actor",
            {"source": "cli_flag", "reason": "missing_separator"},
            "--as",
        ),
        (
            ["probe-input", str(tmp_path / "missing.yaml"), "--json"],
            "input_unreadable",
            {"parameter": "REQUEST_FILE", "reason": "missing"},
            "REQUEST_FILE",
        ),
        (
            ["probe-input", str(directory), "--json"],
            "input_unreadable",
            {"parameter": "REQUEST_FILE", "reason": "not_file"},
            "REQUEST_FILE",
        ),
        (
            ["probe-input", str(latin1), "--json"],
            "input_unreadable",
            {"parameter": "REQUEST_FILE", "reason": "not_utf8"},
            "REQUEST_FILE",
        ),
        (
            ["probe-input", str(bad_yaml), "--json"],
            "input_malformed",
            {"parameter": "REQUEST_FILE", "format": "yaml", "line": 2, "column": 1},
            "REQUEST_FILE",
        ),
        (
            ["probe-input", str(bad_json), "--format", "json", "--json"],
            "input_malformed",
            {"parameter": "REQUEST_FILE", "format": "json", "line": 2, "column": 3},
            "REQUEST_FILE",
        ),
        (
            ["probe-input", str(not_mapping), "--format", "json", "--json"],
            "validation_failed",
            {"error_count": 1, "errors": [{"pointer": "", "type": "model_type"}]},
            "",
        ),
        (
            ["probe", "--outcome", "nonsense", "--as", "human:h", "--json"],
            "validation_failed",
            None,
            "/outcome/*",
        ),
    ]
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        locked = tmp_path / "locked.yaml"
        locked.write_text("outcome: ok\n", "utf-8")
        locked.chmod(0)
        cases.append(
            (
                ["probe-input", str(locked), "--json"],
                "input_unreadable",
                {"parameter": "REQUEST_FILE", "reason": "permission"},
                "REQUEST_FILE",
            )
        )
    for argv, code, context, field in cases:
        exit_code, out, err = _invoke(capsys, argv)
        envelope = _envelope(out)
        assert envelope["operation"] == "test.probe", argv
        assert envelope["error"]["code"] == code, argv
        if context is not None:
            assert envelope["error"]["context"] == context, argv
        assert envelope["error"]["field"] == field, argv
        assert exit_code == 2
        assert err == ""
        assert str(tmp_path) not in out


@pytest.mark.parametrize(
    "case",
    json.loads((FIXTURES / "validation_error_cases.json").read_text("utf-8")),
    ids=lambda case: case["name"],
)
def test_validation_error_pointers(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, case: dict[str, Any]
) -> None:
    sentinel = f"ASSAY-SENTINEL-{uuid.uuid4()}"
    request_file = tmp_path / "request.json"
    request_file.write_text(
        json.dumps(case["input"]).replace("__SENTINEL__", sentinel), "utf-8"
    )
    exit_code, out, err = _invoke(
        capsys, ["probe-input", str(request_file), "--format", "json", "--json"]
    )
    envelope = _envelope(out)
    assert exit_code == 2
    error = envelope["error"]
    assert error["code"] == "validation_failed"
    assert error["field"] == case["expect_field"]
    assert error["context"]["error_count"] == case["expect_error_count"]
    assert error["context"]["errors"] == case["expect_errors"]
    assert sentinel not in out + err


def test_json_mode_writes_only_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (
        ["probe", "--as", "human:h", "--json"],
        ["probe", "--outcome", "store_busy", "--json", "--as", "human:h"],
        ["probe", "--json", "--outcome", "crash", "--as", "human:h"],
        ["probe", "--json", "--outcome", "interrupt", "--as", "human:h"],
        ["probe", "--json"],
    ):
        exit_code, out, err = _invoke(capsys, argv)
        envelope = _envelope(out)
        assert err == ""
        assert (
            exit_code
            == OperationResult.model_validate(
                envelope, context={"spec": PROBE_SPEC}
            ).exit_code
        )


def test_human_mode_streams(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code, out, err = _invoke(
        capsys, ["probe", "--as", "worker:a7", "--note", "hi"]
    )
    assert exit_code == 0
    assert "outcome: ok" in out.splitlines()
    assert err == ""

    exit_code, out, err = _invoke(
        capsys, ["probe", "--outcome", "rejected", "--as", "worker:a7"]
    )
    assert exit_code == 10
    assert out.splitlines()[0] == "decision: rejected"
    assert err == ""

    exit_code, out, err = _invoke(
        capsys, ["probe", "--outcome", "plugin_invalid", "--as", "human:h"]
    )
    assert exit_code == 2
    assert out == ""
    assert err.splitlines() == [
        "error[plugin_invalid]: A plugin is not valid.",
        "group=assay.extractors",
        "name=acme_csv",
        "reason=protocol",
    ]

    exit_code, out, err = _invoke(capsys, ["probe", "--as", "nope"])
    assert exit_code == 2
    assert out == ""
    assert err.splitlines() == [
        "error[invalid_actor]: The actor is not a valid KIND:ID value.",
        "field: --as",
        "source=cli_flag",
        "reason=missing_separator",
    ]

    exit_code, out, err = _invoke(
        capsys, ["probe", "--outcome", "assessment_failed", "--as", "h:x"]
    )
    assert err.splitlines()[0].startswith("error[invalid_actor]")
    exit_code, out, err = _invoke(
        capsys, ["probe", "--outcome", "assessment_failed", "--as", "human:h"]
    )
    assert exit_code == 1
    assert 'failed_outcomes=["o-1","o-2"]' in err.splitlines()


def test_help_and_version_unchanged(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = _invoke(capsys, ["--help"])
    assert code == 0
    assert "Usage: assay" in out
    assert err == ""
    code, out, err = _invoke(capsys, ["probe", "--help"])
    assert code == 0
    assert "--json" in out
    assert "--as" in out
    assert err == ""
    code, out, err = _invoke(capsys, ["--version"])
    assert (code, out, err) == (0, f"assay {assay.__version__}\n", "")


def test_validation_error_drops_input_values(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    sentinel = f"ASSAY-SENTINEL-{uuid.uuid4()}"
    request_file = tmp_path / "request.yaml"
    request_file.write_text(f"outcome: {sentinel}\nitems:\n  - ref: 7\n", "utf-8")
    exit_code, out, err = _invoke(capsys, ["probe-input", str(request_file), "--json"])
    envelope = _envelope(out)
    assert exit_code == 2
    assert envelope["error"]["code"] == "validation_failed"
    assert {e["pointer"] for e in envelope["error"]["context"]["errors"]} >= {
        "/items/0/ref"
    }
    assert all(
        set(e) == {"pointer", "type"} for e in envelope["error"]["context"]["errors"]
    )
    assert sentinel not in out + err
    for word in ("msg", "input", "url", "ctx"):
        assert f'"{word}"' not in out


@pytest.mark.parametrize("failed_stream", ["stdout", "stderr"])
def test_output_failure_discards_failed_stream_and_reports_on_other_stream(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    failed_stream: str,
) -> None:
    class Broken(io.StringIO):
        def write(self, text: str) -> int:
            raise BrokenPipeError

        def fileno(self) -> int:
            return write_fd

    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    argv = ["probe", "--as", "human:h", "--json"]
    if failed_stream == "stderr":
        argv = ["probe", "--outcome", "not_found", "--as", "human:h"]
    try:
        monkeypatch.setattr(sys, failed_stream, Broken())
        code = run(argv, app=probe_app)
        monkeypatch.undo()
        captured = capsys.readouterr()
        assert code == 1
        assert os.write(write_fd, b"discarded") == len(b"discarded")
    finally:
        os.close(write_fd)
    output = captured.err if failed_stream == "stdout" else captured.out
    lines = output.splitlines()
    assert len(lines) == 1
    if failed_stream == "stdout":
        envelope = json.loads(lines[0])
        assert envelope["operation"] == "test.probe"
        assert envelope["error"]["code"] == "output_failure"
        assert envelope["error"]["context"] == {"stream": failed_stream}
    else:
        assert lines == ["error[output_failure]: The result could not be written."]


def test_output_failure_discards_both_broken_streams(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Broken(io.StringIO):
        def __init__(self, descriptor: int) -> None:
            super().__init__()
            self.descriptor = descriptor

        def write(self, text: str) -> int:
            raise BrokenPipeError

        def fileno(self) -> int:
            return self.descriptor

    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    os.close(stdout_read)
    os.close(stderr_read)
    try:
        monkeypatch.setattr(sys, "stdout", Broken(stdout_write))
        monkeypatch.setattr(sys, "stderr", Broken(stderr_write))
        code = run(["probe", "--as", "human:h", "--json"], app=probe_app)
        monkeypatch.undo()
        capsys.readouterr()
        assert code == 1
        assert os.write(stdout_write, b"discarded") == len(b"discarded")
        assert os.write(stderr_write, b"discarded") == len(b"discarded")
    finally:
        os.close(stdout_write)
        os.close(stderr_write)


@pytest.mark.parametrize("unavailable", ["none", "closed"])
def test_unavailable_stdout_is_one_output_failure(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    unavailable: str,
) -> None:
    stdout: io.StringIO | None = None
    if unavailable == "closed":
        stdout = io.StringIO()
        stdout.close()
    monkeypatch.setattr(sys, "stdout", stdout)
    code = run(["probe", "--as", "human:h", "--json"], app=probe_app)
    monkeypatch.undo()
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    envelope = _envelope(captured.err)
    assert envelope["operation"] == "test.probe"
    assert envelope["error"]["code"] == "output_failure"
    assert envelope["error"]["context"] == {"stream": "stdout"}
    assert "Traceback" not in captured.err


@pytest.mark.parametrize(
    ("failure_kind", "expected_code"),
    [("interrupt", "interrupted"), ("runtime", "internal_error")],
)
def test_parse_time_option_callback_failures_are_sanitized(
    capsys: pytest.CaptureFixture[str],
    assay_logs: _CapturingHandler,
    failure_kind: str,
    expected_code: str,
) -> None:
    sentinel = "sentinel-secret"

    def fail_during_parse(value: bool) -> bool:
        if value and failure_kind == "interrupt":
            raise KeyboardInterrupt
        if value:
            raise RuntimeError(sentinel)
        return value

    throwaway = typer.Typer(name="assay")

    @throwaway.callback()
    def main(
        explode: Annotated[
            bool, typer.Option("--explode", callback=fail_during_parse)
        ] = False,
        json_mode: Annotated[bool, typer.Option("--json")] = False,
    ) -> None:
        pass

    code = run(["--explode", "--json"], app=throwaway)
    captured = capsys.readouterr()
    envelope = _envelope(captured.out)
    assert code == 1
    assert captured.err == ""
    assert envelope["operation"] == "cli"
    assert envelope["error"]["code"] == expected_code
    assert sentinel not in captured.out
    assert len(assay_logs.records) == 1
    assert sentinel not in repr(assay_logs.records[0].__dict__)


def test_sentinel_never_reaches_output_or_logs(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, assay_logs: _CapturingHandler
) -> None:
    sentinel = f"ASSAY-SENTINEL-{uuid.uuid4()}"
    yaml_file = tmp_path / "secret.yaml"
    yaml_file.write_text(f"outcome: ok\nnote: [{sentinel}\n", "utf-8")
    value_file = tmp_path / "value.json"
    value_file.write_text(json.dumps({"outcome": sentinel}), "utf-8")
    key_file = tmp_path / "key.json"
    key_file.write_text(
        json.dumps({"outcome": "ok", "labels": {sentinel: "x"}}), "utf-8"
    )
    runs = [
        ["probe", "--outcome", "crash", "--note", sentinel, "--as", "human:h"],
        [
            "probe",
            "--outcome",
            "crash",
            "--note",
            sentinel,
            "--as",
            "human:h",
            "--json",
        ],
        ["probe", "--as", sentinel],
        ["probe", "--as", f"worker:{sentinel}\u0007", "--json"],
        ["probe", "--as", f"robot:{sentinel}"],
        ["probe-input", str(yaml_file)],
        ["probe-input", str(yaml_file), "--json"],
        ["probe-input", str(value_file), "--format", "json", "--json"],
        ["probe-input", str(key_file), "--format", "json"],
        ["probe", f"--{sentinel}", "--json"],
        [sentinel, "--json"],
    ]
    for argv in runs:
        exit_code, out, err = _invoke(capsys, argv)
        assert exit_code in {1, 2}, argv
        assert sentinel not in out, argv
        assert sentinel not in err, argv
        assert "Traceback" not in out + err

    def build_bad_error() -> ProbeResult:
        return ERROR_REGISTRY["not_found"].error_class(
            "not_found", context={"entity": "task", "secret": sentinel}
        )  # type: ignore[return-value]

    result = to_result(PROBE_SPEC, build_bad_error)
    assert result.error is not None
    assert result.error.context == {"exception_type": "TypeError"}
    assert sentinel not in envelope_line(result)

    assert assay_logs.records
    for record in assay_logs.records:
        assert sentinel not in record.getMessage()
        assert sentinel not in repr(record.__dict__)
        assert record.exc_info is None


def test_probe_commands_carry_operation_marker() -> None:
    markers = {
        info.name: getattr(info.callback, "__assay_operation__", None)
        for info in probe_app.registered_commands
    }
    assert markers == {
        "assess": "assess",
        "backup": "backup",
        "export": "export",
        "init": "init",
        "probe": "test.probe",
        "probe-input": "test.probe",
        "rank": None,
        "rebuild": "rebuild",
        "resolve": "resolve",
        "signal": "signal",
        "verify": "verify",
    }


def test_library_call_and_in_process_command_agree(
    capsys: pytest.CaptureFixture[str],
) -> None:
    library = to_result(
        PROBE_SPEC,
        lambda: ProbeFacade(actor="worker:a7").probe(
            ProbeRequest(outcome="escalated", note="n")
        ),
    )
    exit_code, out, _ = _invoke(
        capsys,
        [
            "probe",
            "--outcome",
            "escalated",
            "--note",
            "n",
            "--as",
            "worker:a7",
            "--json",
        ],
    )
    assert out == envelope_line(library)
    assert exit_code == library.exit_code == 20
