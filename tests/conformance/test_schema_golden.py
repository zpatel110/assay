from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, ValidationError

from assay import export_schemas
from assay.config import AssayConfig
from assay.contract.entities import EvidenceItem, Task, TaskPolicySources
from assay.contract.schema import SchemaExportRequest
from assay.events import Event
from assay.events.payloads import KeyCreatedV1

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = REPO_ROOT / "schemas"
JSON_SCHEMAS = SCHEMAS / "json-schema"

ROOT_SCHEMA_NAMES = (
    "task",
    "definition-of-done",
    "outcome",
    "evidence-item",
    "evidence-manifest",
    "readback-evidence-manifest",
    "assessment-record",
    "verdict",
    "escalation",
    "outcome-signal",
    "audit-review",
    "followup",
    "key",
    "scorecard",
    "checker-report",
    "layer-mix-report",
    "calibration-example",
    "calibration-run-report",
    "event",
    "initialize-workspace-request",
    "initialize-workspace-result",
    "register-task-request",
    "register-task-result",
    "cancel-task-request",
    "cancel-task-result",
    "submit-outcome-request",
    "submit-outcome-result",
    "assess-request",
    "assess-result",
    "get-verdict-request",
    "get-verdict-result",
    "import-verdict-request",
    "import-verdict-result",
    "resolve-request",
    "resolve-result",
    "escalation-query",
    "escalation-list-result",
    "signal-request",
    "signal-result",
    "audit-query",
    "audit-list-result",
    "pending-query",
    "pending-list-result",
    "audit-review-request",
    "followup-ack-request",
    "rank-query",
    "rank-result",
    "scorecard-query",
    "scorecard-show-result",
    "checker-report-query",
    "layer-mix-query",
    "calibration-add-request",
    "calibration-run-request",
    "export-request",
    "export-result",
    "verify-request",
    "verify-report",
    "rotate-key-request",
    "rotate-key-result",
    "rebuild-report",
    "backup-request",
    "backup-report",
    "schema-export-request",
    "schema-export-result",
    "assay-config",
    "effective-policy",
    "task-file",
    "portable-cel-artifact",
    "assertion-type-env",
    "operation-result",
    "error-detail",
)
PUBLIC_FILES = tuple(
    sorted(
        (
            *(f"json-schema/{name}.schema.json" for name in ROOT_SCHEMA_NAMES),
            "openapi.json",
            "mcp-tools.json",
        ),
        key=lambda value: value.encode("utf-8"),
    )
)
AUXILIARY_FILES = (
    "schema_file_inventory.txt",
    "schema_aggregate_vectors.json",
    "openapi_operation_vectors.json",
    "mcp_tool_vectors.json",
)
GENERATED_FILES = PUBLIC_FILES + AUXILIARY_FILES

OPENAPI_OPERATIONS = {
    "init",
    "task.register",
    "task.cancel",
    "outcome.submit",
    "assess",
    "verdict.show",
    "verdict.import",
    "key.rotate",
    "resolve",
    "escalation.list",
    "signal",
    "audit.list",
    "audit.review",
    "followup.ack",
    "scorecard.rank",
    "scorecard.show",
    "report.checker",
    "report.layer_mix",
    "calibrate.add",
    "calibrate.run",
    "export",
    "verify",
    "backup",
    "rebuild",
    "schema.export",
}
MCP_TOOLS = {
    "assay_register_task",
    "assay_submit_outcome",
    "assay_assess",
    "assay_get_verdict",
    "assay_rank_agents",
    "assay_resolve_escalation",
    "assay_report_signal",
    "assay_ack_followup",
    "assay_list_pending",
}
MCP_MODEL_PAIRS = {
    "assay_register_task": ("RegisterTaskRequest", "RegisterTaskResult"),
    "assay_submit_outcome": ("SubmitOutcomeRequest", "SubmitOutcomeResult"),
    "assay_assess": ("AssessRequest", "AssessResult"),
    "assay_get_verdict": ("GetVerdictRequest", "GetVerdictResult"),
    "assay_rank_agents": ("RankQuery", "RankResult"),
    "assay_resolve_escalation": ("ResolveRequest", "ResolveResult"),
    "assay_report_signal": ("SignalRequest", "SignalResult"),
    "assay_ack_followup": ("FollowupAckRequest", "Followup"),
    "assay_list_pending": ("PendingQuery", "PendingListResult"),
}


def _run_generator(destination: Path) -> None:
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "assay.contract.schema",
            "--output",
            str(destination),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr


def _generated_files(root: Path) -> tuple[str, ...]:
    return tuple(
        sorted(
            (
                path.relative_to(root).as_posix()
                for path in root.rglob("*")
                if path.is_file()
            ),
            key=lambda value: value.encode("utf-8"),
        )
    )


def assert_schema_tree_matches(actual: Path, expected: Path) -> None:
    assert _generated_files(actual) == _generated_files(expected), (
        "generated schema inventory drift"
    )
    for relative_path in _generated_files(expected):
        assert (actual / relative_path).read_bytes() == (
            expected / relative_path
        ).read_bytes(), f"generated schema drift: {relative_path}"


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text("utf-8"))
    assert isinstance(value, dict)
    return value


def _property_names(value: object) -> set[str]:
    names: set[str] = set()
    if isinstance(value, dict):
        properties = value.get("properties")
        if isinstance(properties, dict):
            names.update(properties)
        for item in value.values():
            names.update(_property_names(item))
    elif isinstance(value, list):
        for item in value:
            names.update(_property_names(item))
    return names


def test_schema_regeneration_is_deterministic_and_matches_goldens(
    tmp_path: Path,
) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"

    _run_generator(first)
    _run_generator(second)

    assert _generated_files(first) == tuple(
        sorted(GENERATED_FILES, key=lambda value: value.encode("utf-8"))
    )
    assert_schema_tree_matches(first, second)
    assert_schema_tree_matches(first, SCHEMAS)
    assert (first / "schema_file_inventory.txt").read_text("utf-8").splitlines() == (
        list(PUBLIC_FILES)
    )
    assert all(
        (first / relative_path).read_bytes().endswith(b"\n")
        for relative_path in GENERATED_FILES
    )


def test_public_export_writes_only_public_files_and_preserves_destination(
    tmp_path: Path,
) -> None:
    destination = tmp_path / "arbitrary"
    preserved_schema = destination / "json-schema" / "existing.txt"
    preserved_vector = destination / "schema_aggregate_vectors.json"
    preserved_schema.parent.mkdir(parents=True)
    preserved_schema.write_bytes(b"keep schema directory\n")
    preserved_vector.write_bytes(b"keep test vector\n")

    result = export_schemas(SchemaExportRequest(destination=str(destination)))

    assert result.destination == str(destination)
    assert result.files == PUBLIC_FILES
    assert preserved_schema.read_bytes() == b"keep schema directory\n"
    assert preserved_vector.read_bytes() == b"keep test vector\n"
    assert _generated_files(destination) == tuple(
        sorted(
            (
                *PUBLIC_FILES,
                "json-schema/existing.txt",
                "schema_aggregate_vectors.json",
            ),
            key=lambda value: value.encode("utf-8"),
        )
    )
    for relative_path in PUBLIC_FILES:
        assert (destination / relative_path).read_bytes() == (
            SCHEMAS / relative_path
        ).read_bytes()


def test_schema_aggregate_vector_hashes_exact_generated_bytes() -> None:
    vector = _load_json(SCHEMAS / "schema_aggregate_vectors.json")
    preimage = b"ASSAY-SCHEMA-EXPORT-V1\x00"
    assert vector["files"] == list(PUBLIC_FILES)
    for relative_path in PUBLIC_FILES:
        file_bytes = (SCHEMAS / relative_path).read_bytes()
        digest = hashlib.sha256(file_bytes).hexdigest()
        assert vector["file_sha256"][relative_path] == digest
        preimage += relative_path.encode("utf-8") + b"\x00" + bytes.fromhex(digest)
    assert vector["aggregate_sha256"] == hashlib.sha256(preimage).hexdigest()


def test_json_schema_roots_are_draft_2020_12_with_public_aliases() -> None:
    for name in ROOT_SCHEMA_NAMES:
        schema = _load_json(JSON_SCHEMAS / f"{name}.schema.json")
        Draft202012Validator.check_schema(schema)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["$id"] == (
            f"https://schemas.assay.dev/assay/v0.1/{name}.schema.json"
        )
        assert "schema_" not in _property_names(schema)


def test_representative_documents_validate_with_independent_validator() -> None:
    policy_sources = TaskPolicySources(
        budget_tokens="builtin",
        budget_wallclock_minutes="builtin",
        budget_cost="builtin",
        provenance="builtin",
        audit_sample_rate="builtin",
        followup_allowed="builtin",
        readback_expected_within="builtin",
    )
    task = Task(
        task_id="task-1",
        task_type="software",
        policy_sources=policy_sources,
        registered_at="2026-11-15T12:00:00Z",
        current_dod_version=1,
    )
    evidence = EvidenceItem(
        name="report",
        media_type="application/json",
        inline={"ok": True},
        fetch_state="not_fetched",
        state="modeled",
        source_match="undeclared",
        mutable=False,
    )
    payload = KeyCreatedV1(
        key_id="21fe31dfa154a261",
        public_key=(
            "ssh-ed25519 "
            "AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"
        ),
        backend="file",
        created_at="2026-11-15T12:00:00Z",
    )
    event = Event(
        event_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
        type="key.created",
        type_version=1,
        at="2026-11-15T12:00:00Z",
        effective_at="2026-11-15T12:00:00Z",
        actor={
            "kind": "assay",
            "id": "bootstrap",
            "identity": "asserted",
        },
        payload=payload.model_dump(mode="json", by_alias=True),
        seq=1,
        prev_hash="0" * 64,
        hash="1" * 64,
    )
    documents = {
        "task": task.model_dump(mode="json", by_alias=True),
        "evidence-item": evidence.model_dump(mode="json", by_alias=True),
        "event": event.model_dump(mode="json", by_alias=True),
        "assay-config": AssayConfig().model_dump(mode="json", by_alias=True),
    }
    for name, document in documents.items():
        schema = _load_json(JSON_SCHEMAS / f"{name}.schema.json")
        Draft202012Validator(schema).validate(document)

    invalid_timestamp = documents["task"] | {
        "registered_at": "2026-11-15 12:00",
    }
    with pytest.raises(ValidationError):
        Draft202012Validator(_load_json(JSON_SCHEMAS / "task.schema.json")).validate(
            invalid_timestamp
        )


def test_invalid_documents_fail_independent_validation() -> None:
    payload = KeyCreatedV1(
        key_id="21fe31dfa154a261",
        public_key=(
            "ssh-ed25519 "
            "AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"
        ),
        backend="file",
        created_at="2026-11-15T12:00:00Z",
    )
    event = Event(
        event_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
        type="key.created",
        type_version=1,
        at="2026-11-15T12:00:00Z",
        effective_at="2026-11-15T12:00:00Z",
        actor={
            "kind": "assay",
            "id": "bootstrap",
            "identity": "asserted",
        },
        payload=payload.model_dump(mode="json", by_alias=True),
        seq=1,
        prev_hash="0" * 64,
        hash="1" * 64,
    ).model_dump(mode="json", by_alias=True)

    with pytest.raises(ValidationError):
        Draft202012Validator(_load_json(JSON_SCHEMAS / "task.schema.json")).validate({})

    with pytest.raises(ValidationError):
        Draft202012Validator(_load_json(JSON_SCHEMAS / "event.schema.json")).validate(
            event | {"payload": {"key_id": "bad"}}
        )

    with pytest.raises(ValidationError):
        Draft202012Validator(_load_json(JSON_SCHEMAS / "event.schema.json")).validate(
            event | {"unexpected": True}
        )

    mcp = _load_json(SCHEMAS / "mcp-tools.json")
    register = next(
        tool for tool in mcp["tools"] if tool["name"] == "assay_register_task"
    )
    with pytest.raises(ValidationError):
        Draft202012Validator(register["inputSchema"]).validate(1)


def test_openapi_covers_every_non_cli_operation_without_security() -> None:
    openapi = _load_json(SCHEMAS / "openapi.json")
    assert openapi["openapi"] == "3.1.0"
    assert set(openapi["paths"]) == {
        f"/v0/{operation}" for operation in OPENAPI_OPERATIONS
    }
    assert "securitySchemes" not in openapi.get("components", {})
    for operation, path_item in openapi["paths"].items():
        assert set(path_item) == {"post"}
        post = path_item["post"]
        assert post["operationId"] == operation.removeprefix("/v0/")
        assert set(post["responses"]) == {"200"}
        assert "security" not in post
        Draft202012Validator.check_schema(
            post["requestBody"]["content"]["application/json"]["schema"]
        )
        Draft202012Validator.check_schema(
            post["responses"]["200"]["content"]["application/json"]["schema"]
        )


def test_mcp_schema_covers_exact_nine_tools_and_utf8_documents() -> None:
    mcp = _load_json(SCHEMAS / "mcp-tools.json")
    tools = mcp["tools"]
    assert {tool["name"] for tool in tools} == MCP_TOOLS
    for tool in tools:
        Draft202012Validator.check_schema(tool["inputSchema"])
        Draft202012Validator.check_schema(tool["outputSchema"])
        request_model, result_model = MCP_MODEL_PAIRS[tool["name"]]
        assert tool["inputSchema"]["title"] == request_model
        assert result_model in tool["outputSchema"]["title"]
    register = next(tool for tool in tools if tool["name"] == "assay_register_task")
    document = register["inputSchema"]["properties"]["document"]
    alternatives = document.get("anyOf", [document])
    assert {"type": "string"} in alternatives
    assert {"type": "null"} in alternatives
    assert all(item.get("contentEncoding") is None for item in alternatives)
