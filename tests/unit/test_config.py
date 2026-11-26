import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from assay._internal.composition import resolve_runtime_config
from assay.config import load_config_layers
from assay.config.models import (
    CONFIG_ENVIRONMENT_NAMES,
    CONFIG_LEAVES,
    RESERVED_SECRET_ENVIRONMENT_NAMES,
    AssayConfig,
    ConfigLayers,
    NormalizedTaskPolicyOverrides,
    SigningConfig,
    WorkspaceConfig,
    environment_name_for_leaf,
    resolve_config,
)
from assay.contract.primitives import DecimalLexeme
from assay.errors import ConfigurationError

CONFIG_FIXTURES = (
    Path(__file__).resolve().parents[1] / "fixtures" / "contract" / "config"
)


def _rate(text: str) -> DecimalLexeme:
    return DecimalLexeme(text=text)


def _fixture(name: str) -> dict[str, Any]:
    value = json.loads((CONFIG_FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def _nested_config_value(config: AssayConfig, leaf: str) -> object:
    value: object = config
    for component in leaf.split("."):
        value = getattr(value, component)
    return value


def _config_with_path(*, tier: str, leaf: str, value: str) -> dict[str, object]:
    config: dict[str, object] = {"workspace": {"trust_tier": tier}}
    current = config
    components = leaf.split(".")
    for component in components[:-1]:
        child: dict[str, object] = {}
        current[component] = child
        current = child
    current[components[-1]] = value
    return config


def _layer_bytes(*, overrides: dict[str, str]) -> bytes:
    document: dict[str, object] = {}
    for leaf, token in overrides.items():
        current = document
        components = leaf.split(".")
        for component in components[:-1]:
            child = current.get(component)
            if not isinstance(child, dict):
                child = {}
                current[component] = child
            current = child
        current[components[-1]] = token
    return json.dumps(document).encode("utf-8")


def _leaf_override_tokens() -> dict[str, tuple[str, str, str]]:
    return {
        "actor": ("human:file-owner", "worker:environment", "orchestrator:override"),
        "workspace.mode": ("ephemeral", "persistent", "ephemeral"),
        "workspace.trust_tier": ("separated", "co-located", "separated"),
        "identity.require_signature": (
            '["resolve"]',
            '["task.register"]',
            '["audit.review"]',
        ),
        "identity.allowed_signers": (
            "config/allowed_signers_file.txt",
            "config/allowed_signers_env.txt",
            "config/allowed_signers_cli.txt",
        ),
        "identity.trusted_keys": (
            "config/trusted_keys_file.txt",
            "config/trusted_keys_env.txt",
            "config/trusted_keys_cli.txt",
        ),
        "dod.trusted_root": (
            "config/trusted_root_file.json",
            "config/trusted_root_env.json",
            "config/trusted_root_cli.json",
        ),
        "dod.trusted_ref": (
            "refs/heads/file-main",
            "refs/heads/env-main",
            "refs/heads/cli-main",
        ),
        "judge.provider": ("provider-file", "provider-env", "provider-cli"),
        "judge.model": ("model-file", "model-env", "model-cli"),
        "judge.base_url": (
            "https://file.example.test",
            "https://env.example.test",
            "https://cli.example.test",
        ),
        "judge.distinct_model": ("strict", "warn", "strict"),
        "judge.variants": ("3", "4", "5"),
        "judge.min_confidence": ("0.61", "0.62", "0.63"),
        "judge.on_low_confidence": ("escalate", "record", "escalate"),
        "judge.on_injection": ("fail", "open", "record"),
        "judge.max_evidence_tokens": ("32001", "32002", "32003"),
        "judge.token_budget": ("250001", "250002", "250003"),
        "rubric.always_run": ("true", "false", "true"),
        "assessment.max_retries": ("3", "4", "5"),
        "assessment.escalate_after": ("4", "5", "6"),
        "evidence.time_tolerance": ("6m", "7m", "8m"),
        "evidence.undeclared": ("reject", "accept", "reject"),
        "evidence.max_extract_bytes": ("10485761", "10485762", "10485763"),
        "evidence.max_snapshot_bytes": ("1048577", "1048578", "1048579"),
        "provenance.mode": ("required", "optional", "retained"),
        "provenance.max_bytes": ("8388609", "8388610", "8388611"),
        "readback.expected_within": ("25h", "26h", "27h"),
        "resolvers.https.allow_hosts": (
            '["file.example.test:443"]',
            '["env.example.test:443"]',
            '["cli.example.test:443"]',
        ),
        "resolvers.credentials": (
            '{"file.example.test:443":"ASSAY_FILE_TOKEN"}',
            '{"env.example.test:443":"ASSAY_ENV_TOKEN"}',
            '{"cli.example.test:443":"ASSAY_CLI_TOKEN"}',
        ),
        "budget.tokens": ("100", "200", "300"),
        "budget.wallclock_minutes": ("1.25", "1.50", "1.75"),
        "budget.cost": ("10.25", "20.50", "30.75"),
        "budget.on_breach": ("record", "escalate", "record"),
        "escalation.deadline": ("73h", "74h", "75h"),
        "escalation.default": ("hold", "reject", "hold"),
        "followup.allowed": ("true", "false", "true"),
        "followup.require_signoff": ("true", "false", "true"),
        "policy.max_rework": ("3", "4", "5"),
        "policy.min_n": ("6", "7", "8"),
        "scorecard.weights.first_pass_acceptance": ("2.1", "2.2", "2.3"),
        "scorecard.weights.post_acceptance_failure": ("3.1", "3.2", "3.3"),
        "scorecard.weights.cost_ratio": ("4.1", "4.2", "4.3"),
        "scorecard.weights.latency_ratio": ("5.1", "5.2", "5.3"),
        "scorecard.weights.rubric_score": ("6.1", "6.2", "6.3"),
        "scorecard.weights.protocol_adherence": ("7.1", "7.2", "7.3"),
        "scorecard.count_deadline_defaults": ("true", "false", "true"),
        "audit.sample_rate": ("0.10", "0.20", "0.30"),
        "audit.window_days": ("31", "32", "33"),
        "audit.floor_per_window": ("2", "3", "4"),
        "audit.new_agent_first_n": ("4", "5", "6"),
        "audit.flagged_rate": ("0.60", "0.70", "0.80"),
        "calibration.signal_window": ("31d", "32d", "33d"),
        "independence.process": ("off", "strict", "off"),
        "sandbox.runner": ("container", "subprocess", "container"),
        "sandbox.timeout": ("61s", "62s", "63s"),
        "sandbox.memory_mb": ("513", "514", "515"),
        "sandbox.allow_unisolated": ("true", "false", "true"),
        "store.path": (
            ".assay/file-assay.db",
            ".assay/env-assay.db",
            ".assay/cli-assay.db",
        ),
        "store.inline_max_bytes": ("1048577", "1048578", "1048579"),
        "store.busy_timeout": ("6s", "7s", "8s"),
        "signing.backend": ("keyring", "file", "keyring"),
        "signing.key_dir": (
            ".assay/file-keys",
            ".assay/env-keys",
            ".assay/cli-keys",
        ),
        "mcp.transport": ("streamable-http", "stdio", "streamable-http"),
        "mcp.http.bind": ("127.0.0.2", "127.0.0.3", "127.0.0.4"),
        "redaction.patterns": (
            '["file-secret-[0-9]+"]',
            '["env-secret-[0-9]+"]',
            '["cli-secret-[0-9]+"]',
        ),
        "telemetry.otel": ("true", "false", "true"),
    }


def _leaf_overrides_for_layer(*, leaf: str, token: str, layer: str) -> dict[str, str]:
    overrides = {leaf: token}
    if leaf == "workspace.mode":
        overrides["dod.trusted_ref"] = "refs/heads/main"
        overrides["signing.backend"] = "ci-secret" if token == "ephemeral" else "file"
    elif leaf == "identity.require_signature":
        overrides["identity.allowed_signers"] = {
            "file": "config/allowed_signers_file.txt",
            "environment": "config/allowed_signers_env.txt",
            "cli": "config/allowed_signers_cli.txt",
        }[layer]
    elif leaf == "judge.provider":
        overrides["judge.model"] = {
            "file": "model-file",
            "environment": "model-env",
            "cli": "model-cli",
        }[layer]
    elif leaf == "judge.model":
        overrides["judge.provider"] = {
            "file": "provider-file",
            "environment": "provider-env",
            "cli": "provider-cli",
        }[layer]
    elif leaf == "judge.base_url":
        overrides["judge.provider"] = {
            "file": "provider-file",
            "environment": "provider-env",
            "cli": "provider-cli",
        }[layer]
        overrides["judge.model"] = {
            "file": "model-file",
            "environment": "model-env",
            "cli": "model-cli",
        }[layer]
    return overrides


def _environment_layer(overrides: dict[str, str]) -> dict[str, str]:
    return {environment_name_for_leaf(leaf): token for leaf, token in overrides.items()}


def test_config_models_forbid_unknown_mistyped_and_null_values() -> None:
    with pytest.raises(ValidationError, match="extra_forbidden"):
        AssayConfig.model_validate({"audit": {"sample_rtae": 500}})
    with pytest.raises(ValidationError):
        AssayConfig.model_validate({"audit": {"sample_rate": "500"}})
    with pytest.raises(ValidationError):
        AssayConfig.model_validate({"audit": {"sample_rate": None}})
    with pytest.raises(ValidationError):
        resolve_config(ConfigLayers(file={"audit.sample_rate": None}))
    with pytest.raises(ValidationError):
        AssayConfig.model_validate(
            {"sandbox": {"runner": "container", "allow_unisolated": "true"}}
        )


def test_every_config_leaf_cli_beats_environment_beats_file() -> None:
    loaded_defaults = resolve_config(ConfigLayers())
    for leaf in CONFIG_LEAVES:
        assert loaded_defaults.source_by_leaf[leaf] == "builtin"

    token_vectors = _leaf_override_tokens()
    assert set(token_vectors) == set(CONFIG_LEAVES)

    for leaf in CONFIG_LEAVES:
        file_token, environment_token, cli_token = token_vectors[leaf]
        file_overrides = _leaf_overrides_for_layer(
            leaf=leaf, token=file_token, layer="file"
        )
        environment_overrides = _leaf_overrides_for_layer(
            leaf=leaf, token=environment_token, layer="environment"
        )
        cli_overrides = _leaf_overrides_for_layer(
            leaf=leaf, token=cli_token, layer="cli"
        )

        file_only = resolve_config(
            load_config_layers(
                file_bytes=_layer_bytes(overrides=file_overrides),
                environment={},
                cli_overrides={},
            )
        )
        environment_only = resolve_config(
            load_config_layers(
                file_bytes=None,
                environment=_environment_layer(environment_overrides),
                cli_overrides={},
            )
        )
        cli_only = resolve_config(
            load_config_layers(
                file_bytes=None,
                environment={},
                cli_overrides=cli_overrides,
            )
        )

        default_value = _nested_config_value(loaded_defaults.config, leaf)
        assert _nested_config_value(file_only.config, leaf) != default_value

        environment_wins = resolve_config(
            load_config_layers(
                file_bytes=_layer_bytes(overrides=file_overrides),
                environment=_environment_layer(environment_overrides),
                cli_overrides={},
            )
        )
        assert _nested_config_value(
            environment_wins.config, leaf
        ) == _nested_config_value(environment_only.config, leaf)
        assert environment_wins.source_by_leaf[leaf] == "environment"

        cli_wins = resolve_config(
            load_config_layers(
                file_bytes=_layer_bytes(overrides=file_overrides),
                environment=_environment_layer(environment_overrides),
                cli_overrides=cli_overrides,
            )
        )
        assert _nested_config_value(cli_wins.config, leaf) == _nested_config_value(
            cli_only.config, leaf
        ), f"{leaf} cli should override environment and file"
        assert cli_wins.source_by_leaf[leaf] == "cli"

        if leaf == "judge.base_url":
            assert (
                _nested_config_value(cli_wins.config, leaf)
                == "https://cli.example.test"
            )


def test_explicit_null_nullable_config_leaf_is_present_in_precedence() -> None:
    loaded = resolve_config(
        ConfigLayers(
            file={"judge.provider": "file-provider", "judge.model": "file-model"},
            cli={"judge.provider": None, "judge.model": None},
        )
    )

    assert loaded.config.judge.provider is None
    assert loaded.config.judge.model is None
    assert loaded.source_by_leaf["judge.provider"] == "cli"
    assert loaded.source_by_leaf["judge.model"] == "cli"


def test_canonical_task_policy_preserves_omission_and_rejects_explicit_null() -> None:
    omitted = NormalizedTaskPolicyOverrides()

    assert omitted.model_fields_set == set()
    assert omitted.budget is None
    assert omitted.audit_sample_rate is None

    for value in (
        {"budget": None},
        {"budget": {"tokens": None}},
        {"provenance": None},
        {"audit_sample_rate": None},
        {"followup_allowed": None},
        {"readback_expected_within": None},
        {"audit_sample_rtae": 500},
    ):
        with pytest.raises(ValidationError):
            NormalizedTaskPolicyOverrides.model_validate(value)


def test_workspace_trust_tier_and_signing_backend_are_closed_enums() -> None:
    assert WorkspaceConfig().mode == "persistent"
    assert WorkspaceConfig().trust_tier == "co-located"
    assert SigningConfig().backend == "file"

    for value in (
        {"mode": "temporary"},
        {"trust_tier": "attested"},
    ):
        with pytest.raises(ValidationError):
            WorkspaceConfig.model_validate(value)
    with pytest.raises(ValidationError):
        SigningConfig.model_validate({"backend": "kms"})


def test_ephemeral_mode_and_ci_secret_signing_require_each_other() -> None:
    valid = AssayConfig.model_validate(
        {
            "workspace": {"mode": "ephemeral"},
            "dod": {"trusted_ref": "refs/heads/main"},
            "signing": {"backend": "ci-secret"},
        }
    )
    assert valid.workspace.mode == "ephemeral"
    assert valid.signing.backend == "ci-secret"

    with pytest.raises(ValidationError):
        AssayConfig.model_validate({"workspace": {"mode": "ephemeral"}})
    with pytest.raises(ValidationError):
        AssayConfig.model_validate({"signing": {"backend": "ci-secret"}})


def test_config_layer_rates_are_exact_zero_to_one_decimals() -> None:
    loaded = resolve_config(
        ConfigLayers(
            file={
                "judge.min_confidence": _rate("0.6000"),
                "audit.sample_rate": _rate("0.05"),
                "audit.flagged_rate": 1,
            }
        )
    )

    assert loaded.config.judge.min_confidence == 6000
    assert loaded.config.audit.sample_rate == 500
    assert loaded.config.audit.flagged_rate == 10_000

    for value in (
        DecimalLexeme(text="1.0001"),
        DecimalLexeme(text="0.00001"),
        2,
        0.5,
    ):
        with pytest.raises(ValidationError) as caught:
            resolve_config(ConfigLayers(file={"audit.sample_rate": value}))
        assert "audit.sample_rate" in str(caught.value)


def test_environment_names_are_generated_only_for_config_leaves() -> None:
    assert environment_name_for_leaf("actor") == "ASSAY_ACTOR"
    assert (
        environment_name_for_leaf("resolvers.https.allow_hosts")
        == "ASSAY_RESOLVERS_HTTPS_ALLOW_HOSTS"
    )
    assert len(CONFIG_ENVIRONMENT_NAMES) == len(set(CONFIG_ENVIRONMENT_NAMES.values()))
    assert RESERVED_SECRET_ENVIRONMENT_NAMES == (
        "ASSAY_SIGNING_KEY",
        "ASSAY_MCP_TOKEN_<ROLE>",
    )
    assert not set(CONFIG_ENVIRONMENT_NAMES.values()) & {
        "ASSAY_SIGNING_KEY",
        "ASSAY_MCP_TOKEN_OWNER",
    }
    with pytest.raises(ValueError):
        environment_name_for_leaf("audit.sample_rtae")


def test_runtime_config_loader_uses_only_supplied_layers() -> None:
    layers = load_config_layers(
        file_bytes=b"""
actor: human:file-owner
audit:
  sample_rate: 0.25
evidence:
  max_extract_bytes: 1024
resolvers:
  https:
    allow_hosts:
      - file.example.test
store:
  path: file.db
  inline_max_bytes: 1024
""",
        environment={
            "ASSAY_ACTOR": "worker:environment",
            "ASSAY_AUDIT_SAMPLE_RATE": "0.10",
            "ASSAY_RESOLVERS_HTTPS_ALLOW_HOSTS": '["ENV.example.test:443"]',
            "ASSAY_STORE_INLINE_MAX_BYTES": "2_048",
            "ASSAY_UNRELATED": "ignored",
            "ASSAY_SIGNING_KEY": "not-loaded",
            "ASSAY_MCP_TOKEN_OWNER": "not-loaded",
        },
        cli_overrides={
            "actor": "orchestrator:override",
            "audit.sample_rate": "0.20",
            "store.path": "override.db",
        },
    )

    assert layers.file["actor"] == "human:file-owner"
    assert layers.file["audit.sample_rate"] == DecimalLexeme(text="0.25")
    assert layers.environment["actor"] == "worker:environment"
    assert layers.environment["audit.sample_rate"] == DecimalLexeme(text="0.10")
    assert layers.environment["resolvers.https.allow_hosts"] == (
        "ENV.example.test:443",
    )
    assert layers.environment["store.inline_max_bytes"] == 2048
    assert layers.cli["audit.sample_rate"] == DecimalLexeme(text="0.20")
    assert "signing.key" not in layers.environment
    assert "mcp.token.owner" not in layers.environment

    loaded = resolve_config(layers)
    assert loaded.config.actor == "orchestrator:override"
    assert loaded.config.audit.sample_rate == 2000
    assert loaded.config.store.path == "override.db"
    assert loaded.config.evidence.max_extract_bytes == 1024
    assert loaded.config.resolvers.https.allow_hosts == ("env.example.test:443",)
    assert loaded.source_by_leaf["actor"] == "cli"
    assert loaded.source_by_leaf["audit.sample_rate"] == "cli"
    assert loaded.source_by_leaf["evidence.max_extract_bytes"] == "file"
    assert loaded.source_by_leaf["resolvers.https.allow_hosts"] == "environment"
    assert loaded.source_by_leaf["store.inline_max_bytes"] == "environment"
    assert loaded.source_by_leaf["store.path"] == "cli"


@pytest.mark.parametrize(
    ("file_bytes", "environment", "overrides", "field", "key", "reason"),
    [
        (
            b"audit:\n  sample_rtae: 0.5\n",
            {},
            {},
            "config:audit.sample_rtae",
            "audit.sample_rtae",
            "unknown_key",
        ),
        (
            None,
            {"ASSAY_EVIDENCE_MAX_EXTRACT_BYTEZ": "1024"},
            {},
            "env:ASSAY_EVIDENCE_MAX_EXTRACT_BYTEZ",
            "evidence.max_extract_bytez",
            "unknown_key",
        ),
        (
            None,
            {"ASSAY_STORE_INLINE_MAX_BYTES": "many"},
            {},
            "env:ASSAY_STORE_INLINE_MAX_BYTES",
            "store.inline_max_bytes",
            "invalid_value",
        ),
        (
            None,
            {},
            {"audit.sample_rtae": "0.5"},
            "config:audit.sample_rtae",
            "audit.sample_rtae",
            "unknown_key",
        ),
        (
            b"Store:\n  path: assay.db\n",
            {},
            {},
            None,
            "config",
            "unknown_key",
        ),
        (
            b"bad key: value\n",
            {},
            {},
            None,
            "config",
            "unknown_key",
        ),
        (
            None,
            {},
            {"bad key": "value"},
            None,
            "config",
            "unknown_key",
        ),
        (
            None,
            {},
            {1: "x"},
            None,
            "config",
            "unknown_key",
        ),
        (
            None,
            {"ASSAY_STORE_path": "assay.db"},
            {},
            None,
            "config",
            "unknown_key",
        ),
        (
            None,
            {},
            {"redaction.patterns": [1.5]},
            "config:redaction.patterns",
            "redaction.patterns",
            "invalid_value",
        ),
        (
            b"[]\n",
            {},
            {},
            "config:config",
            "config",
            "invalid_value",
        ),
    ],
)
def test_runtime_config_loader_reports_typed_source_errors(
    file_bytes: bytes | None,
    environment: dict[str, str],
    overrides: dict[object, object],
    field: str | None,
    key: str,
    reason: str,
) -> None:
    with pytest.raises(ConfigurationError) as caught:
        load_config_layers(
            file_bytes=file_bytes,
            environment=environment,
            cli_overrides=overrides,  # type: ignore[arg-type]
        )

    assert caught.value.code == "configuration_error"
    assert caught.value.detail.field == field
    assert caught.value.detail.context["key"] == key
    assert caught.value.detail.context["reason"] == reason


def test_runtime_config_loader_accepts_an_empty_mapping_document() -> None:
    layers = load_config_layers(
        file_bytes=b"{}\n",
        environment={},
        cli_overrides={},
    )

    assert dict(layers.file) == {}


def test_runtime_config_validation_reports_the_winning_source() -> None:
    layers = load_config_layers(
        file_bytes=b"workspace:\n  mode: persistent\n",
        environment={"ASSAY_WORKSPACE_MODE": "temporary"},
        cli_overrides={},
    )

    with pytest.raises(ConfigurationError) as caught:
        resolve_runtime_config(layers)

    assert caught.value.detail.field == "env:ASSAY_WORKSPACE_MODE"
    assert caught.value.detail.context == {
        "key": "workspace.mode",
        "reason": "invalid_value",
    }


def test_reserved_secret_environment_names_cannot_be_credential_references() -> None:
    vectors = _fixture("nested_environment_collisions")

    for environment_name in vectors["valid_credential_environment_names"]:
        config = AssayConfig.model_validate(
            {
                "resolvers": {
                    "credentials": {"example.test": environment_name},
                }
            }
        )
        assert config.resolvers.credentials["example.test"] == environment_name

    for environment_name in vectors["reserved_credential_environment_names"]:
        with pytest.raises(ValidationError, match="reserved secret"):
            AssayConfig.model_validate(
                {
                    "resolvers": {
                        "credentials": {"example.test": environment_name},
                    }
                }
            )

    for case in vectors["nested_layer_cases"]:
        with pytest.raises(ValidationError, match="unknown configuration leaf"):
            ConfigLayers.model_validate(case)


def test_config_validators_cover_relational_and_normalized_values() -> None:
    config = AssayConfig.model_validate(
        {
            "identity": {
                "require_signature": ["task.register", "audit.review"],
                "allowed_signers": " allowed_signers ",
            },
            "judge": {
                "provider": " provider ",
                "model": " model ",
                "base_url": "https://EXAMPLE.test/",
            },
            "resolvers": {
                "https": {"allow_hosts": ["EXAMPLE.test:443"]},
                "credentials": {"EXAMPLE.test:443": "ASSAY_EXAMPLE_TOKEN"},
            },
            "sandbox": {"runner": "container", "allow_unisolated": True},
        }
    )

    assert config.identity.require_signature == ("audit.review", "task.register")
    assert config.identity.allowed_signers == "allowed_signers"
    assert config.judge.provider == "provider"
    assert config.judge.base_url == "https://example.test"
    assert config.resolvers.https.allow_hosts == ("example.test:443",)
    assert tuple(config.resolvers.credentials) == ("example.test:443",)
    assert config.sandbox.allow_unisolated is False

    for value in (
        {"identity": {"require_signature": ["resolve"]}},
        {"identity": {"require_signature": ["resolve", "resolve"]}},
        {"judge": {"provider": "provider"}},
        {
            "judge": {
                "provider": "provider",
                "model": "model",
                "base_url": "http://example.test",
            }
        },
        {"actor": "assay:internal"},
        {
            "scorecard": {
                "weights": {
                    "first_pass_acceptance": "0",
                    "post_acceptance_failure": "0",
                    "cost_ratio": "0",
                    "latency_ratio": "0",
                    "rubric_score": "0",
                    "protocol_adherence": "0",
                }
            }
        },
        {"redaction": {"patterns": ["secret", "secret"]}},
    ):
        with pytest.raises(ValidationError):
            AssayConfig.model_validate(value)


def test_large_json_integer_configuration_values_are_rejected() -> None:
    with pytest.raises(ValidationError):
        AssayConfig.model_validate({"judge": {"token_budget": (1 << 53)}})


def test_config_default_helper_contains_no_binary_float() -> None:
    loaded = resolve_config(ConfigLayers())
    assert AssayConfig() == loaded.config
    dumped = loaded.config.model_dump(mode="python")

    def visit(value: object) -> None:
        assert not isinstance(value, float)
        if isinstance(value, dict):
            for item in value.values():
                visit(item)
        elif isinstance(value, tuple):
            for item in value:
                visit(item)

    visit(dumped)
    assert Decimal("0.6") * 10_000 == loaded.config.judge.min_confidence


def test_canonical_task_policy_fixture_cases() -> None:
    vectors = _fixture("canonical_task_policy_cases")

    for case in vectors["resolution_cases"]:
        loaded = resolve_config(
            ConfigLayers(
                file=case["file"],
                environment=case["environment"],
                cli=case["cli"],
            ),
            task_overrides=NormalizedTaskPolicyOverrides.model_validate(case["task"]),
        )
        for leaf, expected in case["expected_values"].items():
            assert _nested_config_value(loaded.config, leaf) == expected, case["id"]
        for leaf, expected in case["expected_sources"].items():
            assert loaded.source_by_leaf[leaf] == expected, case["id"]

    for case in vectors["invalid_task_cases"]:
        with pytest.raises(ValidationError):
            NormalizedTaskPolicyOverrides.model_validate(case["task"])


def test_task_policy_presence_fixture_cases() -> None:
    vectors = _fixture("task_policy_presence_cases")

    for case in vectors["valid_cases"]:
        policy = NormalizedTaskPolicyOverrides.model_validate(case["task"])
        assert policy.model_fields_set == set(case["expected_fields_set"]), case["id"]
        if policy.budget is not None:
            assert policy.budget.model_fields_set == set(
                case["expected_budget_fields_set"]
            ), case["id"]

    for case in vectors["invalid_cases"]:
        with pytest.raises(ValidationError):
            NormalizedTaskPolicyOverrides.model_validate(case["task"])


def test_path_tier_fixture_cases() -> None:
    vectors = _fixture("path_tier_cases")

    for leaf in vectors["path_leaves"]:
        for case in vectors["invalid_cases"]:
            with pytest.raises(ValidationError):
                AssayConfig.model_validate(
                    _config_with_path(
                        tier=case["tier"],
                        leaf=leaf,
                        value=case["value"],
                    )
                )
        for case in vectors["valid_cases"]:
            config = AssayConfig.model_validate(
                _config_with_path(
                    tier=case["tier"],
                    leaf=leaf,
                    value=case["value"],
                )
            )
            assert _nested_config_value(config, leaf) == case["value"]


def test_unknown_key_fixture_cases() -> None:
    vectors = _fixture("unknown_keys")

    for case in vectors["model_cases"]:
        with pytest.raises(ValidationError, match="extra_forbidden"):
            AssayConfig.model_validate(case["input"])

    for case in vectors["layer_cases"]:
        with pytest.raises(ValidationError, match="unknown configuration leaf"):
            ConfigLayers.model_validate(case["input"])
