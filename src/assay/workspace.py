"""Contract-only workspace scaffolding for ``assay init``."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from pydantic import ValidationError

from assay._internal import oplog
from assay._internal.composition import resolve_runtime_config
from assay.actors import Actor, caller_actor
from assay.config import load_config_layers
from assay.config.models import BUILTIN_SECRET_PATTERNS
from assay.contract.dod import CanonicalTaskFile, TemplateReference
from assay.contract.normalize import PackageTemplateRegistry, load_task_file
from assay.contract.primitives import duration_milliseconds
from assay.contract.workspace import (
    InitializeWorkspaceRequest,
    InitializeWorkspaceResult,
)
from assay.errors import ConfigurationError, OperationForbidden
from assay.store.bootstrap import bootstrap_workspace
from assay.store.sqlite import open_sqlite_store
from assay.stores import StoreOpenRequest

_PACK_NAME = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
_DEFAULT_PACK = "software"
_GITIGNORE = "assay.db*\nkeys/\n"
_CI_PROTECTION_GUIDANCE = (
    (
        "Use a required-workflow ruleset so pull-request code cannot change "
        "the evidence workflow."
    ),
    "A required-workflow ruleset may require a paid hosting plan.",
    "The fallback is a workflow_run workflow triggered from a protected branch.",
)
_SEPARATED_LAUNCH_GUIDANCE = (
    (
        "Keep the store, active private key, config, allowed signers, and "
        "trusted DoD root outside worker write access."
    ),
    "The worker process is intake-only.",
    "Start the worker process without .assay or those protected categories visible.",
)


def _yaml_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _git_actor(workspace: Path) -> Actor | None:
    try:
        completed = subprocess.run(
            ["git", "-C", str(workspace), "config", "--get", "user.email"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    email = completed.stdout.strip()
    if completed.returncode != 0 or not email:
        return None
    try:
        return Actor(kind="human", id=email)
    except ValidationError:
        return None


def _config_text(
    request: InitializeWorkspaceRequest,
    actor: Actor | None,
) -> str:
    actor_value = "null" if actor is None else _yaml_string(str(actor))
    trusted_ref = (
        _yaml_string("SET_TO_PROTECTED_REF") if request.mode == "ephemeral" else "null"
    )
    signing_backend = "ci-secret" if request.mode == "ephemeral" else "file"
    patterns = "\n".join(
        f"    - {_yaml_string(pattern)}" for pattern in BUILTIN_SECRET_PATTERNS
    )
    return f"""# Assay configuration. Every supported key is shown with its default.
# Review values before registering the scaffolded task.
actor: {actor_value}  # Default asserted actor; --as and ASSAY_ACTOR take precedence.
workspace:
  mode: {request.mode}  # persistent or ephemeral
  trust_tier: {request.tier}  # co-located or separated
identity:
  require_signature: []  # Commands requiring an SSH-signed human request.
  allowed_signers: null  # Path to allowed SSH signers.
  trusted_keys: null  # Path to public keys trusted for verdict import.
dod:
  trusted_root: null  # Directory containing trusted task definitions.
  trusted_ref: {trusted_ref}  # Protected git ref required by ephemeral mode.
judge:
  provider: null  # Judge provider name.
  model: null  # Judge model name.
  base_url: null  # Optional HTTPS or loopback provider origin.
  distinct_model: warn  # warn or strict when worker and judge models coincide.
  variants: 2  # Presentation variants per rubric criterion.
  min_confidence: 0.6  # Minimum rubric confidence.
  on_low_confidence: record  # record or escalate.
  on_injection: open  # open, fail, or record.
  max_evidence_tokens: 32000  # Evidence tokens per judge call.
  token_budget: 250000  # Judge tokens per assessment.
rubric:
  always_run: false  # Run after an earlier automated failure.
assessment:
  max_retries: 2  # In-call retries for transient failures.
  escalate_after: 3  # Consecutive failures before escalation.
evidence:
  time_tolerance: 5m  # Timestamp tolerance.
  undeclared: accept  # accept or reject undeclared evidence.
  max_extract_bytes: 10485760  # In-process extraction limit.
  max_snapshot_bytes: 1048576  # Mutable snapshot limit.
provenance:
  mode: optional  # optional, required, or retained.
  max_bytes: 8388608  # Retained provenance limit.
readback:
  expected_within: 24h  # Default readback deadline.
resolvers:
  https:
    allow_hosts: []  # Hosts allowed for undeclared HTTPS evidence.
  credentials: {{}}  # Host to credential environment-variable name.
budget:
  tokens: null  # Default token limit.
  wallclock_minutes: null  # Default wall-clock limit.
  cost: null  # Default cost limit.
  on_breach: escalate  # escalate or record.
escalation:
  deadline: 72h  # Default escalation deadline.
  default: reject  # reject or hold.
followup:
  allowed: false  # Permit discovery follow-up proposals.
  require_signoff: false  # Require follow-up signoff.
policy:
  max_rework: 2  # Rework limit used by next-step guidance.
  min_n: 5  # Minimum observations for ranking.
scorecard:
  weights:
    first_pass_acceptance: 1  # Display-only composite weight.
    post_acceptance_failure: 1  # Display-only composite weight.
    cost_ratio: 1  # Display-only composite weight.
    latency_ratio: 1  # Display-only composite weight.
    rubric_score: 1  # Display-only composite weight.
    protocol_adherence: 1  # Display-only composite weight.
  count_deadline_defaults: false  # Include defaulted rejections in rates.
audit:
  sample_rate: 0.05  # Accepted-outcome sample rate.
  window_days: 30  # Audit window.
  floor_per_window: 1  # Minimum samples per window.
  new_agent_first_n: 3  # Initial outcomes sampled for a new agent.
  flagged_rate: 0.5  # Sampling rate for flagged outcomes.
calibration:
  signal_window: 30d  # Downstream-signal attribution window.
independence:
  process: strict  # strict or off.
sandbox:
  runner: subprocess  # subprocess or container.
  timeout: 60s  # Custom-runner timeout.
  memory_mb: 512  # Custom-runner memory limit.
  allow_unisolated: false  # Permit explicitly unisolated custom runners.
store:
  path: .assay/assay.db  # SQLite event store; persistent init creates it.
  inline_max_bytes: 1048576  # Inline evidence limit.
  busy_timeout: 5s  # SQLite lock wait.
signing:
  backend: {signing_backend}  # file, keyring, or ci-secret.
  key_dir: .assay/keys  # File-key directory; persistent init creates one key.
mcp:
  transport: stdio  # stdio or streamable-http.
  http:
    bind: 127.0.0.1  # Streamable HTTP bind host.
redaction:
  patterns:  # Built-in patterns applied before persistence.
{patterns}
telemetry:
  otel: false  # Emit OpenTelemetry spans when the extra is installed.
"""


def _task_text(
    *,
    task_type: str,
    work_type: str,
    template_reference: str,
) -> str:
    return f"""schema: assay/v0.1
task_type: {_yaml_string(task_type)}
work_type: {work_type}
dod:
  extends: {template_reference}
  reason: initial registration
"""


def _initial_template(
    request: InitializeWorkspaceRequest,
) -> tuple[str, str, bool]:
    pack = request.pack or _DEFAULT_PACK
    if _PACK_NAME.fullmatch(pack) is None:
        raise ConfigurationError(
            "pack_not_found",
            context={"pack": "invalid"},
        )
    reference = TemplateReference.from_string(f"packs/{pack}/{request.work_type}@1")
    template = PackageTemplateRegistry().resolve(reference)
    uses_template_task_type = request.task_type is None or request.task_type == ""
    if uses_template_task_type:
        requested_task_type = template.document.task_type
    else:
        assert request.task_type is not None
        requested_task_type = request.task_type
    task_file = load_task_file(
        _task_text(
            task_type=requested_task_type,
            work_type=request.work_type,
            template_reference=reference.text,
        )
    ).root
    if not isinstance(task_file, CanonicalTaskFile):
        raise TypeError("the scaffolded task must use canonical task-file form")
    return reference.text, task_file.task_type, uses_template_task_type


def _write_new(path: Path, content: str) -> bool:
    try:
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    except FileExistsError:
        return False
    return True


def _bootstrap_store(root: Path, config_path: Path) -> None:
    layers = load_config_layers(
        file_bytes=config_path.read_bytes(), environment={}, cli_overrides={}
    )
    config = resolve_runtime_config(layers).config
    if config.workspace.mode != "persistent" or config.signing.backend != "file":
        return
    store = open_sqlite_store(
        StoreOpenRequest(
            workspace_root=root,
            path=root / config.store.path,
            busy_timeout_ms=duration_milliseconds(config.store.busy_timeout),
            inline_max_bytes=config.store.inline_max_bytes,
        )
    )
    bootstrap_workspace(
        store,
        key_dir=root / config.signing.key_dir,
        trust_tier=config.workspace.trust_tier,
    )


def initialize_workspace(
    workspace: str | Path,
    request: InitializeWorkspaceRequest,
    *,
    actor: Actor | str | None = None,
) -> InitializeWorkspaceResult:
    """Scaffold the workspace, then bootstrap a persistent file-key event store."""
    root = Path(workspace).expanduser().resolve()
    template_reference, task_type, uses_template_task_type = _initial_template(request)
    caller = None if actor is None else caller_actor(actor, source="call")
    if caller is not None and caller.kind == "worker":
        raise OperationForbidden(
            "operation_forbidden",
            context={
                "operation": "init",
                "actor_kind": "worker",
                "rule": "strict_mode",
            },
        )
    root.mkdir(parents=True, exist_ok=True)
    selected_actor = caller if caller is not None else _git_actor(root)

    created: list[str] = []
    existing: list[str] = []
    assay_dir = root / ".assay"
    if assay_dir.exists():
        if assay_dir.is_symlink() or not assay_dir.is_dir():
            raise OSError("the workspace scaffold path is not a directory")
        existing.append(".assay")
    else:
        assay_dir.mkdir()
        created.append(".assay")

    files = (
        (".assay/.gitignore", _GITIGNORE),
        (".assay/config.yaml", _config_text(request, selected_actor)),
        (
            ".assay/task.yaml",
            _task_text(
                task_type=task_type,
                work_type=request.work_type,
                template_reference=template_reference,
            ),
        ),
    )
    for relative, content in files:
        target = root / relative
        (created if _write_new(target, content) else existing).append(relative)
    _bootstrap_store(root, root / ".assay" / "config.yaml")

    if selected_actor is not None:
        oplog.record_actor(selected_actor)
    oplog.record_workspace(mode=request.mode, trust_tier=request.tier)
    return InitializeWorkspaceResult(
        workspace=str(root),
        created_paths=tuple(created),
        existing_paths=tuple(existing),
        mode=request.mode,
        trust_tier=request.tier,
        guidance=(
            *(
                ("The scaffolded task uses the selected template's task type.",)
                if uses_template_task_type
                else ()
            ),
            "Review .assay/config.yaml and .assay/task.yaml before registration.",
            *(
                _CI_PROTECTION_GUIDANCE
                if request.mode == "ephemeral" or request.tier == "separated"
                else ()
            ),
            *(_SEPARATED_LAUNCH_GUIDANCE if request.tier == "separated" else ()),
        ),
    )


__all__ = ["initialize_workspace"]
