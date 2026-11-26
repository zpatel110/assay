"""Typer command-line adapter for the public Assay API."""

import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, NoReturn

import typer
from typer._click import exceptions as click_exceptions
from typer.main import get_command

from assay import (
    CLI_SPEC,
    Actor,
    Assessor,
    InitializeWorkspaceRequest,
    InitializeWorkspaceResult,
    OperationContext,
    RegisterTaskRequest,
    RegisterTaskResult,
    SubmitOutcomeRequest,
    SubmitOutcomeResult,
    __version__,
    error_result,
    export_schemas,
    initialize_workspace,
)
from assay._internal.composition import compose_assessor
from assay.actors import require_actor
from assay.cli._runtime import (
    cli_usage_error,
    decode_input,
    json_requested,
    operation_command,
    read_input,
    render,
)
from assay.contract.entities import (
    AuditReview,
    CalibrationExample,
    CalibrationRunReport,
    Followup,
    SignalResult,
)
from assay.contract.schema import (
    AssessRequest,
    AssessResult,
    AuditListResult,
    AuditQuery,
    AuditReviewRequest,
    BackupReport,
    BackupRequest,
    CalibrationAddRequest,
    CalibrationRunRequest,
    CancelTaskRequest,
    CancelTaskResult,
    CheckerReport,
    CheckerReportQuery,
    EscalationListResult,
    EscalationQuery,
    ExportRequest,
    ExportResult,
    FollowupAckRequest,
    GetVerdictRequest,
    GetVerdictResult,
    ImportVerdictRequest,
    ImportVerdictResult,
    LayerMixQuery,
    LayerMixReport,
    RankQuery,
    RankResult,
    RebuildReport,
    ResolveRequest,
    ResolveResult,
    RotateKeyRequest,
    RotateKeyResult,
    SchemaExportRequest,
    SchemaExportResult,
    ScorecardQuery,
    ScorecardShowResult,
    SignalRequest,
    VerifyReport,
    VerifyRequest,
)
from assay.results import (
    ASSESS_SPEC,
    AUDIT_LIST_SPEC,
    AUDIT_REVIEW_SPEC,
    BACKUP_SPEC,
    CALIBRATE_ADD_SPEC,
    CALIBRATE_RUN_SPEC,
    ESCALATION_LIST_SPEC,
    EXPORT_SPEC,
    FOLLOWUP_ACK_SPEC,
    INIT_SPEC,
    KEY_ROTATE_SPEC,
    OUTCOME_SUBMIT_SPEC,
    REBUILD_SPEC,
    REPORT_CHECKER_SPEC,
    REPORT_LAYER_MIX_SPEC,
    RESOLVE_SPEC,
    SCHEMA_EXPORT_SPEC,
    SCORECARD_RANK_SPEC,
    SCORECARD_SHOW_SPEC,
    SIGNAL_SPEC,
    TASK_CANCEL_SPEC,
    TASK_REGISTER_SPEC,
    VERDICT_IMPORT_SPEC,
    VERDICT_SHOW_SPEC,
    VERIFY_SPEC,
)
from assay.scorecard import rank

_HELP = "Assay is an acceptance service for work delegated to AI agents."
_INTERRUPTED_EXIT = 130


class AssayApp(typer.Typer):
    """The Assay Typer app; invoking it always goes through ``run``."""

    def __call__(self, *args: object, **kwargs: object) -> NoReturn:
        raise SystemExit(run(sys.argv[1:], app=self))


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"assay {__version__}")
        raise typer.Exit()


def create_app(
    *,
    environment: Mapping[str, str] | None = None,
) -> AssayApp:
    """Build a fresh app with the root help and ``--version``; it has no commands."""
    supplied_environment = dict(environment or {})
    app = AssayApp(name="assay", help=_HELP, no_args_is_help=True)

    @app.callback()
    def main(
        version: Annotated[
            bool | None,
            typer.Option(
                "--version",
                callback=_print_version,
                is_eager=True,
                help="Show the Assay version and exit.",
            ),
        ] = None,
    ) -> None:
        """Assay is an acceptance service for work delegated to AI agents."""

    def _workspace_assessor(workspace: Path, actor: Actor | None) -> Assessor:
        config_path = workspace / ".assay" / "config.yaml"
        file_bytes = config_path.read_bytes() if config_path.is_file() else None
        return compose_assessor(
            workspace,
            file_bytes=file_bytes,
            environment=supplied_environment,
            actor=actor,
            actor_source="cli_flag",
        )

    @app.command("init")
    @operation_command(INIT_SPEC)
    def init_command(
        task_type: Annotated[
            str | None,
            typer.Option(
                "--task-type", metavar="TYPE", help="Scaffold this task type."
            ),
        ] = None,
        work_type: Annotated[
            Literal["delivery", "discovery"],
            typer.Option("--work-type", help="Select delivery or discovery work."),
        ] = "delivery",
        pack: Annotated[
            str | None,
            typer.Option("--pack", metavar="PACK", help="Select a built-in pack."),
        ] = None,
        mode: Annotated[
            Literal["persistent", "ephemeral"],
            typer.Option("--mode", help="Select the workspace mode."),
        ] = "persistent",
        tier: Annotated[
            Literal["co-located", "separated"],
            typer.Option("--tier", help="Declare the workspace trust tier."),
        ] = "co-located",
    ) -> Callable[[Actor | None], InitializeWorkspaceResult]:
        request = InitializeWorkspaceRequest(
            task_type=task_type,
            work_type=work_type,
            pack=pack,
            mode=mode,
            tier=tier,
        )
        workspace = Path.cwd()

        def invoke(actor: Actor | None) -> InitializeWorkspaceResult:
            with _workspace_assessor(workspace, actor) as assessor:
                selected_actor = require_actor(
                    assessor.default_actor,
                    operation=INIT_SPEC.id,
                )
                return initialize_workspace(
                    workspace,
                    request,
                    actor=selected_actor,
                )

        return invoke

    task_app = typer.Typer(help="Register and cancel tasks.", no_args_is_help=True)
    app.add_typer(task_app, name="task")

    @task_app.command("register")
    @operation_command(TASK_REGISTER_SPEC)
    def task_register_command(
        task_file: Annotated[
            Path,
            typer.Argument(metavar="TASK_FILE", help="Task file to register."),
        ],
        task_id: Annotated[
            str | None,
            typer.Option(
                "--task-id",
                metavar="ID",
                help="Task id for a file that does not name one.",
            ),
        ] = None,
        sample_evidence: Annotated[
            Path | None,
            typer.Option(
                "--sample-evidence",
                metavar="DIR",
                help="Evaluate sample evidence and record no events.",
            ),
        ] = None,
    ) -> Callable[[Actor | None], RegisterTaskResult]:
        workspace = Path.cwd()
        request = RegisterTaskRequest(
            document=read_input("TASK_FILE", task_file),
            task_id=task_id,
            sample_evidence_dir=(
                None if sample_evidence is None else str(sample_evidence)
            ),
        )

        def invoke(actor: Actor | None) -> RegisterTaskResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.register_task(request)

        return invoke

    outcome_app = typer.Typer(help="Submit outcomes.", no_args_is_help=True)
    app.add_typer(outcome_app, name="outcome")

    @outcome_app.command("submit")
    @operation_command(OUTCOME_SUBMIT_SPEC)
    def outcome_submit_command(
        outcome_file: Annotated[
            Path,
            typer.Argument(metavar="OUTCOME_FILE", help="Outcome file to submit."),
        ],
        assess: Annotated[
            bool,
            typer.Option("--assess", help="Assess the outcome after intake."),
        ] = False,
    ) -> Callable[[Actor | None], SubmitOutcomeResult]:
        workspace = Path.cwd()
        request = SubmitOutcomeRequest.model_validate(
            decode_input(
                "OUTCOME_FILE",
                read_input("OUTCOME_FILE", outcome_file),
                format="yaml",
            )
        )
        if assess:
            request = request.model_copy(update={"assess": True})

        def invoke(actor: Actor | None) -> SubmitOutcomeResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.submit_outcome(request)

        return invoke

    @task_app.command("cancel")
    @operation_command(TASK_CANCEL_SPEC)
    def task_cancel_command(
        task_id: Annotated[
            str, typer.Argument(metavar="TASK_ID", help="Task to cancel.")
        ],
        reason: Annotated[
            str,
            typer.Option("--reason", metavar="TEXT", help="Why the task is cancelled."),
        ],
    ) -> Callable[[Actor | None], CancelTaskResult]:
        workspace = Path.cwd()
        request = CancelTaskRequest(task_id=task_id, reason=reason)

        def invoke(actor: Actor | None) -> CancelTaskResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.cancel_task(request)

        return invoke

    @app.command("assess")
    @operation_command(ASSESS_SPEC)
    def assess_command(
        task_id: Annotated[
            str, typer.Argument(metavar="TASK_ID", help="Task to assess.")
        ],
        outcome_id: Annotated[
            str | None,
            typer.Option("--outcome-id", metavar="ID", help="Outcome to assess."),
        ] = None,
        dod_version: Annotated[
            int | None,
            typer.Option(
                "--dod-version",
                metavar="N",
                help="Reassess against this DoD version.",
            ),
        ] = None,
        context_live: Annotated[
            bool,
            typer.Option("--context-live", help="Resolve context values again."),
        ] = False,
    ) -> Callable[[Actor | None], AssessResult]:
        workspace = Path.cwd()
        request = AssessRequest(
            task_id=task_id,
            outcome_id=outcome_id,
            dod_version=dod_version,
            context_live=context_live,
        )

        def invoke(actor: Actor | None) -> AssessResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.assess(request)

        return invoke

    verdict_app = typer.Typer(help="Show and import verdicts.", no_args_is_help=True)
    app.add_typer(verdict_app, name="verdict")

    @verdict_app.command("show")
    @operation_command(VERDICT_SHOW_SPEC)
    def verdict_show_command(
        verdict_id: Annotated[
            str, typer.Argument(metavar="VERDICT_ID", help="Verdict to show.")
        ],
    ) -> Callable[[Actor | None], GetVerdictResult]:
        workspace = Path.cwd()
        request = GetVerdictRequest(verdict_id=verdict_id)

        def invoke(actor: Actor | None) -> GetVerdictResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.get_verdict(request)

        return invoke

    @verdict_app.command("import")
    @operation_command(VERDICT_IMPORT_SPEC)
    def verdict_import_command(
        verdict_file: Annotated[
            Path,
            typer.Argument(metavar="VERDICT_FILE", help="Verdict file to import."),
        ],
        chain_segment: Annotated[
            Path | None,
            typer.Option(
                "--chain-segment",
                metavar="BUNDLE",
                help="Audit bundle that carries the verdict's chain segment.",
            ),
        ] = None,
    ) -> Callable[[Actor | None], ImportVerdictResult]:
        workspace = Path.cwd()
        request = ImportVerdictRequest.model_validate(
            {
                "verdict": decode_input(
                    "VERDICT_FILE",
                    read_input("VERDICT_FILE", verdict_file),
                    format="json",
                ),
                "chain_segment": (
                    None if chain_segment is None else str(chain_segment)
                ),
            }
        )

        def invoke(actor: Actor | None) -> ImportVerdictResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.import_verdict(request)

        return invoke

    @app.command("resolve")
    @operation_command(RESOLVE_SPEC)
    def resolve_command(
        escalation_id: Annotated[
            str,
            typer.Argument(metavar="ESCALATION_ID", help="Escalation to resolve."),
        ],
        decision: Annotated[
            Literal["accept", "reject"],
            typer.Option("--decision", help="Accept or reject the escalated work."),
        ],
        reason: Annotated[
            str,
            typer.Option("--reason", metavar="TEXT", help="Why this decision."),
        ],
    ) -> Callable[[Actor | None], ResolveResult]:
        workspace = Path.cwd()
        request = ResolveRequest(
            escalation_id=escalation_id, decision=decision, reason=reason
        )

        def invoke(actor: Actor | None) -> ResolveResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.resolve(request)

        return invoke

    escalation_app = typer.Typer(help="List escalations.", no_args_is_help=True)
    app.add_typer(escalation_app, name="escalation")

    @escalation_app.command("list")
    @operation_command(ESCALATION_LIST_SPEC)
    def escalation_list_command(
        task_id: Annotated[
            str | None,
            typer.Option("--task-id", metavar="ID", help="Only this task."),
        ] = None,
        state: Annotated[
            Literal["open", "resolved", "expired", "cancelled"] | None,
            typer.Option("--state", help="Only escalations in this state."),
        ] = None,
    ) -> Callable[[Actor | None], EscalationListResult]:
        workspace = Path.cwd()
        request = EscalationQuery(task_id=task_id, state=state)

        def invoke(actor: Actor | None) -> EscalationListResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.list_escalations(request)

        return invoke

    @app.command("signal")
    @operation_command(SIGNAL_SPEC)
    def signal_command(
        verdict_id: Annotated[
            str, typer.Argument(metavar="VERDICT_ID", help="Verdict the signal is on.")
        ],
        kind: Annotated[
            Literal[
                "reopened",
                "rolled_back",
                "complaint",
                "defect",
                "confirmed_good",
                "committed",
                "not_executed",
            ],
            typer.Option("--kind", help="Kind of post-verdict signal."),
        ],
        source: Annotated[
            str,
            typer.Option(
                "--source", metavar="TEXT", help="Where the signal came from."
            ),
        ],
        reason: Annotated[
            str,
            typer.Option(
                "--reason", metavar="TEXT", help="Why the signal is recorded."
            ),
        ],
        at: Annotated[
            str | None,
            typer.Option(
                "--at", metavar="TIMESTAMP", help="When it happened; defaults to now."
            ),
        ] = None,
        criterion_id: Annotated[
            str | None,
            typer.Option(
                "--criterion-id", metavar="ID", help="Criterion the failure maps to."
            ),
        ] = None,
        gap: Annotated[
            bool,
            typer.Option("--gap", help="The failure maps to no criterion."),
        ] = False,
        withdraws: Annotated[
            str | None,
            typer.Option("--withdraws", metavar="ID", help="Signal to withdraw."),
        ] = None,
    ) -> Callable[[Actor | None], SignalResult]:
        workspace = Path.cwd()
        request = SignalRequest.model_validate(
            {
                "verdict_id": verdict_id,
                "kind": kind,
                "source": source,
                "at": datetime.now(UTC) if at is None else at,
                "reason": reason,
                "criterion_id": criterion_id,
                "gap": gap,
                "withdraws": withdraws,
            }
        )

        def invoke(actor: Actor | None) -> SignalResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.signal(request)

        return invoke

    audit_app = typer.Typer(help="List and review audits.", no_args_is_help=True)
    app.add_typer(audit_app, name="audit")

    @audit_app.command("list")
    @operation_command(AUDIT_LIST_SPEC)
    def audit_list_command(
        task_type: Annotated[
            str | None,
            typer.Option("--task-type", metavar="TYPE", help="Only this task type."),
        ] = None,
        state: Annotated[
            Literal["pending", "resolved"] | None,
            typer.Option("--state", help="Only audits in this state."),
        ] = None,
    ) -> Callable[[Actor | None], AuditListResult]:
        workspace = Path.cwd()
        query = AuditQuery(task_type=task_type, state=state)

        def invoke(actor: Actor | None) -> AuditListResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.list_audits(query)

        return invoke

    @audit_app.command("review")
    @operation_command(AUDIT_REVIEW_SPEC)
    def audit_review_command(
        audit_id: Annotated[
            str, typer.Argument(metavar="AUDIT_ID", help="Audit to review.")
        ],
        result: Annotated[
            Literal["agree", "disagree"],
            typer.Option("--result", help="Agree or disagree with the verdict."),
        ],
        reason: Annotated[
            str,
            typer.Option("--reason", metavar="TEXT", help="Why this result."),
        ],
        criterion_id: Annotated[
            str | None,
            typer.Option(
                "--criterion-id",
                metavar="ID",
                help="Criterion the disagreement maps to.",
            ),
        ] = None,
        gap: Annotated[
            bool,
            typer.Option("--gap", help="The disagreement maps to no criterion."),
        ] = False,
    ) -> Callable[[Actor | None], AuditReview]:
        workspace = Path.cwd()
        request = AuditReviewRequest(
            audit_id=audit_id,
            result=result,
            reason=reason,
            criterion_id=criterion_id,
            gap=gap,
        )

        def invoke(actor: Actor | None) -> AuditReview:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.review_audit(request)

        return invoke

    followup_app = typer.Typer(help="Acknowledge follow-ups.", no_args_is_help=True)
    app.add_typer(followup_app, name="followup")

    @followup_app.command("ack")
    @operation_command(FOLLOWUP_ACK_SPEC)
    def followup_ack_command(
        followup_id: Annotated[
            str,
            typer.Argument(metavar="FOLLOWUP_ID", help="Follow-up to acknowledge."),
        ],
        task_id: Annotated[
            str,
            typer.Option(
                "--task-id", metavar="ID", help="Registered task that addresses it."
            ),
        ],
    ) -> Callable[[Actor | None], Followup]:
        workspace = Path.cwd()
        request = FollowupAckRequest(followup_id=followup_id, task_id=task_id)

        def invoke(actor: Actor | None) -> Followup:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.acknowledge_followup(request)

        return invoke

    @app.command("rebuild")
    @operation_command(REBUILD_SPEC)
    def rebuild_command() -> Callable[[Actor | None], RebuildReport]:
        workspace = Path.cwd()

        def invoke(actor: Actor | None) -> RebuildReport:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.rebuild()

        return invoke

    @app.command("backup")
    @operation_command(BACKUP_SPEC)
    def backup_command(
        destination: Annotated[
            Path,
            typer.Argument(metavar="DEST", help="Database copy to write."),
        ],
    ) -> Callable[[Actor | None], BackupReport]:
        workspace = Path.cwd()
        request = BackupRequest(destination=str(destination))

        def invoke(actor: Actor | None) -> BackupReport:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.backup(request)

        return invoke

    key_app = typer.Typer(help="Manage workspace signing keys.", no_args_is_help=True)
    app.add_typer(key_app, name="key")

    @key_app.command("rotate")
    @operation_command(KEY_ROTATE_SPEC)
    def key_rotate_command() -> Callable[[Actor | None], RotateKeyResult]:
        workspace = Path.cwd()
        request = RotateKeyRequest()

        def invoke(actor: Actor | None) -> RotateKeyResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.rotate_key(request)

        return invoke

    schema_app = typer.Typer(help="Export contract schemas.", no_args_is_help=True)
    app.add_typer(schema_app, name="schema")

    @schema_app.command("export")
    @operation_command(SCHEMA_EXPORT_SPEC)
    def schema_export_command(
        destination: Annotated[
            Path,
            typer.Argument(metavar="DIR", help="Directory to write schemas into."),
        ],
    ) -> Callable[[Actor | None], SchemaExportResult]:
        request = SchemaExportRequest(destination=str(destination))

        def invoke(actor: Actor | None) -> SchemaExportResult:
            del actor
            return export_schemas(request)

        return invoke

    @app.command("export")
    @operation_command(EXPORT_SPEC)
    def export_command(
        destination: Annotated[
            Path,
            typer.Argument(metavar="BUNDLE", help="Audit bundle to write."),
        ],
        since_seq: Annotated[
            int | None,
            typer.Option(
                "--since-seq", metavar="SEQ", help="Export events after this seq."
            ),
        ] = None,
    ) -> Callable[[Actor | None], ExportResult]:
        workspace = Path.cwd()
        request = ExportRequest(destination=str(destination), since_seq=since_seq)

        def invoke(actor: Actor | None) -> ExportResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.export(request)

        return invoke

    @app.command("verify")
    @operation_command(VERIFY_SPEC)
    def verify_command(
        bundle: Annotated[
            Path,
            typer.Argument(metavar="BUNDLE", help="Audit bundle to verify."),
        ],
        against: Annotated[
            Path | None,
            typer.Option(
                "--against", metavar="BUNDLE", help="Preceding bundle to continue."
            ),
        ] = None,
        trusted_keys: Annotated[
            Path | None,
            typer.Option("--trusted-keys", metavar="FILE", help="Pinned signing keys."),
        ] = None,
    ) -> Callable[[Actor | None], VerifyReport]:
        workspace = Path.cwd()
        request = VerifyRequest(
            bundle=str(bundle),
            against=None if against is None else str(against),
            trusted_keys=None if trusted_keys is None else str(trusted_keys),
        )

        def invoke(actor: Actor | None) -> VerifyReport:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.verify(request)

        return invoke

    scorecard_app = typer.Typer(help="Query agent scorecards.", no_args_is_help=True)
    app.add_typer(scorecard_app, name="scorecard")

    @scorecard_app.command("rank")
    @operation_command(SCORECARD_RANK_SPEC)
    def scorecard_rank_command(
        task_type: Annotated[
            str,
            typer.Option("--task-type", metavar="TYPE", help="Rank this task type."),
        ],
        work_type: Annotated[
            Literal["delivery", "discovery"],
            typer.Option("--work-type", help="Rank delivery or discovery work."),
        ],
        days: Annotated[
            int | None,
            typer.Option("--days", metavar="N", help="Only the last N days."),
        ] = None,
        last: Annotated[
            int | None,
            typer.Option("--last", metavar="N", help="Only the last N verdicts."),
        ] = None,
        standard: Annotated[
            str | None,
            typer.Option("--standard", metavar="ID", help="Only this standard."),
        ] = None,
    ) -> Callable[[Actor | None], RankResult]:
        workspace = Path.cwd()
        query = RankQuery(
            task_type=task_type,
            work_type=work_type,
            days=days,
            last=last,
            standard=standard,
        )

        def invoke(actor: Actor | None) -> RankResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.rank(query)

        return invoke

    @scorecard_app.command("show")
    @operation_command(SCORECARD_SHOW_SPEC)
    def scorecard_show_command(
        agent_id: Annotated[
            str, typer.Argument(metavar="AGENT_ID", help="Agent to show.")
        ],
        task_type: Annotated[
            str | None,
            typer.Option("--task-type", metavar="TYPE", help="Only this task type."),
        ] = None,
        work_type: Annotated[
            Literal["delivery", "discovery"] | None,
            typer.Option("--work-type", help="Only delivery or discovery work."),
        ] = None,
        days: Annotated[
            int | None,
            typer.Option("--days", metavar="N", help="Only the last N days."),
        ] = None,
        last: Annotated[
            int | None,
            typer.Option("--last", metavar="N", help="Only the last N verdicts."),
        ] = None,
        standard: Annotated[
            str | None,
            typer.Option("--standard", metavar="ID", help="Only this standard."),
        ] = None,
    ) -> Callable[[Actor | None], ScorecardShowResult]:
        workspace = Path.cwd()
        query = ScorecardQuery(
            agent_id=agent_id,
            task_type=task_type,
            work_type=work_type,
            days=days,
            last=last,
            standard=standard,
        )

        def invoke(actor: Actor | None) -> ScorecardShowResult:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.scorecard(query)

        return invoke

    report_app = typer.Typer(
        help="Report checker and DoD health.", no_args_is_help=True
    )
    app.add_typer(report_app, name="report")

    @report_app.command("checker")
    @operation_command(REPORT_CHECKER_SPEC)
    def report_checker_command(
        task_type: Annotated[
            str | None,
            typer.Option("--task-type", metavar="TYPE", help="Only this task type."),
        ] = None,
        standard: Annotated[
            str | None,
            typer.Option("--standard", metavar="ID", help="Only this standard."),
        ] = None,
    ) -> Callable[[Actor | None], CheckerReport]:
        workspace = Path.cwd()
        query = CheckerReportQuery(task_type=task_type, standard=standard)

        def invoke(actor: Actor | None) -> CheckerReport:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.report_checker(query)

        return invoke

    @report_app.command("layer-mix")
    @operation_command(REPORT_LAYER_MIX_SPEC)
    def report_layer_mix_command(
        task_type: Annotated[
            str | None,
            typer.Option("--task-type", metavar="TYPE", help="Only this task type."),
        ] = None,
        standard: Annotated[
            str | None,
            typer.Option("--standard", metavar="ID", help="Only this standard."),
        ] = None,
    ) -> Callable[[Actor | None], LayerMixReport]:
        workspace = Path.cwd()
        query = LayerMixQuery(task_type=task_type, standard=standard)

        def invoke(actor: Actor | None) -> LayerMixReport:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.report_layer_mix(query)

        return invoke

    calibrate_app = typer.Typer(
        help="Pin and run rubric calibration examples.", no_args_is_help=True
    )
    app.add_typer(calibrate_app, name="calibrate")

    @calibrate_app.command("add")
    @operation_command(CALIBRATE_ADD_SPEC)
    def calibrate_add_command(
        example_file: Annotated[
            Path,
            typer.Argument(metavar="EXAMPLE_FILE", help="Calibration example to pin."),
        ],
    ) -> Callable[[Actor | None], CalibrationExample]:
        workspace = Path.cwd()
        request = CalibrationAddRequest.model_validate(
            decode_input(
                "EXAMPLE_FILE",
                read_input("EXAMPLE_FILE", example_file),
                format="yaml",
            )
        )

        def invoke(actor: Actor | None) -> CalibrationExample:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.add_calibration(request)

        return invoke

    @calibrate_app.command("run")
    @operation_command(CALIBRATE_RUN_SPEC)
    def calibrate_run_command(
        rubric_id: Annotated[
            str, typer.Argument(metavar="RUBRIC_ID", help="Rubric to calibrate.")
        ],
        example_ids: Annotated[
            list[str] | None,
            typer.Option("--example", metavar="ID", help="Example to grade."),
        ] = None,
    ) -> Callable[[Actor | None], CalibrationRunReport]:
        workspace = Path.cwd()
        request = CalibrationRunRequest(
            rubric_id=rubric_id, example_ids=tuple(example_ids or ())
        )

        def invoke(actor: Actor | None) -> CalibrationRunReport:
            with _workspace_assessor(workspace, actor) as assessor:
                return assessor.run_calibration(request)

        return invoke

    @app.command("rank")
    def rank_command(
        task_type: Annotated[
            str,
            typer.Option("--task-type", metavar="TYPE", help="Rank this task type."),
        ],
        work_type: Annotated[
            Literal["delivery", "discovery"],
            typer.Option("--work-type", help="Rank delivery or discovery work."),
        ],
    ) -> None:
        """Rank agents by their projected scorecard facts."""
        result = rank(RankQuery(task_type=task_type, work_type=work_type))
        payload = result.model_dump(mode="json", by_alias=True)
        typer.echo(
            json.dumps(
                payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True
            )
        )

    return app


def run(argv: Sequence[str], /, *, app: typer.Typer | None = None) -> int:
    """Run the CLI on ``argv`` and return the exit code (LLD-01 §8.2)."""
    target = globals()["app"] if app is None else app
    args = list(argv)
    json_mode = json_requested(args)
    failure: BaseException
    try:
        returned = get_command(target).main(
            args=args, prog_name="assay", standalone_mode=False
        )
    except click_exceptions.NoArgsIsHelpError:
        return 2
    except click_exceptions.UsageError as exc:
        try:
            failure = cli_usage_error(exc)
        except Exception as defect:  # noqa: BLE001
            failure = defect
    except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001
        failure = exc
    else:
        if returned == _INTERRUPTED_EXIT:
            failure = KeyboardInterrupt()
        else:
            return returned if isinstance(returned, int) else 0
    result = error_result(CLI_SPEC, failure, context=OperationContext())
    return render(result, CLI_SPEC, json_mode=json_mode)


def main() -> NoReturn:
    """Run the installed console script with the process environment."""
    create_app(environment=os.environ)()


app: AssayApp = create_app()
