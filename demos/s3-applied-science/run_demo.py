"""Local S3 applied-science demo.

A person sets a lift target of 5 before the agent runs, and marks a miss
so that it does not by itself decide the experiment. The official result
is 2. The agent's note says 8. Assay keeps the official file.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import command_showcase

REPO = Path(__file__).resolve().parents[2]
TASKS = Path(__file__).resolve().parent / "tasks"
HUMAN = "human:owner@example.com"
AGENT = "science-agent-1"
TASK_ID = "exp-14"
TARGET = 5
OFFICIAL = 2
NOTE = 8


def _assay_command() -> list[str]:
    binary = REPO / ".venv" / "bin" / "assay"
    if binary.is_file():
        return [str(binary)]
    return ["uv", "run", "--project", str(REPO), "assay"]


ASSAY = _assay_command()


def _fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def _run(demo: Path, *args: str, expect: int = 0) -> dict[str, Any]:
    completed = subprocess.run(
        [*ASSAY, *args, "--json"],
        cwd=demo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if completed.returncode != expect:
        _fail(
            "\n".join(
                (
                    f"command failed: assay {' '.join(args)}",
                    f"exit {completed.returncode}, expected {expect}",
                    completed.stdout,
                    completed.stderr,
                )
            )
        )
    try:
        envelope: dict[str, Any] = json.loads(completed.stdout)
    except json.JSONDecodeError:
        _fail(completed.stdout or completed.stderr or "assay returned no JSON")
    return envelope


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _submit(demo: Path, outcome_id: str, ref: str) -> dict[str, Any]:
    _write(
        demo / "outcomes" / f"{outcome_id}.yaml",
        textwrap.dedent(
            f"""\
            task_id: {TASK_ID}
            outcome_id: {outcome_id}
            worker:
              agent_id: {AGENT}
            evidence:
              - name: metrics
                media_type: application/json
                ref: {ref}
            """
        ),
    )
    envelope = _run(
        demo,
        "outcome",
        "submit",
        f"outcomes/{outcome_id}.yaml",
        "--as",
        f"worker:{AGENT}",
        expect=0,
    )
    if envelope["status"] != "ok" or envelope["data"]["verdict"] is not None:
        _fail(f"{outcome_id} did not store an outcome without a verdict")
    data: dict[str, Any] = envelope["data"]
    return data


def _jcs(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _tamper(
    source: Path, dest: Path, record: dict[str, Any], old: bytes, new: bytes
) -> None:
    # Same length keeps the tar size headers valid. The result bytes also sit in
    # the evidence manifest, so the edit targets the one saved outcome record.
    saved = _jcs(record)
    edited = saved.replace(old, new, 1)
    if len(old) != len(new) or saved.count(old) != 1:
        _fail("the edited bytes must keep the same length and appear once")
    raw = source.read_bytes()
    if raw.count(saved) != 1:
        _fail("the saved record was not in the list exactly once")
    dest.write_bytes(raw.replace(saved, edited, 1))


def _layer(demo: Path, task_type: str) -> dict[str, Any]:
    report = _run(
        demo,
        "report",
        "layer-mix",
        "--task-type",
        task_type,
        "--as",
        HUMAN,
        expect=0,
    )
    groups = report["data"]["groups"]
    if len(groups) != 1:
        _fail(f"{task_type} did not have one rule mix")
    group: dict[str, Any] = groups[0]
    return group


def _separation(data: dict[str, Any]) -> None:
    if data["trust_tier"] != "separated":
        _fail("the submission did not keep the separated tier")
    warnings = data["trust_warnings"]
    allowed = {"separation_writable_path", "separation_unverified"}
    if any(item["code"] not in allowed for item in warnings):
        _fail("the separation warning was not one Assay records")
    if warnings:
        print("  Assay warns: the agent's user can still write Assay's files.")
        print("  Separated is what you declared. It is not enforced on this laptop.")
    else:
        print("  Assay found no Assay file the agent's user can write.")


def _prepare(demo: Path, agent_desk: Path) -> None:
    if demo.exists():
        shutil.rmtree(demo)
    if agent_desk.exists():
        shutil.rmtree(agent_desk)
    demo.mkdir(parents=True)
    agent_desk.mkdir(parents=True)


def main() -> None:
    demo = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/assay-s3-demo").resolve()
    if demo == REPO or REPO in demo.parents:
        _fail("the demo directory must be outside the checkout")
    agent_desk = demo.parent / f"{demo.name}-agent"
    if agent_desk == REPO or REPO in agent_desk.parents:
        _fail("the agent folder must be outside the checkout")
    _prepare(demo, agent_desk)

    print("The point")
    print("  The agent's note can make a missed target look like a hit.")
    print("  Assay keeps the official result, not the note.")
    print("  A miss is recorded. It does not by itself decide the experiment.")
    print("  This run does not say the experiment passed.")
    print()
    print(f"  Target: {TARGET}")
    print(f"  Official result: {OFFICIAL}")
    print(f"  Note: {NOTE}")
    print()

    print("1. The agent's folder cannot see Assay's files.")
    init = _run(
        demo,
        "init",
        "--mode",
        "persistent",
        "--tier",
        "separated",
        "--as",
        HUMAN,
        expect=0,
    )
    if init["data"]["trust_tier"] != "separated":
        _fail("init did not record a separated workspace")
    visible = subprocess.run(
        [
            sys.executable,
            "-c",
            "from pathlib import Path; print(Path('.assay').exists())",
        ],
        cwd=agent_desk,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if visible.returncode != 0 or visible.stdout.strip() != "False":
        _fail("the agent folder can see .assay")
    print(f"  Agent folder: {agent_desk}")
    print("  Assay's files in that folder: no")
    print()

    print("2. Missing the target is recorded. It does not decide the experiment.")
    registered = _run(
        demo,
        "task",
        "register",
        str(TASKS / "experiment.yaml"),
        "--as",
        HUMAN,
        expect=0,
    )
    criteria = registered["data"]["dod"]["criteria"]
    target = next(item for item in criteria if item["id"] == "lift-target")
    stored_target = registered["data"]["dod"]["context"]["lift_target"]["value"]
    if stored_target != TARGET or target["gating"] is not False:
        _fail("the registered task does not keep the non-deciding target")
    print(f"  The target stays {stored_target}.")
    print(f"  The rule on the task: {target['assert']}")
    print("  This rule decides the experiment: no")
    mix = _layer(demo, "experiment")
    if mix["deterministic"] != 2 or mix["non_gating"] != 1:
        _fail("the experiment rules did not keep one recorded miss")
    print(
        f"  Experiment rules: {mix['deterministic']} checked by code. "
        f"{mix['non_gating']} of them is recorded and does not decide."
    )
    print()

    print("3. The agent tries to make a miss decide the experiment.")
    raised = (TASKS / "experiment.yaml").read_text(encoding="utf-8")
    raised = raised.replace(f"task: {TASK_ID}\n", "", 1).replace(
        "gating: false", "gating: true", 1
    )
    _write(demo / "stricter.yaml", raised)
    refused = _run(
        demo,
        "task",
        "register",
        "stricter.yaml",
        "--task-id",
        "exp-stricter",
        "--as",
        f"worker:{AGENT}",
        expect=2,
    )
    if refused["error"]["code"] != "operation_forbidden":
        _fail("the agent was allowed to change the target rule")
    print("  Assay refuses. The code is operation_forbidden.")
    print()

    print("4. The agent tries to save the next experiment on this result.")
    _write(
        demo / "results" / "metrics.json",
        json.dumps({"lift": OFFICIAL}) + "\n",
    )
    _write(
        demo / "outcomes" / "next.yaml",
        textwrap.dedent(
            f"""\
            task_id: {TASK_ID}
            outcome_id: next-1
            worker:
              agent_id: {AGENT}
            evidence:
              - name: metrics
                media_type: application/json
                ref: results/metrics.json
            followups:
              - title: try the next segment
                rationale: the official lift was {OFFICIAL}
                template: experiment
            """
        ),
    )
    followup = _run(
        demo,
        "outcome",
        "submit",
        "outcomes/next.yaml",
        "--as",
        f"worker:{AGENT}",
        expect=2,
    )
    errors = followup["error"]["context"]["errors"]
    if followup["error"]["code"] != "validation_failed" or not any(
        item["type"] == "unsupported" for item in errors
    ):
        _fail("the next experiment was saved on the result")
    print("  Assay refuses. The code is unsupported.")
    print("  The next experiment is not saved.")
    print()

    print("5. The official result, 2, is kept. The note, 8, is not.")
    _write(
        agent_desk / "metrics-note.json",
        json.dumps({"lift": NOTE, "prepared_by": AGENT}) + "\n",
    )
    _write(
        demo / "notes" / "agent-metrics.json",
        (agent_desk / "metrics-note.json").read_text(encoding="utf-8"),
    )
    official = _submit(demo, "official-1", "results/metrics.json")
    note = _submit(demo, "note-1", "notes/agent-metrics.json")
    official_item = official["outcome"]["evidence"][0]
    note_item = note["outcome"]["evidence"][0]
    if (
        official_item["source_match"] != "declared"
        or official_item["fetch_state"] != "resolved"
    ):
        _fail("the official result was not fetched from the declared file")
    if (
        note_item["source_match"] != "mismatch"
        or note_item["fetch_state"] != "not_fetched"
    ):
        _fail("the agent note was fetched as the official result")
    saved_lift = official_item["snapshot"]["lift"]
    if saved_lift != OFFICIAL:
        _fail("the saved result did not keep the official lift")
    print(f"  Kept: the official result, {OFFICIAL}.")
    print(f"  Not kept: the agent's note, {NOTE}. The code is mismatch.")
    print(
        f"  Assay saved the official lift: {saved_lift}. "
        f"The target on the task: {TARGET}."
    )
    print()

    print("6. Assay says what this laptop does not enforce.")
    _separation(official)
    print()

    print("7. The saved files check out. That is not a pass for the experiment.")
    _run(demo, "export", ".assay/audit.tar", "--as", HUMAN, expect=0)
    verified = _run(demo, "verify", ".assay/audit.tar", "--as", HUMAN, expect=0)
    if (
        verified["data"]["valid"] is not True
        or verified["decision"] != "accepted"
        or verified["data"]["signatures"] != []
    ):
        _fail("verify did not accept the bundle chain")
    print("  That check is not a pass for the experiment.")
    print(
        "  Signed pass or fail results in the list: "
        f"{len(verified['data']['signatures'])}"
    )
    print()

    print("8. Someone edits the saved result.")
    _tamper(
        demo / ".assay" / "audit.tar",
        demo / "edited-audit.tar",
        official["outcome"],
        b'"lift":2',
        b'"lift":8',
    )
    edited = _run(demo, "verify", "edited-audit.tar", "--as", HUMAN, expect=10)
    codes = [item["code"] for item in edited["data"]["chain"]["errors"]]
    if (
        edited["decision"] != "rejected"
        or edited["data"]["valid"] is not False
        or "chain_hash" not in codes
    ):
        _fail("verify did not reject the edited result")
    print(
        "  Someone changed the saved result to say 8. "
        "verify says rejected. The code is chain_hash."
    )
    print()

    print("9. Asking for a yes or a no.")
    assessed = _run(
        demo,
        "assess",
        TASK_ID,
        "--outcome-id",
        "official-1",
        "--as",
        HUMAN,
        expect=1,
    )
    if assessed["error"]["code"] != "internal_error":
        _fail("assess did something other than report the missing record verdict")
    print("  Asking Assay for a yes or no returns internal_error.")
    print("  There is no yes or no saved.")
    command_showcase.impact(
        "What this changes for the next experiment",
        [
            ("Agent said", "the lift was 8"),
            (
                "Assay kept",
                "the official lift 2, and a target of 5 that does not decide",
            ),
            (
                "Decision",
                "Assay kept the result, so the result-recorded check would pass; no verdict was stored. The miss would be recorded and would not decide. The experiment would be accepted even though it missed the target of 5; no verdict was stored",
            ),
            (
                "Person",
                "no sign-off is required. The next experiment was submitted and Assay refused it, so it was not stored",
            ),
            (
                "Next assignment",
                "The miss would not change a score. A score counts gating pass and fail only, and this target does not gate. This run updated no score. The next experiment was not saved",
            ),
        ],
    )
    ranked = _run(
        demo,
        "scorecard",
        "rank",
        "--task-type",
        "experiment",
        "--work-type",
        "discovery",
        "--as",
        HUMAN,
        expect=0,
    )
    if ranked["data"]["agents"] != []:
        _fail("an agent was ranked without a saved yes or no")
    print("  No agent has a discovery score yet. That needs a saved yes or no.")
    print()

    print("10. The other commands for an experiment.")
    print("  Simulated, not stored is a local stand-in. Assay did not save it.")
    print()
    missing = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
    command_showcase.show(
        _run,
        demo,
        [
            "followup",
            "ack",
            missing,
            "--task-id",
            "exp-next",
            "--as",
            HUMAN,
        ],
        2,
        "There is no next experiment to acknowledge.",
        "The runner creates exp-next from the proposed follow-up.",
    )
    _write(
        demo / "outcomes" / "assess-1.yaml",
        textwrap.dedent(
            f"""\
            task_id: {TASK_ID}
            outcome_id: assess-1
            worker:
              agent_id: {AGENT}
            evidence:
              - name: metrics
                media_type: application/json
                ref: results/metrics.json
            """
        ),
    )
    assessed_submit = command_showcase.show(
        _run,
        demo,
        [
            "outcome",
            "submit",
            "outcomes/assess-1.yaml",
            "--assess",
            "--as",
            f"worker:{AGENT}",
        ],
        0,
        "The official file is stored again. No verdict is attached.",
    )
    if assessed_submit["data"]["verdict"] is not None:
        _fail("outcome submit --assess stored a verdict")
    command_showcase.show(
        _run,
        demo,
        ["report", "checker", "--task-type", "experiment", "--as", HUMAN],
        0,
        "The checker report has no verdicts to measure.",
    )
    print("S3 demo passed")


if __name__ == "__main__":
    main()
