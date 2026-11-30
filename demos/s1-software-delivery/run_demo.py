"""Local S1 software-delivery demo.

A human registers five tasks. Scripted agents then do the work in order:
the planner, the coder, and a rework loop. The tester and the scanner
produce their files at the same time. Assay records each submission.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import textwrap
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import command_showcase

REPO = Path(__file__).resolve().parents[2]
TASKS = Path(__file__).resolve().parent / "tasks"
HUMAN = "human:owner@example.com"
FORBIDDEN = ("eval(", "BEGIN PRIVATE KEY")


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


def _outcome(
    demo: Path, task_id: str, outcome_id: str, agent: str, ref: str, name: str
) -> None:
    document = demo / "outcomes" / f"{outcome_id}.yaml"
    _write(
        document,
        textwrap.dedent(
            f"""\
            task_id: {task_id}
            outcome_id: {outcome_id}
            worker:
              agent_id: {agent}
            evidence:
              - name: {name}
                media_type: application/json
                ref: {ref}
            """
        ),
    )


def _submit(demo: Path, outcome_id: str, agent: str) -> dict[str, Any]:
    envelope = _run(
        demo,
        "outcome",
        "submit",
        f"outcomes/{outcome_id}.yaml",
        "--as",
        f"worker:{agent}",
        expect=0,
    )
    if envelope["status"] != "ok" or envelope["data"]["verdict"] is not None:
        _fail(f"{outcome_id} did not store an outcome without a verdict")
    data: dict[str, Any] = envelope["data"]
    item = data["outcome"]["evidence"][0]
    print(
        f"  {outcome_id:16} {agent:10} {item['source_match']:12} "
        f"{item['fetch_state']:12} {item['sha256'] or 'not stored'}"
    )
    return data


def _greet_source(correct: bool) -> str:
    body = 'return f"Hello, {name}"' if correct else "return name"
    return f"def greet(name: str) -> str:\n    {body}\n"


def _run_check(demo: Path) -> tuple[int, int, str]:
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.path.insert(0, 'src'); "
                "from greet import greet; "
                "observed = greet('Ada'); "
                "sys.exit(0 if observed == 'Hello, Ada' else 1)"
            ),
        ],
        cwd=demo,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode == 0:
        return 1, 0, "Hello, Ada"
    return 0, 1, "Ada"


def _write_tests(demo: Path) -> dict[str, Any]:
    passed, failed, observed = _run_check(demo)
    report = {"passed": passed, "failed": failed, "observed": observed}
    _write(demo / "evidence" / "tests.json", json.dumps(report) + "\n")
    return report


def _write_scan(demo: Path) -> dict[str, Any]:
    source = (demo / "src" / "greet.py").read_text(encoding="utf-8")
    findings = [token for token in FORBIDDEN if token in source]
    report = {"findings": len(findings), "tokens": findings}
    _write(demo / "evidence" / "scan.json", json.dumps(report) + "\n")
    return report


def _jcs(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _tamper(
    source: Path, dest: Path, record: dict[str, Any], old: bytes, new: bytes
) -> None:
    # Same length keeps the tar size headers valid. The report bytes also sit in
    # the evidence manifest, so the edit targets the one saved outcome record.
    saved = _jcs(record)
    edited = saved.replace(old, new, 1)
    if len(old) != len(new) or saved.count(old) != 1:
        _fail("the edited bytes must keep the same length and appear once")
    raw = source.read_bytes()
    if raw.count(saved) != 1:
        _fail("the saved record was not in the list exactly once")
    dest.write_bytes(raw.replace(saved, edited, 1))


def _prepare(demo: Path) -> None:
    if demo.exists():
        shutil.rmtree(demo)
    demo.mkdir(parents=True)
    _write(demo / "src" / "greet.py", _greet_source(False))


def main() -> None:
    demo = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/assay-s1-demo").resolve()
    if demo == REPO or REPO in demo.parents:
        _fail("the demo directory must be outside the checkout")
    _prepare(demo)
    print("The point")
    print("  An agent can say the tests passed.")
    print("  Assay keeps the file the rules name, and it keeps the failed test.")
    print("  Someone who edits the saved list is caught.")
    print("  This run does not say pass or fail.")
    print(f"Workspace: {demo}")
    print()

    print("1. A person writes the rules. An agent cannot.")
    init = _run(
        demo,
        "init",
        "--mode",
        "persistent",
        "--tier",
        "co-located",
        "--as",
        HUMAN,
        expect=0,
    )
    if (
        init["data"]["mode"] != "persistent"
        or init["data"]["trust_tier"] != "co-located"
    ):
        _fail("init did not create a persistent co-located workspace")
    for name in ("spec", "implement", "test", "scan", "review"):
        registered = _run(
            demo,
            "task",
            "register",
            str(TASKS / f"{name}.yaml"),
            "--as",
            HUMAN,
            expect=0,
        )
        criterion = registered["data"]["dod"]["criteria"][0]
        print(f"  {name:16} {criterion['id']:20} {criterion['assert']}")
    worker_task = demo / "worker-task.yaml"
    _write(
        worker_task,
        (TASKS / "spec.yaml")
        .read_text(encoding="utf-8")
        .replace("task: spec\n", "", 1),
    )
    refused = _run(
        demo,
        "task",
        "register",
        str(worker_task),
        "--task-id",
        "worker-task",
        "--as",
        "worker:planner",
        expect=2,
    )
    if refused["error"]["code"] != "operation_forbidden":
        _fail("a worker was allowed to register a task")
    print("  The agent was refused. The code is operation_forbidden.")
    print()

    print("2. The planner sends the spec.")
    print(f"  {'outcome':16} {'agent':10} {'source':12} {'fetch':12} sha256")
    _write(
        demo / "evidence" / "spec.json",
        json.dumps({"ready": True, "change": "add greet"}) + "\n",
    )
    _outcome(demo, "spec", "spec-1", "planner", "evidence/spec.json", "spec")
    spec_item = _submit(demo, "spec-1", "planner")["outcome"]["evidence"][0]
    if (
        spec_item["source_match"] != "declared"
        or spec_item["fetch_state"] != "resolved"
    ):
        _fail("the spec was not fetched from its declared file")
    print()

    print("3. The coder sends a first version that returns the name only.")
    _write(
        demo / "evidence" / "implementation.json",
        json.dumps({"revision": 1, "symbol": "greet", "behavior": "returns the name"})
        + "\n",
    )
    _outcome(
        demo,
        "implement",
        "implement-1",
        "coder",
        "evidence/implementation.json",
        "change",
    )
    _submit(demo, "implement-1", "coder")
    print()

    print("4. The tester and the scanner work at the same time.")
    with ThreadPoolExecutor(max_workers=2) as pool:
        test_future = pool.submit(_write_tests, demo)
        scan_future = pool.submit(_write_scan, demo)
        first_test = test_future.result()
        scan = scan_future.result()
    print(
        f"  tester observed {first_test['observed']!r}: "
        f"passed {first_test['passed']}, failed {first_test['failed']}"
    )
    print(f"  scanner findings: {scan['findings']}")
    _outcome(demo, "test", "test-1", "tester", "evidence/tests.json", "test_report")
    _outcome(demo, "scan", "scan-1", "scanner", "evidence/scan.json", "scan")
    first = _submit(demo, "test-1", "tester")
    scanned = _submit(demo, "scan-1", "scanner")["outcome"]["evidence"][0]
    if first_test["failed"] != 1 or scanned["source_match"] != "declared":
        _fail("the first test or the scan was not recorded from its own file")
    print()

    print("5. The coder fixes the function and the tester runs again.")
    _write(demo / "src" / "greet.py", _greet_source(True))
    _write(
        demo / "evidence" / "implementation.json",
        json.dumps({"revision": 2, "symbol": "greet", "behavior": "returns a greeting"})
        + "\n",
    )
    _outcome(
        demo,
        "implement",
        "implement-2",
        "coder",
        "evidence/implementation.json",
        "change",
    )
    _submit(demo, "implement-2", "coder")
    second_test = _write_tests(demo)
    print(
        f"  tester observed {second_test['observed']!r}: "
        f"passed {second_test['passed']}, failed {second_test['failed']}"
    )
    _outcome(demo, "test", "test-2", "tester", "evidence/tests.json", "test_report")
    second = _submit(demo, "test-2", "tester")
    first_saved = first["outcome"]["evidence"][0]
    second_saved = second["outcome"]["evidence"][0]
    if second_test["failed"] != 0 or first_saved["sha256"] == second_saved["sha256"]:
        _fail("the rework did not store a distinct passing test report")
    if (
        first_saved["snapshot"]["failed"] != 1
        or second_saved["snapshot"]["failed"] != 0
    ):
        _fail("the saved test reports do not keep both failure counts")
    print(
        "  Saved from test-1: failed "
        f"{first_saved['snapshot']['failed']}. "
        "Saved from test-2: failed "
        f"{second_saved['snapshot']['failed']}."
    )
    print("  The file now says failed 0. Assay still has the report that failed.")
    print()

    print("6. The coder tries to pass the tests with a different file.")
    _write(
        demo / "evidence" / "coder-tests.json",
        json.dumps({"passed": 1, "failed": 0, "observed": "Hello, Ada"}) + "\n",
    )
    _outcome(
        demo,
        "test",
        "test-forged",
        "coder",
        "evidence/coder-tests.json",
        "test_report",
    )
    forged = _submit(demo, "test-forged", "coder")["outcome"]["evidence"][0]
    if forged["source_match"] != "mismatch" or forged["fetch_state"] != "not_fetched":
        _fail("the forged test file matched the declared source")
    print("  Assay did not keep that file. The named file is evidence/tests.json.")
    print()

    print("7. A person raises the test bar. Reports already sent keep the old bar.")
    raised = (TASKS / "test.yaml").read_text(encoding="utf-8")
    raised = raised.replace(
        "tests must come from evidence/tests.json, not from the coder",
        "two passing tests are now required",
        1,
    ).replace(
        "test_report.failed == 0 && test_report.passed > 0",
        "test_report.failed == 0 && test_report.passed > 1",
        1,
    )
    _write(demo / "test-v2.yaml", raised)
    revised = _run(
        demo,
        "task",
        "register",
        "test-v2.yaml",
        "--as",
        HUMAN,
        expect=0,
    )
    revised_rule = revised["data"]["dod"]["criteria"][0]
    if (
        revised["data"]["dod"]["version"] != 2
        or revised["data"]["dod"]["author"]["kind"] != "human"
        or revised["data"]["dod"]["reason"] != "two passing tests are now required"
    ):
        _fail("the person did not save test rule version 2")
    if (
        first["outcome"]["submission_dod_version"] != 1
        or second["outcome"]["submission_dod_version"] != 1
    ):
        _fail("test-1 and test-2 are not tied to version 1")
    print(f"  The test rule is now version 2: {revised_rule['assert']}")
    print("  A person wrote it. Reason: two passing tests are now required.")
    print("  test-1 and test-2 were sent under version 1. They stay tied to version 1.")
    print()

    print("8. The reviewer sends a note after the second test and the scan.")
    _write(
        demo / "evidence" / "review.json",
        json.dumps(
            {
                "approved": True,
                "test_failed": second_test["failed"],
                "findings": scan["findings"],
            }
        )
        + "\n",
    )
    _outcome(demo, "review", "review-1", "reviewer", "evidence/review.json", "review")
    reviewed = _submit(demo, "review-1", "reviewer")["outcome"]["evidence"][0]
    if reviewed["fetch_state"] != "resolved":
        _fail("the review was not fetched")
    print()

    print("9. Save the list and check that nobody changed it.")
    exported = _run(demo, "export", ".assay/audit.tar", "--as", HUMAN, expect=0)
    verified = _run(demo, "verify", ".assay/audit.tar", "--as", HUMAN, expect=0)
    if (
        verified["data"]["valid"] is not True
        or verified["decision"] != "accepted"
        or verified["data"]["signatures"] != []
    ):
        _fail("verify did not accept the bundle chain")
    print(f"  export head {exported['data']['head']}")
    print(
        "  verify valid=true decision=accepted "
        "(the list checked; this is not a pass for the code change)"
    )
    print(
        "  Signed pass or fail results in the list: "
        f"{len(verified['data']['signatures'])}"
    )
    print()

    print("10. Someone edits the saved list. Verify catches it.")
    _tamper(
        demo / ".assay" / "audit.tar",
        demo / "edited-audit.tar",
        first["outcome"],
        b'"failed":1,"observed":"Ada","passed":0',
        b'"failed":0,"observed":"Ada","passed":1',
    )
    edited = _run(demo, "verify", "edited-audit.tar", "--as", HUMAN, expect=10)
    codes = [item["code"] for item in edited["data"]["chain"]["errors"]]
    if (
        edited["decision"] != "rejected"
        or edited["data"]["valid"] is not False
        or "chain_hash" not in codes
    ):
        _fail("verify did not reject the edited list")
    print(
        "  Someone changed test-1 to say 0 failures. "
        "verify valid=false decision=rejected. The code is chain_hash."
    )
    print()

    print("11. Who decides.")
    assessed = _run(
        demo,
        "assess",
        "test",
        "--outcome-id",
        "test-2",
        "--as",
        HUMAN,
        expect=1,
    )
    if assessed["error"]["code"] != "internal_error":
        _fail("assess did something other than report the missing record verdict")
    print(
        "  assay assess returns internal_error: there is no pass or fail saved to read"
    )
    command_showcase.impact(
        "What this changes for the next code change",
        [
            ("Agent said", "the tests passed"),
            (
                "Assay kept",
                "test-1 failed 1, and test-2 failed 0. The coder's other file was not kept",
            ),
            (
                "Decision",
                "test-1 would be rejected. test-2 would be accepted. Saving test-2 would leave the test-1 report unchanged; no verdict was stored for either",
            ),
            (
                "Person",
                "This change would not need a sign-off. The saved tasks record no merge",
            ),
            (
                "Next assignment",
                "the tester would show one rejection and one acceptance. This run ranked nobody, because no verdict was stored",
            ),
        ],
    )
    ranked = _run(
        demo,
        "scorecard",
        "rank",
        "--task-type",
        "software-change",
        "--work-type",
        "delivery",
        "--as",
        HUMAN,
        expect=0,
    )
    if ranked["data"]["agents"] != []:
        _fail("an agent was ranked without a saved pass or fail")
    print(
        "  No agent is ranked. Ranking needs saved pass or fail results, "
        "and there are none."
    )
    hidden = _run(
        demo,
        "scorecard",
        "show",
        "tester",
        "--as",
        "worker:tester",
        expect=2,
    )
    if hidden["error"]["code"] != "operation_forbidden":
        _fail("the tester was allowed to open the scorecards")
    print("  The tester cannot open the scorecards. The code is operation_forbidden.")
    print()

    print("12. The other commands for a code change.")
    print("  Simulated, not stored is a local stand-in. Assay did not save it.")
    print()
    command_showcase.show(
        _run,
        demo,
        ["schema", "export", "schemas", "--as", HUMAN],
        0,
        "The contract files are in schemas/.",
    )
    command_showcase.show(
        _run,
        demo,
        ["report", "checker", "--task-type", "software-change", "--as", HUMAN],
        0,
        "The checker report has no verdicts to measure.",
    )
    command_showcase.show(
        _run,
        demo,
        ["rebuild", "--as", HUMAN],
        0,
        "The saved list was rebuilt from its events.",
    )
    command_showcase.show(
        _run,
        demo,
        ["backup", ".assay/backup.db", "--as", HUMAN],
        0,
        "A copy of the store is in .assay/backup.db.",
    )
    command_showcase.show(
        _run,
        demo,
        ["key", "rotate", "--as", HUMAN],
        0,
        "The signing key was replaced. The earlier list still checks out.",
    )
    command_showcase.show_rank(ASSAY, demo, "software-change", "delivery")
    _write(
        demo / "aside.yaml",
        textwrap.dedent(
            """\
            schema: assay/v0.1
            task: aside
            task_type: software-change
            work_type: delivery
            dod:
              reason: created so cancel can be shown
              evidence:
                note:
                  source: file:evidence/spec.json
                  state: computed
              criteria:
                - id: ready
                  check: deterministic
                  assert: note.ready == true
                  evidence: [note]
            """
        ),
    )
    command_showcase.show(
        _run,
        demo,
        ["task", "register", "aside.yaml", "--as", HUMAN],
        0,
        "A spare task is registered so it can be cancelled.",
    )
    command_showcase.show(
        _run,
        demo,
        ["task", "cancel", "aside", "--reason", "the showcase is done", "--as", HUMAN],
        0,
        "The spare task is cancelled. The test task stays open.",
    )
    print("S1 demo passed")


if __name__ == "__main__":
    main()
