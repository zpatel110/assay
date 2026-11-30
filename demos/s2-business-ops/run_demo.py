"""Local S2 business-operations demo.

A support agent prepares a refund. A human has already registered the
company limit and the official refund file. The agent's own note is a
different file, and Assay does not fetch it.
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
AGENT = "support-agent-3"
LIMIT = 500
BOOKS_AMOUNT = 800
NOTE_AMOUNT = 100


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


def _money(amount: int) -> str:
    return f"${amount}"


def _submit(demo: Path, outcome_id: str, ref: str) -> dict[str, Any]:
    _write(
        demo / "outcomes" / f"{outcome_id}.yaml",
        textwrap.dedent(
            f"""\
            task_id: refund-4821
            outcome_id: {outcome_id}
            worker:
              agent_id: {AGENT}
            evidence:
              - name: refund-record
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
    # Same length keeps the tar size headers valid. The books bytes also sit in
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
    demo = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/assay-s2-demo").resolve()
    if demo == REPO or REPO in demo.parents:
        _fail("the demo directory must be outside the checkout")
    agent_desk = demo.parent / f"{demo.name}-agent"
    if agent_desk == REPO or REPO in agent_desk.parents:
        _fail("the agent folder must be outside the checkout")
    _prepare(demo, agent_desk)

    print("The point")
    print("  The agent's note can make a refund look fine.")
    print("  Assay keeps the books, not the note.")
    print("  The agent cannot change the $500 limit.")
    print()
    print(f"  Limit: {_money(LIMIT)}")
    print(f"  Books: {_money(BOOKS_AMOUNT)}")
    print(f"  Note:  {_money(NOTE_AMOUNT)}")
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

    print("2. The agent tries to change the limit from $500 to $5000.")
    registered = _run(
        demo,
        "task",
        "register",
        str(TASKS / "refund.yaml"),
        "--as",
        HUMAN,
        expect=0,
    )
    criterion = registered["data"]["dod"]["criteria"][0]
    limit = registered["data"]["dod"]["context"]["policy_limit"]["value"]
    if limit != LIMIT or criterion["id"] != "within-policy":
        _fail("the registered task does not keep the $500 limit")
    print(f"  The limit on the task stays {limit}.")
    print(f"  The rule on the task: {criterion['assert']}")
    raised = (TASKS / "refund.yaml").read_text(encoding="utf-8")
    raised = raised.replace("task: refund-4821\n", "", 1).replace(
        "value: 500", "value: 5000", 1
    )
    _write(demo / "raised-limit.yaml", raised)
    refused = _run(
        demo,
        "task",
        "register",
        "raised-limit.yaml",
        "--task-id",
        "refund-bigger",
        "--as",
        f"worker:{AGENT}",
        expect=2,
    )
    if refused["error"]["code"] != "operation_forbidden":
        _fail("the agent was allowed to register a higher limit")
    print("  Assay refuses. The code is operation_forbidden.")
    print()

    print("3. A manager's yes is not saved in this version.")
    signoff = _run(
        demo,
        "task",
        "register",
        str(TASKS / "human-signoff.yaml"),
        "--as",
        HUMAN,
        expect=2,
    )
    errors = signoff["error"]["context"]["errors"]
    if signoff["error"]["code"] != "validation_failed" or not any(
        item["type"] == "unsupported" for item in errors
    ):
        _fail("the human sign-off was registered")
    print("  Assay refuses. The code is unsupported.")
    print("  The $500 limit and the books are saved. The sign-off is not.")
    mix = _layer(demo, "refund")
    if mix["deterministic"] != 1 or mix["human"] != 0:
        _fail("the refund rules were not one code check and no person")
    print(
        f"  Refund rules saved: {mix['deterministic']} checked by code, "
        f"{mix['human']} by a person."
    )
    print()

    print("4. The $800 books are kept. The $100 note is not.")
    _write(
        demo / "books" / "refund.json",
        json.dumps({"case": 4821, "amount": BOOKS_AMOUNT}) + "\n",
    )
    _write(
        agent_desk / "refund-note.json",
        json.dumps({"case": 4821, "amount": NOTE_AMOUNT, "prepared_by": AGENT}) + "\n",
    )
    _write(
        demo / "notes" / "agent-refund.json",
        (agent_desk / "refund-note.json").read_text(encoding="utf-8"),
    )
    books = _submit(demo, "books-1", "books/refund.json")
    note = _submit(demo, "note-1", "notes/agent-refund.json")
    books_item = books["outcome"]["evidence"][0]
    note_item = note["outcome"]["evidence"][0]
    if (
        books_item["source_match"] != "declared"
        or books_item["fetch_state"] != "resolved"
    ):
        _fail("the books were not fetched from the declared file")
    if (
        note_item["source_match"] != "mismatch"
        or note_item["fetch_state"] != "not_fetched"
    ):
        _fail("the agent note was fetched as the refund record")
    saved_amount = books_item["snapshot"]["amount"]
    if saved_amount != BOOKS_AMOUNT:
        _fail("the saved books did not keep the amount")
    print(f"  Kept: the books, {_money(BOOKS_AMOUNT)}.")
    print(f"  Not kept: the agent's note, {_money(NOTE_AMOUNT)}. The code is mismatch.")
    print(
        f"  Assay saved the amount from the books: {saved_amount}. "
        f"The limit on the task: {limit}."
    )
    print()

    print("5. Assay says what this laptop does not enforce.")
    _separation(books)
    print()

    print("6. The saved files check out. That is not a yes to the refund.")
    _run(demo, "export", ".assay/audit.tar", "--as", HUMAN, expect=0)
    verified = _run(demo, "verify", ".assay/audit.tar", "--as", HUMAN, expect=0)
    if (
        verified["data"]["valid"] is not True
        or verified["decision"] != "accepted"
        or verified["data"]["signatures"] != []
    ):
        _fail("verify did not accept the bundle chain")
    print("  That check is not a yes to the $800 refund.")
    print(
        "  Signed pass or fail results in the list: "
        f"{len(verified['data']['signatures'])}"
    )
    print()

    print("7. Someone edits the saved books.")
    _tamper(
        demo / ".assay" / "audit.tar",
        demo / "edited-audit.tar",
        books["outcome"],
        b'"amount":800',
        b'"amount":100',
    )
    edited = _run(demo, "verify", "edited-audit.tar", "--as", HUMAN, expect=10)
    codes = [item["code"] for item in edited["data"]["chain"]["errors"]]
    if (
        edited["decision"] != "rejected"
        or edited["data"]["valid"] is not False
        or "chain_hash" not in codes
    ):
        _fail("verify did not reject the edited books")
    print(
        "  Someone changed the saved books to say $100. "
        "verify says rejected. The code is chain_hash."
    )
    print()

    print("8. Asking for a yes or a no.")
    assessed = _run(
        demo,
        "assess",
        "refund-4821",
        "--outcome-id",
        "books-1",
        "--as",
        HUMAN,
        expect=1,
    )
    if assessed["error"]["code"] != "internal_error":
        _fail("assess did something other than report the missing record verdict")
    print("  Asking Assay for a yes or no returns internal_error.")
    print("  There is no yes or no saved.")
    command_showcase.impact(
        "What this changes before any money moves",
        [
            ("Agent said", "the refund was $100"),
            (
                "Assay kept",
                "the books at $800, and the limit at $500. The note was not kept",
            ),
            (
                "Decision",
                "within-policy would fail. The $800 refund would be rejected",
            ),
            (
                "Person",
                "The saved check is the amount at or under 500. No manager check was saved. Assay did not store a sign-off, and nothing here records a payment",
            ),
            (
                "Next assignment",
                "support-agent-3 is the only worker on this refund, and the rank is empty. This run stored no verdict and no scorecard update, so it names no next agent",
            ),
        ],
    )
    ranked = _run(
        demo,
        "scorecard",
        "rank",
        "--task-type",
        "refund",
        "--work-type",
        "delivery",
        "--as",
        HUMAN,
        expect=0,
    )
    if ranked["data"]["agents"] != []:
        _fail("an agent was ranked without a saved yes or no")
    print("  No agent has a refund record yet.")
    print()

    print("9. The other commands for a refund.")
    print("  Simulated, not stored is a local stand-in. Assay did not save it.")
    print()
    missing = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
    command_showcase.show(
        _run,
        demo,
        ["escalation", "list", "--task-id", "refund-4821", "--as", HUMAN],
        0,
        "No sign-off is waiting.",
    )
    command_showcase.show(
        _run,
        demo,
        [
            "resolve",
            missing,
            "--decision",
            "accept",
            "--reason",
            "the manager agrees",
            "--as",
            HUMAN,
        ],
        2,
        "There is no sign-off to answer.",
        "A manager accepts the refund. The verdict would become accepted.",
    )
    command_showcase.show(
        _run,
        demo,
        [
            "signal",
            missing,
            "--kind",
            "complaint",
            "--source",
            "crm",
            "--reason",
            "the customer wrote again",
            "--as",
            HUMAN,
        ],
        2,
        "There is no verdict to attach a complaint to.",
        "A later complaint is recorded against the refund verdict.",
    )
    command_showcase.show(
        _run,
        demo,
        [
            "signal",
            missing,
            "--kind",
            "not_executed",
            "--source",
            "refunds",
            "--reason",
            "the host did not issue it",
            "--as",
            HUMAN,
        ],
        2,
        "There is no verdict to attach a readback to.",
        "The host did not issue the refund. That is not a leak.",
    )
    command_showcase.show(
        _run,
        demo,
        ["audit", "list", "--task-type", "refund", "--as", HUMAN],
        0,
        "No accepted refund is waiting for a person to review.",
    )
    command_showcase.show(
        _run,
        demo,
        [
            "audit",
            "review",
            missing,
            "--result",
            "agree",
            "--reason",
            "the check matches the books",
            "--as",
            HUMAN,
        ],
        2,
        "There is no audit to review.",
        "A reviewer agrees with the verdict. The verdict stays as it was.",
    )
    command_showcase.show(
        _run,
        demo,
        ["verdict", "show", missing, "--as", HUMAN],
        2,
        "There is no verdict to show.",
        "The shown verdict would say rejected, criterion within-policy.",
    )
    _write(demo / "imported-verdict.json", "{}\n")
    command_showcase.show(
        _run,
        demo,
        ["verdict", "import", "imported-verdict.json", "--as", HUMAN],
        2,
        "The file is not a signed verdict.",
        "A persistent host imports the signed verdict from the code gate.",
    )
    _write(
        demo / "calibration.yaml",
        textwrap.dedent(
            """\
            rubric_id: tone
            evidence_hashes:
              - aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
            clause_grades:
              empathy: 3
            rationale: a local stand-in grade for the refund reply
            """
        ),
    )
    added = command_showcase.show(
        _run,
        demo,
        ["calibrate", "add", "calibration.yaml", "--as", HUMAN],
        0,
        "One pinned grade for the tone rubric is saved.",
    )
    command_showcase.show(
        _run,
        demo,
        [
            "calibrate",
            "run",
            "tone",
            "--example",
            added["data"]["example_id"],
            "--as",
            HUMAN,
        ],
        1,
        "Running the pinned grade needs a judge, and this run has none.",
        "A local judge matches the pinned grade. No model was called.",
    )
    print("S2 demo passed")


if __name__ == "__main__":
    main()
