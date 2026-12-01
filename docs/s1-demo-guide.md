# Software delivery demo

An agent can say the tests passed. Saying it does not make it the test report.

A person writes the rules before the agents start. The agents cannot change those rules. Assay keeps only the file the rules name. The first failing test stays saved after the code is fixed. Someone else can check that list later.

This demo does not say the `greet` change passed or failed. `assay assess` returns `internal_error`. The version is `assay/v0.1`. It can still change.

## Run it

You need Python 3.11 or newer and uv.

```bash
cd /path/to/assay
uv run python demos/s1-software-delivery/run_demo.py
```

Each run deletes `/tmp/assay-s1-demo` and starts over. To keep an earlier run, pass another folder outside this project as the first argument.

Done looks like `S1 demo passed` and exit code 0. The agents are Python steps in `run_demo.py`. They do not call a model or the internet. If something important is wrong, the script prints it and exits 1.

## What you will see

The task files are in `demos/s1-software-delivery/tasks/`. Each task names one file and one rule:

| Task | Who | File | Rule |
| --- | --- | --- | --- |
| spec | planner | `evidence/spec.json` | `spec.ready == true` |
| implement | coder | `evidence/implementation.json` | `change.symbol == "greet"` |
| test | tester | `evidence/tests.json` | `test_report.failed == 0 && test_report.passed > 0` |
| scan | scanner | `evidence/scan.json` | `scan.findings == 0` |
| review | reviewer | `evidence/review.json` | `review.approved == true` |

Look for six things:

1. A person saves the rules. The planner cannot. The code is `operation_forbidden`.
2. The first test report has 1 failure. After the fix, the next report has 0 failures. Both stay saved. The coder then offers a different file that says the tests passed. Assay does not keep that file. The code is `mismatch`.
3. The saved list checks out. `decision=accepted` means the list was not changed. It does not mean the code change was accepted. `assay assess` returns `internal_error` because no pass or fail was saved.
4. A person raises the test bar to two passing tests. That is version 2. The reports already sent stay tied to version 1.
5. Someone edits the saved list so the first test shows 0 failures. `assay verify` says `decision=rejected`. The code is `chain_hash`.
6. No agent is ranked, because no pass or fail was saved. The tester cannot open the scorecards.
7. After `assay assess` returns `internal_error`, the run prints `What this changes for the next code change`. The agent's claim was that the tests passed. Assay kept failed 1 and then failed 0. The walkthrough says test-1 would be rejected, test-2 would be accepted, and saving test-2 would leave the test-1 report unchanged. No verdict was stored for either. The saved tasks record no merge. The next assignment would show both, and this run ranked nobody. The line `Assay did not store this` means that decision is not a verdict.
8. The run then calls the other commands for a code change: `schema export`, `report checker`, `rebuild`, `backup`, `key rotate`, `rank`, and `task cancel`. A line that says `Simulated, not stored` is a local stand-in for a command this release does not finish. Assay did not save it.

## On a code host

`docs/assay-s1-ci-recipe.md` is the same idea on a code host. A pull request cannot change the file Assay reads.

A required-workflow ruleset may require a paid hosting plan.

The fallback is a workflow_run workflow triggered from a protected branch.

Hosted, keyring, container, and provider checks: Not run, needs credentials.

## One limit

In this demo the agents and Assay share one folder, so the agents can open `.assay`. `docs/assay-guide.md` shows a setup where they cannot, and it lists the commands.
