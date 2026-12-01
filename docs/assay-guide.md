# Assay guide

This guide is for the `assay/v0.1` library and the `assay` command. The contract is unstable. Nothing in this guide publishes a package or contacts a hosted repository.

Pick a path:

- See the acceptance check: [Show it](#show-it). You need Python 3.11 or newer and uv. You do not need a model key, a GitHub token, or a package index.
- Wire an agent harness: [Use it with agents](#use-it-with-agents).
- Check this checkout before you treat it as the release: [Verify the release](#verify-the-release).

## Install

Assay needs Python 3.11 or newer. Development uses uv. This tree is not published. Run it from the checkout:

```bash
cd /path/to/assay
uv run assay --version
```

A clean install from a public index is an owner step. Do not upload a build from this guide.

## Verify the release

Run these from the checkout. Pass means the local tag is `v0.1.0`, ruff and mypy report no issues, and pytest reports only passed tests.

```bash
cd /path/to/assay
git describe --exact-match --tags
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest -m "not live" -q
```

`git describe --exact-match --tags` prints `v0.1.0` only when HEAD is that tag. The pytest command skips tests marked live. Credentialed provider, keyring, container, and hosted checks stay: Not run, needs credentials. The Gates 0–1 benchmark names a 2-vCPU Linux runner. A macOS run does not claim that p95.

## Show it

The demo creates a workspace outside the checkout, so the example store is not committed with the project. Replace `/path/to/assay` with the checkout.

```bash
mkdir -p /tmp/assay-demo
cd /tmp/assay-demo
uv run --project /path/to/assay assay init \
  --mode persistent --tier co-located \
  --as human:owner@example.com --json
```

Pass is one JSON object with `"schema":"assay/v0.1"`, `"operation":"init"`, `"status":"ok"`, `"mode":"persistent"`, and `"trust_tier":"co-located"`. Open `.assay/task.yaml`. It extends `packs/software/delivery@1`. The criterion is `result.completed == true` on evidence named `result`.

Register that definition as a human. A worker is refused.

```bash
uv run --project /path/to/assay assay task register .assay/task.yaml \
  --task-id demo-1 --as human:owner@example.com --json
uv run --project /path/to/assay assay task register .assay/task.yaml \
  --task-id demo-2 --as worker:demo-agent --json
```

The first command returns `"status":"ok"`, task id `demo-1`, and an author whose kind is `human`. The second returns `"status":"error"`, code `operation_forbidden`, and exits 2. No second task is stored.

Write the evidence file, then submit it as the worker.

```bash
mkdir -p reports
printf '%s\n' '{"completed": true}' > reports/result.json
cat > outcome.yaml << 'EOF'
task_id: demo-1
outcome_id: outcome-1
worker:
  agent_id: demo-agent
evidence:
  - name: result
    media_type: application/json
    ref: reports/result.json
EOF
uv run --project /path/to/assay assay outcome submit outcome.yaml \
  --as worker:demo-agent --json
```

Pass is `"operation":"outcome.submit"`, `"status":"ok"`, evidence `fetch_state` `resolved`, a `sha256`, and `"verdict":null`. Assay stored the file hash. It did not grade `result.completed`.

Export the saved list and verify the bundle. The bundle path has to stay inside the workspace.

```bash
uv run --project /path/to/assay assay export .assay/audit.tar \
  --as human:owner@example.com --json
uv run --project /path/to/assay assay verify .assay/audit.tar \
  --as human:owner@example.com --json
```

Export pass is `"status":"ok"` and a `head` hash. Verify pass is `"status":"decision"`, `"valid":true`, and `"decision":"accepted"`. That decision means the bundle's chain checked. It does not mean the work was accepted. The outcome still has no verdict.

While you scroll the output, three facts are enough:

- A human registered the definition of done. The worker could not.
- The worker's file is hashed into the saved list. This command does not judge it.
- Someone else can check that log with `assay verify` without opening the database.

`assay assess` does not create that verdict. With no stored record verdict it returns `internal_error` and exits 1. Say that before you run it, so the error is part of the release limit and not a surprise. Keyring, container, provider, and hosted checks are: Not run, needs credentials.

To see what that is worth for an agent you already run, use the three local stories. Each one keeps the agent's claim and the file Assay actually saved, then prints a walkthrough of the decision, the person's part, and the next assignment. The walkthrough says Assay did not store it. Run them from the checkout. `/tmp/assay-demo` is only the short example above.

```bash
cd /path/to/assay
uv run python demos/s1-software-delivery/run_demo.py
uv run python demos/s2-business-ops/run_demo.py
uv run python demos/s3-applied-science/run_demo.py
```

Done looks like `S1 demo passed`, `S2 demo passed`, or `S3 demo passed`. The guides are `docs/s1-demo-guide.md`, `docs/s2-demo-guide.md`, and `docs/s3-demo-guide.md`. To change a story, edit the task file under `demos/` and run it again.

## Use it with agents

Assay is the acceptance check beside an agent harness. The harness starts the agent and collects the file. Assay does not start the agent, and it does not call the model. A person locks the bar before the work. The harness, or the agent, then calls `assay` from the workspace and submits the file under a worker id. Assay keeps the file the bar named.

```mermaid
sequenceDiagram
  participant Person
  participant Harness as Agent harness
  participant Agent
  participant Assay
  Person->>Assay: init, then task register as human
  Note over Assay: The bar is saved. A worker who registers it is refused.
  Harness->>Agent: Start the task
  Agent->>Harness: A claim and a file
  Harness->>Assay: outcome submit as the worker
  Note over Assay: The declared file is hashed. A different file is not fetched. No verdict is stored.
  Person->>Assay: export, then verify
  Note over Assay: decision accepted means the saved list checked. It does not mean the work passed.
  Harness->>Assay: scorecard rank
  Note over Assay: The rank stays empty until a verdict is stored. The harness still chooses the next assignment.
```

A person writes the rules. The agent sends a file. Give them different ids.

1. The person runs `assay init`, then `assay task register`, with `--as human:owner@example.com`. Those commands are in Show it. A worker who runs either command gets `operation_forbidden` and exit 2.
2. The agent writes a file, then runs `assay outcome submit` with `--as worker:<agent-id>`. Put that same id in the outcome file as `worker.agent_id`. You can set `ASSAY_ACTOR` to `worker:<agent-id>` instead. If both are set, `--as` wins.
3. Pass is `"status":"ok"` and `"verdict":null`. The file is saved. The work is not graded. `--assess` does not grade it.
4. When the agents are done, the person runs `assay export` and `assay verify`. `"decision":"accepted"` means the saved list checked. It does not mean the work passed. `assay assess` returns `internal_error` because a submit stores no pass or fail.

The outcome `name` has to be the evidence name on the task. For the starter task, that name is `result`.

If the task sets `source` to `file:<path>`, the outcome `ref` has to be that path. Another path is saved as `mismatch` and `not_fetched`, with no hash. The starter task does not name a path, so the file in `ref` is the one that is fetched. To stop an agent using its own file, name the path in the task. `docs/s1-demo-guide.md` and `docs/s2-demo-guide.md` both do that.

A new try needs a new `outcome_id`. The first file stays in the list. The same id and the same submission return the stored outcome. A different submission with that id returns `idempotency_conflict`.

Agents can do their work at the same time. Give each one its own worker id, then submit one file after another. Each saved row names the agent that sent it.

Run `assay` from the workspace. The current directory is the workspace.

- Co-located: the agent starts in that directory and can read `.assay`. Use this only when you trust the agent with the store.
- Separated: start the agent in a folder with no `.assay`. The program around the agent still runs `assay` from the workspace and passes `--as worker:<agent-id>`. Assay does not hide the folder. This release has no sandbox.

Do not put the file contents in the outcome. Point `ref` at a file. Inline evidence is refused.

`assay task cancel` is refused for a worker. `assay resolve` and `assay audit review` are human-only.

## Config

`assay init` writes `.assay/config.yaml` and the workspace store. `workspace.mode` is `persistent` or `ephemeral`. `workspace.trust_tier` is `co-located` or `separated`. `identity.require_signature` may name only `task.register`, `task.cancel`, `resolve`, and `audit.review`.

## Trust tiers

A co-located workspace shares the store, keys, and config with the worker. That is a trust limit: the worker can read what the host can read.

A separated workspace records tier `separated` and does not create a sandbox. Start the worker process without `.assay` visible, and without the store, the active private key, the config, the allowed signers, or the trusted root. Assay checks permissions and continues; it does not hide the directory for you.

On a code host, keep the evidence workflow on a branch the pull request cannot edit.

Use a required-workflow ruleset so pull-request code cannot change the evidence workflow.

A required-workflow ruleset may require a paid hosting plan.

The fallback is a workflow_run workflow triggered from a protected branch.

The live hosted check is: Not run, needs credentials.

## CLI and library

The library entry is `Assessor`. Open it with the workspace path and an actor string, `human:owner@example.com` or `worker:<agent-id>`. The command and the library call the same operations.

A harness starts with `assay init`, `assay task register`, `assay outcome submit`, `assay export`, and `assay verify`. What `assay assess` returns in this release is in Troubleshooting.

`assay scorecard rank` ranks agents for a task type and a work type, with an actor and the JSON envelope. `assay rank` prints that ranking without `--as`. Both stay empty until a verdict is stored.

Set the bar, as a human:

- `assay init`
- `assay task register`
- `assay task cancel`

Send the work, as the worker:

- `assay outcome submit`

Read a verdict, a sign-off, or a later signal. Submit does not write the verdict.

- `assay assess`
- `assay verdict show`
- `assay verdict import`
- `assay resolve`
- `assay escalation list`
- `assay signal`
- `assay audit list`
- `assay audit review`
- `assay followup ack`

Rank and reports:

- `assay scorecard rank`
- `assay scorecard show`
- `assay rank`
- `assay report checker`
- `assay report layer-mix`
- `assay calibrate add`
- `assay calibrate run`

The saved list:

- `assay export`
- `assay verify`
- `assay backup`
- `assay key rotate`
- `assay rebuild`
- `assay schema export`

`assay export` accepts `--since-seq`. `assay verify` accepts `--against` and `--trusted-keys`.

## Exit codes

| Exit | When |
| --- | --- |
| 0 | The command finished. For `assay verify`, the bundle's chain checked. |
| 1 | `internal_error`. `assay assess` uses this exit when no verdict is stored. |
| 2 | The request was refused. `validation_failed`, `operation_forbidden`, and `not_found` use this exit. |
| 10 | The decision is rejected. `assay verify` uses this exit when the bundle fails its check. |
| 20 | The decision is escalated. |

## Packs

Built-in packs are data, loaded by `packs/<domain>/<name>@<version>`. The shipped domains are software (`delivery` and `discovery`), business-ops (`billing-dispute`), and applied-science (`churn-experiment`). Product code does not branch on those names.

## Audit

`assay export` writes a bundle from the workspace. `assay verify` checks a bundle without using the workspace store. `assay backup` copies the store to a destination inside the workspace. A destination outside the workspace is rejected.

## Troubleshooting

A worker actor on `assay resolve` or `assay audit review` is refused. Those two commands are human-only. A worker on `assay task register` is also refused.

`assay assess` reads one stored record verdict. `assay outcome submit` does not write one, even when the evidence file matches the criterion. With no stored record verdict, `assay assess` returns `internal_error` and exits 1.

`assay signal` with kind `committed` or `not_executed` returns an internal error. This release does not ship a readback executor, so those calls append no leak event.

Keyring, container, provider, and hosted checks are: Not run, needs credentials.

## S1 software delivery

Software delivery uses the software pack and the protected CI recipe in `docs/assay-s1-ci-recipe.md`. A local pipeline you can run is `docs/s1-demo-guide.md`. The run keeps both test reports, refuses the coder's other file, and prints a walkthrough in which the first report would be rejected and the second accepted. Saving the second report would leave the first unchanged. It does not store that verdict. The hosted run is: Not run, needs credentials.

## S2 customer refund

Business operations use the business-ops pack. A local refund you can run is `docs/s2-demo-guide.md`. The reference host starts the worker in a directory with no `.assay` entry, submits with the worker identity, and keeps human, binding, and readback documents unregistered. A static `policy_limit` is stored on the definition of done. The run keeps the $800 books, drops the $100 note, and prints a walkthrough in which the refund would be rejected by the saved $500 limit. No manager check was saved. It does not store that verdict, a sign-off, or a scorecard update, and it names no next agent.

## S3 experiment

Applied science uses the applied-science pack. A non-gating KPI miss stays informational. Learning criteria that pass accept the discovery. One follow-up is returned to the caller, who supplies the acknowledgement task id. No new command is added for that walkthrough. A local experiment you can run is `docs/s3-demo-guide.md`. That run stores the target and the official file. It prints a walkthrough in which the experiment would be accepted even though it missed the target of 5, and the miss would not decide or change a score. It does not store that acceptance, it updates no score, and it does not save a follow-up.
