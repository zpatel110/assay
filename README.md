# Assay

Reliable acceptance for agent work.

<img src="docs/images/assay-logo.jpg" alt="Assay" width="280">

Assay is an acceptance service for work delegated to AI agents. The contract is `assay/v0.1` and it is unstable. This tree is not published. Run it from the checkout with Python 3.11 or newer and uv. No model key, GitHub token, or package index.

Assay is the acceptance check beside an agent harness. The harness starts the agent and collects the file. A person locks the bar before the work. The harness submits that file under a worker id. Assay keeps the file the bar named. A different file is not fetched. Assay does not start the agent, and it does not call the model.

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

In this release, `assay assess` returns `internal_error` because a submit stores no pass or fail. When `assay verify` says accepted, the saved list checked. It does not mean the work passed.

The [guide](docs/assay-guide.md) is the way in:

- [Show it](docs/assay-guide.md#show-it) runs the acceptance check.
- [Use it with agents](docs/assay-guide.md#use-it-with-agents) wires a harness you already run.
- [Verify the release](docs/assay-guide.md#verify-the-release) checks this checkout.

Local walkthroughs: [software delivery](docs/s1-demo-guide.md), [a customer refund](docs/s2-demo-guide.md), and [an experiment](docs/s3-demo-guide.md).
