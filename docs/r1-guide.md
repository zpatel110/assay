# Assay R1 guide

This guide is for the `assay/v0.1` library and the `assay` command. The contract is unstable. Nothing in this guide publishes a package or contacts a hosted repository.

## Install

Assay needs Python 3.11 or newer. Development uses uv. This tree is not published. Install from a local build only when the owner asks for that. A clean install from a public index is an owner step.

## Config

`assay init` writes `.assay/config.yaml` and the workspace store. `workspace.mode` is `persistent` or `ephemeral`. `workspace.trust_tier` is `co-located` or `separated`. `identity.require_signature` may name only `task.register`, `task.cancel`, `resolve`, and `audit.review`.

## Trust tiers

A co-located workspace shares the store, keys, and config with the worker. That is a trust limit: the worker can read what the host can read.

A separated workspace records tier `separated` and does not create a sandbox. Start the worker process without `.assay` or the protected categories visible. Assay checks permissions and continues; it does not hide the directory for you.

Use a required-workflow ruleset so pull-request code cannot change the evidence workflow.

A required-workflow ruleset may require a paid hosting plan.

The fallback is a workflow_run workflow triggered from a protected branch.

The live hosted check is: Not run, needs credentials.

## CLI and library

The library entry is `Assessor`. The command and the library call the same operations. These are the shipped commands:

- `assay init`
- `assay task register`
- `assay task cancel`
- `assay outcome submit`
- `assay assess`
- `assay verdict show`
- `assay verdict import`
- `assay resolve`
- `assay escalation list`
- `assay signal`
- `assay audit list`
- `assay audit review`
- `assay followup ack`
- `assay scorecard rank`
- `assay scorecard show`
- `assay rank`
- `assay report checker`
- `assay report layer-mix`
- `assay calibrate add`
- `assay calibrate run`
- `assay export`
- `assay verify`
- `assay backup`
- `assay key rotate`
- `assay rebuild`
- `assay schema export`

`assay export` accepts `--since-seq`. `assay verify` accepts `--against` and `--trusted-keys`.

## Packs

Built-in packs are data, loaded by `packs/<domain>/<name>@<version>`. The shipped domains are software (`delivery` and `discovery`), business-ops (`billing-dispute`), and applied-science (`churn-experiment`). Product code does not branch on those names.

## Audit

`assay export` writes a bundle from the workspace. `assay verify` checks a bundle without using the workspace store. `assay backup` copies the store to a destination inside the workspace. A destination outside the workspace is rejected.

## Troubleshooting

A worker actor on `assay resolve` or `assay audit review` is refused. Those two commands are human-only.

`assay signal` with kind `committed` or `not_executed` returns an internal error. This release does not ship a readback executor, so those calls append no leak event.

Keyring, container, provider, and hosted checks are: Not run, needs credentials.

## S1

Software delivery uses the software pack and the protected CI recipe in `docs/r1-s1-ci-recipe.md`. The hosted run is: Not run, needs credentials.

## S2

Business operations use the business-ops pack. The reference host starts the worker in a directory with no `.assay` entry, submits with the worker identity, and keeps human, binding, and readback documents unregistered. A static `policy_limit` is stored on the definition of done.

## S3

Applied science uses the applied-science pack. A non-gating KPI miss stays informational. Learning criteria that pass accept the discovery. One follow-up is returned to the caller, who supplies the acknowledgement task id. No new command is added for that walkthrough.
