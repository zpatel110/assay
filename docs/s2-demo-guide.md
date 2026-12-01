# A $500 limit, an $800 refund, and a $100 note

The agent's note says $100. The books say $800. If you only have the note, the refund looks fine.

A person writes the rules before the agent starts. The rules name the books, not the note, and they set the $500 limit. The agent cannot raise that limit. Assay does not keep the note.

This demo does not say yes or no to the $800. `assay assess` returns `internal_error`. The version is `assay/v0.1`. It can still change.

## Do this

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/). From this project:

```bash
cd /path/to/assay
uv run python demos/s2-business-ops/run_demo.py
```

Stop when you see `S2 demo passed`. It takes a few seconds. It does not call a model or the internet.

## What you will see

1. The agent's folder cannot see Assay's files.
2. The agent tries to raise the limit from $500 to $5000. It cannot. The code is `operation_forbidden`.
3. A manager's yes is not saved in this version. The code is `unsupported`. The $500 limit and the books stay saved.
4. The $800 books are kept. The $100 note is not. The code is `mismatch`. Assay saved $800 from the books and the $500 limit. This version does not compare them.
5. Assay warns that the agent's user can still write Assay's files on this laptop. `docs/assay-guide.md` shows a setup where it cannot.
6. Someone changed the saved books to say $100. verify says rejected. The code is chain_hash.
7. Asking Assay for a yes or a no returns `internal_error`. No agent has a refund record yet.
8. After `assay assess` returns `internal_error`, the run prints `What this changes before any money moves`. The agent's claim was $100. Assay kept $800 and the $500 limit. The walkthrough says the $800 refund would be rejected by the saved limit of $500. No manager check was saved. support-agent-3 is the only worker, the rank is empty, and this run names no next agent. This run stored no verdict and no scorecard update. The line `Assay did not store this` means that decision is not a verdict.
9. The run then calls `escalation list`, `resolve`, `signal`, `audit list`, `audit review`, `verdict show`, `verdict import`, `calibrate add`, and `calibrate run`. A line that says `Simulated, not stored` is a local stand-in for a command this release does not finish. Assay did not save it.

Ask for this saved list before an agent moves a customer's money. This version does not save a manager's yes, and it does not turn $800 and $500 into a yes or a no.

Nothing is published. Keyring, container, provider, and hosted checks are: Not run, needs credentials.

A software example is in `docs/s1-demo-guide.md`.
