# A target of 5, an official result of 2, and a note that says 8

The agent's note says the lift was 8. The official result says 2. The target is 5. If you only have the note, the experiment looks like a hit.

A person writes the rules before the agent starts. The rules name the official result, not the note. They also say that missing 5 is recorded, and that miss does not by itself decide the experiment. The agent cannot change that.

This demo does not say the experiment passed. `assay assess` returns `internal_error`. A next experiment attached to the result is not saved. The version is `assay/v0.1`. It can still change.

## Do this

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/). From this project:

```bash
cd /path/to/assay
uv run python demos/s3-applied-science/run_demo.py
```

Stop when you see `S3 demo passed`. It takes a few seconds. It does not call a model or the internet.

## What you will see

1. The agent's folder cannot see Assay's files.
2. The target stays 5. Missing it is recorded, and that rule does not decide the experiment. Experiment rules: 2 checked by code. 1 of them is recorded and does not decide.
3. The agent tries to make a miss decide the experiment. It cannot. The code is `operation_forbidden`.
4. The agent tries to save the next experiment on this result. It is not saved. The code is `unsupported`.
5. The official result, 2, is kept. The note, 8, is not. The code is `mismatch`. Assay saved the official lift 2 and the target 5. This version does not compare them.
6. Assay warns that the agent's user can still write Assay's files on this laptop.
7. Someone changed the saved result to say 8. verify says rejected. The code is chain_hash.
8. Asking Assay for a yes or a no returns `internal_error`. No agent has a discovery score yet.
9. After `assay assess` returns `internal_error`, the run prints `What this changes for the next experiment`. The agent's claim was a lift of 8. Assay kept 2 against a target of 5. The walkthrough says the result-recorded check would pass, the experiment would be accepted even though it missed the target of 5, and the miss would not decide. The miss would not change a score, because a score counts gating pass and fail only and this target does not gate. No verdict was stored, this run updated no score, and the next experiment was not saved. The line `Assay did not store this` means that decision is not a verdict.
10. The run then calls `followup ack`, `outcome submit --assess`, and `report checker`. A line that says `Simulated, not stored` is a local stand-in for a command this release does not finish. Assay did not save it.

Ask for this saved list before you treat an agent's experiment as a hit. This version records the miss and the official file. It does not turn 2 and 5 into a yes or a no, and it does not save the next experiment.

Nothing is published. Keyring, container, provider, and hosted checks are: Not run, needs credentials.

A refund example is in `docs/s2-demo-guide.md`.
