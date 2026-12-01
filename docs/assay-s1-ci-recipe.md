# S1 protected CI recipe

This is the R1 recipe for a dedicated test repository. It does not create a repository, change a branch protection setting, or publish a package.

Use a required-workflow ruleset so pull-request code cannot change the evidence workflow.

A required-workflow ruleset may require a paid hosting plan.

The fallback is a workflow_run workflow triggered from a protected branch.

The live check against a hosted repository is: Not run, needs credentials.

The protected workflow, on a branch the pull request cannot edit, runs the local evidence command and uploads the verdict artifact. A report produced by the pull request's own workflow stays worker-grade and does not satisfy a computed criterion. Import of that verdict into a persistent host is a later owner step. This recipe does not perform that import.
