"""Public deterministic-check runner protocol (LLD-01 §6.1)."""

from typing import Literal, Protocol

from assay.contract.assertions import (
    AssertionTypeEnv,
    CelActivation,
    CelCompatibility,
    CheckResult,
    PortableCelArtifact,
    PortableCelArtifactEnvelope,
    TaskId,
)


class CheckRunner(Protocol):
    """Compile and execute the runner-neutral portable CEL artifact."""

    @property
    def name(self) -> str: ...

    @property
    def version(self) -> str: ...

    @property
    def artifact_versions(
        self,
    ) -> tuple[Literal["assay/cel-artifact-v1"], ...]: ...

    def compile(
        self, source: str, environment: AssertionTypeEnv
    ) -> PortableCelArtifact: ...

    def check_compatibility(
        self,
        artifact: PortableCelArtifactEnvelope,
        *,
        task_id: TaskId,
        dod_version: int,
    ) -> CelCompatibility: ...

    def execute(
        self,
        artifact: PortableCelArtifactEnvelope,
        activation: CelActivation,
        *,
        task_id: TaskId,
        dod_version: int,
    ) -> CheckResult: ...


__all__ = ["CheckRunner"]
