from __future__ import annotations

from collections.abc import Mapping
from types import SimpleNamespace

import pytest

from assay.errors import ConfigurationError, ValidationFailed
from assay.pipeline.ephemeral import (
    ephemeral_attempt,
    ephemeral_decision,
    ephemeral_subject,
    ephemeral_task_id,
    refuse_ephemeral_criteria,
    require_ephemeral_subject,
    resolve_template_author,
    writes_scorecard,
)

_REPOSITORY = "/trusted/base"
_BASE_COMMIT = "c" * 40
_TEMPLATE_PATH = "dod/template.yaml"
_GIT_ARGV = [
    "git",
    "-C",
    _REPOSITORY,
    "log",
    "-1",
    "--format=%ae",
    _BASE_COMMIT,
    "--",
    _TEMPLATE_PATH,
]


def _criterion(check: str, *, binding: bool) -> SimpleNamespace:
    return SimpleNamespace(check=check, binding=binding)


def _unsupported(criteria: list[SimpleNamespace]) -> Mapping[str, object]:
    with pytest.raises(ValidationFailed) as caught:
        refuse_ephemeral_criteria(criteria, mode="ephemeral")
    error = caught.value
    assert error.code == "validation_failed"
    return error.detail.context["errors"][0]


def test_persistent_mode_allows_human_check() -> None:
    criteria = [_criterion("human", binding=False)]
    assert refuse_ephemeral_criteria(criteria, mode="persistent") is None


def test_ephemeral_mode_rejects_human_check() -> None:
    detail = _unsupported([_criterion("human", binding=False)])
    assert detail["type"] == "ephemeral_unsupported_criterion"
    assert detail["pointer"] == "/document/dod/criteria/0/check"


def test_ephemeral_mode_rejects_binding_check_on_second_criterion() -> None:
    detail = _unsupported(
        [
            _criterion("deterministic", binding=False),
            _criterion("binding", binding=False),
        ]
    )
    assert detail["type"] == "ephemeral_unsupported_criterion"
    assert detail["pointer"] == "/document/dod/criteria/1/check"


def test_ephemeral_mode_rejects_binding_flag() -> None:
    detail = _unsupported([_criterion("deterministic", binding=True)])
    pointer = detail["pointer"]
    assert detail["type"] == "ephemeral_unsupported_criterion"
    assert isinstance(pointer, str)
    assert pointer.endswith("/binding")


def test_ephemeral_mode_allows_deterministic_without_binding() -> None:
    criteria = [_criterion("deterministic", binding=False)]
    assert refuse_ephemeral_criteria(criteria, mode="ephemeral") is None


def test_ephemeral_task_id_formats_pull_request() -> None:
    assert ephemeral_task_id("acme", "widgets", 12) == "acme/widgets#12"


@pytest.mark.parametrize(
    ("owner", "repo", "number"),
    [
        pytest.param("acme", "widgets", 0, id="zero"),
        pytest.param("acme", "widgets", -1, id="negative"),
        pytest.param("", "widgets", 12, id="empty-owner"),
        pytest.param("acme", "", 12, id="empty-repo"),
        pytest.param("ac/me", "widgets", 12, id="slash-owner"),
        pytest.param("acme", "wid/gets", 12, id="slash-repo"),
    ],
)
def test_ephemeral_task_id_rejects_invalid_parts(
    owner: str,
    repo: str,
    number: int,
) -> None:
    with pytest.raises(ValueError):
        ephemeral_task_id(owner, repo, number)


def _capture_run(
    *,
    returncode: int,
    stdout: bytes,
    boom: BaseException | None,
) -> tuple[object, list[object]]:
    calls: list[object] = []

    def run(command: object) -> SimpleNamespace:
        calls.append(command)
        if boom is not None:
            raise boom
        return SimpleNamespace(returncode=returncode, stdout=stdout)

    return run, calls


def _assert_git_call(calls: list[object]) -> None:
    assert calls == [_GIT_ARGV]
    assert isinstance(calls[0], list)


def test_resolve_template_author_reads_email_from_base_commit() -> None:
    run, calls = _capture_run(
        returncode=0,
        stdout=b"dev@example.com\n",
        boom=None,
    )
    author = resolve_template_author(
        _REPOSITORY,
        _BASE_COMMIT,
        _TEMPLATE_PATH,
        run=run,
    )
    _assert_git_call(calls)
    assert author == "dev@example.com"


@pytest.mark.parametrize(
    ("stdout", "returncode", "boom", "reason"),
    [
        pytest.param(b"dev@example.com\n\n", 0, None, "empty", id="extra-lf"),
        pytest.param(
            b"dev@example.com\n",
            1,
            None,
            "command_failure",
            id="returncode",
        ),
        pytest.param(b"", 0, None, "empty", id="empty-stdout"),
        pytest.param(
            b"dev@example.com\n",
            0,
            OSError("git missing"),
            "command_failure",
            id="oserror",
        ),
    ],
)
def test_resolve_template_author_refuses_without_fallback(
    stdout: bytes,
    returncode: int,
    boom: BaseException | None,
    reason: str,
) -> None:
    run, calls = _capture_run(returncode=returncode, stdout=stdout, boom=boom)
    with pytest.raises(ConfigurationError) as caught:
        resolve_template_author(
            _REPOSITORY,
            _BASE_COMMIT,
            _TEMPLATE_PATH,
            run=run,
        )
    _assert_git_call(calls)
    error = caught.value
    assert error.code == "template_author_unavailable"
    assert error.detail.context["reason"] == reason


@pytest.mark.parametrize(
    ("mode", "writes"),
    [
        ("ephemeral", False),
        ("persistent", True),
    ],
)
def test_writes_scorecard(mode: str, writes: bool) -> None:
    assert writes_scorecard(mode) is writes


def test_ephemeral_attempt_is_one() -> None:
    assert ephemeral_attempt() == 1


@pytest.mark.parametrize("decision", ["accepted", "rejected"])
def test_ephemeral_decision_returns_terminal_decision(decision: str) -> None:
    assert ephemeral_decision(decision) == decision


def test_ephemeral_decision_rejects_escalated() -> None:
    with pytest.raises(ValueError):
        ephemeral_decision("escalated")


def test_ephemeral_subject_carries_repository_and_template_ref() -> None:
    repository = "acme/widgets"
    template_path = ".assay/dod.yaml"
    template_commit = "a" * 40
    subject = ephemeral_subject(repository, template_path, template_commit)
    assert subject.repository == repository
    assert subject.template_ref.path == template_path
    assert subject.template_ref.commit == template_commit


def test_require_ephemeral_subject_returns_repository_and_template_ref() -> None:
    repository = "acme/widgets"
    template_path = ".assay/dod.yaml"
    template_commit = "a" * 40
    subject = require_ephemeral_subject(repository, template_path, template_commit)
    assert subject.repository == "acme/widgets"
    assert subject.template_ref.path == ".assay/dod.yaml"
    assert subject.template_ref.commit == "a" * 40


@pytest.mark.parametrize(
    ("repository", "template_path", "template_commit"),
    [
        pytest.param(None, ".assay/dod.yaml", "a" * 40, id="repository-none"),
        pytest.param("", ".assay/dod.yaml", "a" * 40, id="repository-empty"),
        pytest.param("acme/widgets", None, "a" * 40, id="template-path-none"),
        pytest.param("acme/widgets", "", "a" * 40, id="template-path-empty"),
        pytest.param(
            "acme/widgets", ".assay/dod.yaml", None, id="template-commit-none"
        ),
        pytest.param("acme/widgets", ".assay/dod.yaml", "", id="template-commit-empty"),
    ],
)
def test_require_ephemeral_subject_rejects_missing_inputs(
    repository: str | None,
    template_path: str | None,
    template_commit: str | None,
) -> None:
    with pytest.raises(ConfigurationError) as caught:
        require_ephemeral_subject(repository, template_path, template_commit)
    assert caught.value.code == "configuration_error"
