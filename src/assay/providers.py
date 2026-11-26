"""Judge provider adapters over an injected transport (LLD-07)."""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol, TypeGuard, cast
from urllib.parse import urlsplit

from pydantic import ValidationError

from assay.contract.primitives import JsonValue
from assay.judges import (
    ClauseGrade,
    JudgeRequest,
    JudgeResult,
    JudgeUsage,
)

ANTHROPIC_MESSAGES_URL: Final = "https://api.anthropic.com/v1/messages"
_LOOPBACK_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1"})
_MIN_GRADE: Final = 0
_MAX_GRADE: Final = 4


class ProviderFault(Exception):
    """A provider call failed; the message never carries the response body."""

    def __init__(self, code: str, *, retryable: bool) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable


@dataclass(frozen=True)
class ProviderCapabilities:
    json_schema: bool
    temperature: bool
    extended_thinking: bool
    reasoning_effort: str | None
    accepted_extra_keys: frozenset[str]


class Transport(Protocol):
    def post(self, url: str, body: dict[str, object]) -> Mapping[str, object]: ...


class ScriptedTransport:
    """Return queued responses in order and record every post."""

    def __init__(self, responses: Sequence[Mapping[str, object]]) -> None:
        self._responses = list(responses)
        self.posts: list[tuple[str, dict[str, object]]] = []

    def post(self, url: str, body: dict[str, object]) -> Mapping[str, object]:
        self.posts.append((url, body))
        return self._responses.pop(0)


def _configuration_error() -> ProviderFault:
    return ProviderFault("configuration_error", retryable=False)


def _malformed() -> ProviderFault:
    return ProviderFault("judge_malformed", retryable=True)


def _out_of_scale() -> ProviderFault:
    return ProviderFault("judge_out_of_scale", retryable=True)


def _check_base_url(base_url: str) -> None:
    if not base_url:
        raise _configuration_error()
    try:
        parts = urlsplit(base_url)
        hostname = parts.hostname
    except ValueError:
        raise _configuration_error() from None
    if parts.scheme not in ("https", "http"):
        raise _configuration_error()
    if not hostname:
        raise _configuration_error()
    if "@" in parts.netloc:
        raise _configuration_error()
    if parts.scheme == "http" and hostname not in _LOOPBACK_HOSTS:
        raise _configuration_error()


def _is_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_usage(value: object) -> JudgeUsage:
    if not isinstance(value, dict):
        raise _malformed()
    input_tokens: object = value.get("input_tokens")
    output_tokens: object = value.get("output_tokens")
    if not _is_int(input_tokens) or input_tokens < 0:
        raise _malformed()
    if not _is_int(output_tokens) or output_tokens < 0:
        raise _malformed()
    return JudgeUsage(input_tokens=input_tokens, output_tokens=output_tokens)


def _parse_clauses(
    value: object, expected_ids: Sequence[str]
) -> tuple[ClauseGrade, ...]:
    if not isinstance(value, list):
        raise _malformed()
    entries: list[dict[str, object]] = []
    for entry in value:
        if not isinstance(entry, dict) or not isinstance(entry.get("clause_id"), str):
            raise _malformed()
        entries.append(entry)
    received_ids = [entry["clause_id"] for entry in entries]
    if len(received_ids) != len(set(received_ids)):
        raise _malformed()
    if set(received_ids) != set(expected_ids):
        raise _malformed()
    by_id = {entry["clause_id"]: entry for entry in entries}
    grades: list[ClauseGrade] = []
    for clause_id in expected_ids:
        entry = by_id[clause_id]
        grade = entry.get("grade")
        if not _is_int(grade):
            raise _malformed()
        if not _MIN_GRADE <= grade <= _MAX_GRADE:
            raise _out_of_scale()
        rationale = entry.get("rationale")
        if not isinstance(rationale, str):
            raise _malformed()
        try:
            grades.append(
                ClauseGrade(clause_id=clause_id, grade=grade, rationale=rationale)
            )
        except ValidationError:
            raise _malformed() from None
    return tuple(grades)


class _Adapter:
    _provider: str

    def __init__(
        self,
        model: str,
        transport: Transport,
        capabilities: ProviderCapabilities,
        extras: Mapping[str, object] | None = None,
    ) -> None:
        self._model = model
        self._transport = transport
        self._capabilities = capabilities
        self._extras = dict(extras) if extras else {}

    @property
    def name(self) -> str:
        return self._provider

    def _url(self) -> str:
        raise NotImplementedError

    def _output(self) -> str:
        return "tool"

    def _parameters(self, request: JudgeRequest) -> dict[str, object]:
        capabilities = self._capabilities
        parameters: dict[str, object] = {
            "model": self._model,
            "max_output_tokens": request.limits.max_output_tokens,
            "timeout_seconds": request.limits.timeout_seconds,
            "output": self._output(),
        }
        effort = capabilities.reasoning_effort
        if capabilities.extended_thinking:
            parameters["temperature"] = 1
        elif effort is not None and effort != "none":
            pass
        elif capabilities.temperature:
            parameters["temperature"] = 0
        if effort is not None:
            parameters["reasoning_effort"] = effort
        if not set(self._extras) <= capabilities.accepted_extra_keys:
            raise _configuration_error()
        parameters.update(self._extras)
        return parameters

    def judge(self, request: JudgeRequest) -> JudgeResult:
        url = self._url()
        parameters = self._parameters(request)
        response = self._transport.post(url, parameters)
        text = response.get("text")
        if not isinstance(text, str):
            raise _malformed()
        try:
            document = json.loads(text)
        except ValueError:
            raise _malformed() from None
        if not isinstance(document, dict):
            raise _malformed()
        injection_suspected = document.get("injection_suspected")
        if not isinstance(injection_suspected, bool):
            raise _malformed()
        usage = _parse_usage(document.get("usage"))
        clauses = _parse_clauses(
            document.get("clauses"), [clause.id for clause in request.clauses]
        )
        try:
            return JudgeResult(
                clauses=clauses,
                injection_suspected=injection_suspected,
                model_id=self._model,
                provider=self._provider,
                request_parameters=cast(Mapping[str, JsonValue], parameters),
                usage=usage,
            )
        except ValidationError:
            raise _malformed() from None


class AnthropicAdapter(_Adapter):
    _provider = "anthropic"

    def _url(self) -> str:
        return ANTHROPIC_MESSAGES_URL


class OpenAICompatibleAdapter(_Adapter):
    _provider = "openai-compatible"

    def __init__(
        self,
        model: str,
        base_url: str,
        transport: Transport,
        capabilities: ProviderCapabilities,
        extras: Mapping[str, object] | None = None,
    ) -> None:
        super().__init__(model, transport, capabilities, extras)
        self._base_url = base_url

    def _url(self) -> str:
        _check_base_url(self._base_url)
        return self._base_url

    def _output(self) -> str:
        return "json_schema" if self._capabilities.json_schema else "tool"


__all__ = [
    "ANTHROPIC_MESSAGES_URL",
    "AnthropicAdapter",
    "OpenAICompatibleAdapter",
    "ProviderCapabilities",
    "ProviderFault",
    "ScriptedTransport",
    "Transport",
]
