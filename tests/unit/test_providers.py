"""Mocked provider-adapter tests. No network and no live credentials.

``ScriptedTransport(responses)`` returns each queued response dict from
``post(url, body)`` and appends ``(url, body)`` to ``posts``. ``body`` is the
sent ``request_parameters`` object.

Each response dict is ``{"text": <str>}``. Adapters parse ``text`` as JSON.
A valid document is::

    {"clauses": [{"clause_id": "c01", "grade": 3, "rationale": "meets"}],
     "injection_suspected": false,
     "usage": {"input_tokens": 4, "output_tokens": 5}}
"""

import json

import pytest

from assay.judges import (
    PROMPT_TEMPLATE_HASH,
    ClauseGrade,
    EvidenceBlock,
    JudgeClause,
    JudgeLimits,
    JudgeRequest,
    JudgeResult,
    JudgeUsage,
)
from assay.providers import (
    AnthropicAdapter,
    OpenAICompatibleAdapter,
    ProviderCapabilities,
    ProviderFault,
    ScriptedTransport,
)

_ANTHROPIC_MODEL = "claude-test"
_OPENAI_MODEL = "gpt-test"
_OPENAI_BASE_URL = "https://api.example.com/v1"
_ADAPTERS = ["anthropic", "openai"]


def _request() -> JudgeRequest:
    return JudgeRequest(
        request_id="01ARZ3NDEKTSV4RRFFQ69G5FAV",
        criterion_id="quality",
        clauses=(JudgeClause(id="c01", text="The change is correct."),),
        scale="0-4",
        evidence=(
            EvidenceBlock(
                name="result",
                media_type="text/plain",
                sha256="a" * 64,
                content="untrusted",
            ),
        ),
        variant_index=0,
        limits=JudgeLimits(max_output_tokens=288, timeout_seconds=60),
        prompt_template_hash=PROMPT_TEMPLATE_HASH,
    )


def _capabilities(
    *,
    json_schema: bool = False,
    temperature: bool = True,
    extended_thinking: bool = False,
    reasoning_effort: str | None = None,
    accepted_extra_keys: frozenset[str] = frozenset(),
) -> ProviderCapabilities:
    return ProviderCapabilities(
        json_schema=json_schema,
        temperature=temperature,
        extended_thinking=extended_thinking,
        reasoning_effort=reasoning_effort,
        accepted_extra_keys=accepted_extra_keys,
    )


def _clause(
    clause_id: str = "c01",
    grade: int = 3,
    rationale: str = "meets",
) -> dict[str, object]:
    return {"clause_id": clause_id, "grade": grade, "rationale": rationale}


def _document(
    clauses: list[dict[str, object]] | None = None,
    *,
    include_usage: bool = True,
) -> dict[str, object]:
    document: dict[str, object] = {
        "clauses": [_clause()] if clauses is None else clauses,
        "injection_suspected": False,
    }
    if include_usage:
        document["usage"] = {"input_tokens": 4, "output_tokens": 5}
    return document


def _envelope(
    document: dict[str, object] | None = None,
    *,
    raw: str | None = None,
) -> dict[str, str]:
    text = (
        raw
        if raw is not None
        else json.dumps(_document() if document is None else document)
    )
    return {"text": text}


def _transport(response: dict[str, str] | None = None) -> ScriptedTransport:
    return ScriptedTransport([_envelope() if response is None else response])


def _adapter(
    adapter_name: str,
    transport: ScriptedTransport,
    capabilities: ProviderCapabilities,
    *,
    base_url: str = _OPENAI_BASE_URL,
    extras: dict[str, object] | None = None,
) -> AnthropicAdapter | OpenAICompatibleAdapter:
    if adapter_name == "anthropic":
        return AnthropicAdapter(
            model=_ANTHROPIC_MODEL,
            transport=transport,
            capabilities=capabilities,
            extras=extras,
        )
    if adapter_name == "openai":
        return OpenAICompatibleAdapter(
            model=_OPENAI_MODEL,
            base_url=base_url,
            transport=transport,
            capabilities=capabilities,
            extras=extras,
        )
    raise AssertionError(adapter_name)


def _identity(adapter_name: str) -> tuple[str, str]:
    if adapter_name == "anthropic":
        return _ANTHROPIC_MODEL, "anthropic"
    return _OPENAI_MODEL, "openai-compatible"


def _parameters(
    request: JudgeRequest,
    *,
    model: str,
    output: str,
    temperature: int | None = None,
    reasoning_effort: str | None = None,
    extras: dict[str, object] | None = None,
) -> dict[str, object]:
    parameters: dict[str, object] = {
        "model": model,
        "max_output_tokens": request.limits.max_output_tokens,
        "timeout_seconds": request.limits.timeout_seconds,
        "output": output,
    }
    if temperature is not None:
        parameters["temperature"] = temperature
    if reasoning_effort is not None:
        parameters["reasoning_effort"] = reasoning_effort
    if extras:
        parameters.update(extras)
    return parameters


def _assert_judged(
    result: JudgeResult,
    transport: ScriptedTransport,
    request: JudgeRequest,
    *,
    model: str,
    provider: str,
    output: str,
    temperature: int | None = None,
    reasoning_effort: str | None = None,
    extras: dict[str, object] | None = None,
    base_url: str | None = None,
) -> None:
    assert isinstance(result, JudgeResult)
    assert len(transport.posts) == 1
    url, body = transport.posts[0]
    if base_url is not None:
        assert url.startswith(base_url)
    expected = _parameters(
        request,
        model=model,
        output=output,
        temperature=temperature,
        reasoning_effort=reasoning_effort,
        extras=extras,
    )
    assert body == expected
    assert result.request_parameters == body
    assert result.request_parameters == expected
    assert result.usage == JudgeUsage(input_tokens=4, output_tokens=5)
    assert result.clauses == (ClauseGrade(clause_id="c01", grade=3, rationale="meets"),)
    assert result.injection_suspected is False
    assert result.model_id == model
    assert result.provider == provider


def _assert_fault(
    exc_info: pytest.ExceptionInfo[ProviderFault],
    code: str,
    *,
    retryable: bool,
) -> None:
    assert exc_info.value.code == code
    assert exc_info.value.retryable is retryable


@pytest.mark.parametrize("json_schema", [False, True])
def test_anthropic_always_uses_tool_output_and_sends_temperature_zero(
    json_schema: bool,
) -> None:
    request = _request()
    transport = _transport()
    capabilities = _capabilities(
        json_schema=json_schema,
        temperature=True,
        extended_thinking=False,
        reasoning_effort=None,
    )
    result = _adapter("anthropic", transport, capabilities).judge(request)
    _assert_judged(
        result,
        transport,
        request,
        model=_ANTHROPIC_MODEL,
        provider="anthropic",
        output="tool",
        temperature=0,
    )


@pytest.mark.parametrize(
    ("json_schema", "output"),
    [(True, "json_schema"), (False, "tool")],
)
def test_openai_output_follows_json_schema_capability(
    json_schema: bool,
    output: str,
) -> None:
    request = _request()
    transport = _transport()
    capabilities = _capabilities(
        json_schema=json_schema,
        temperature=True,
        extended_thinking=False,
        reasoning_effort=None,
    )
    result = _adapter("openai", transport, capabilities).judge(request)
    _assert_judged(
        result,
        transport,
        request,
        model=_OPENAI_MODEL,
        provider="openai-compatible",
        output=output,
        temperature=0,
        base_url=_OPENAI_BASE_URL,
    )


@pytest.mark.parametrize("adapter_name", _ADAPTERS)
def test_extended_thinking_sends_temperature_one(adapter_name: str) -> None:
    request = _request()
    transport = _transport()
    capabilities = _capabilities(
        temperature=True,
        extended_thinking=True,
        reasoning_effort=None,
    )
    result = _adapter(adapter_name, transport, capabilities).judge(request)
    model, provider = _identity(adapter_name)
    _assert_judged(
        result,
        transport,
        request,
        model=model,
        provider=provider,
        output="tool",
        temperature=1,
        base_url=_OPENAI_BASE_URL if adapter_name == "openai" else None,
    )


@pytest.mark.parametrize("adapter_name", _ADAPTERS)
def test_reasoning_effort_low_omits_temperature(adapter_name: str) -> None:
    request = _request()
    transport = _transport()
    capabilities = _capabilities(
        temperature=True,
        extended_thinking=False,
        reasoning_effort="low",
    )
    result = _adapter(adapter_name, transport, capabilities).judge(request)
    model, provider = _identity(adapter_name)
    _assert_judged(
        result,
        transport,
        request,
        model=model,
        provider=provider,
        output="tool",
        reasoning_effort="low",
        base_url=_OPENAI_BASE_URL if adapter_name == "openai" else None,
    )
    assert "temperature" not in result.request_parameters


@pytest.mark.parametrize("adapter_name", _ADAPTERS)
def test_reasoning_effort_none_sends_temperature_zero(adapter_name: str) -> None:
    request = _request()
    transport = _transport()
    capabilities = _capabilities(
        temperature=True,
        extended_thinking=False,
        reasoning_effort="none",
    )
    result = _adapter(adapter_name, transport, capabilities).judge(request)
    model, provider = _identity(adapter_name)
    _assert_judged(
        result,
        transport,
        request,
        model=model,
        provider=provider,
        output="tool",
        temperature=0,
        reasoning_effort="none",
        base_url=_OPENAI_BASE_URL if adapter_name == "openai" else None,
    )


@pytest.mark.parametrize("adapter_name", _ADAPTERS)
def test_temperature_omitted_when_not_accepted(adapter_name: str) -> None:
    request = _request()
    transport = _transport()
    capabilities = _capabilities(
        temperature=False,
        extended_thinking=False,
        reasoning_effort=None,
    )
    result = _adapter(adapter_name, transport, capabilities).judge(request)
    model, provider = _identity(adapter_name)
    _assert_judged(
        result,
        transport,
        request,
        model=model,
        provider=provider,
        output="tool",
        base_url=_OPENAI_BASE_URL if adapter_name == "openai" else None,
    )
    assert "temperature" not in result.request_parameters


@pytest.mark.parametrize("adapter_name", _ADAPTERS)
def test_extended_thinking_forces_temperature_when_not_accepted(
    adapter_name: str,
) -> None:
    request = _request()
    transport = _transport()
    capabilities = _capabilities(
        temperature=False,
        extended_thinking=True,
        reasoning_effort=None,
    )
    result = _adapter(adapter_name, transport, capabilities).judge(request)
    model, provider = _identity(adapter_name)
    _assert_judged(
        result,
        transport,
        request,
        model=model,
        provider=provider,
        output="tool",
        temperature=1,
        base_url=_OPENAI_BASE_URL if adapter_name == "openai" else None,
    )


@pytest.mark.parametrize("adapter_name", _ADAPTERS)
def test_accepted_extra_is_sent(adapter_name: str) -> None:
    request = _request()
    transport = _transport()
    extras = {"seed": 1}
    capabilities = _capabilities(accepted_extra_keys=frozenset({"seed"}))
    result = _adapter(
        adapter_name,
        transport,
        capabilities,
        extras=extras,
    ).judge(request)
    model, provider = _identity(adapter_name)
    _assert_judged(
        result,
        transport,
        request,
        model=model,
        provider=provider,
        output="tool",
        temperature=0,
        extras=extras,
        base_url=_OPENAI_BASE_URL if adapter_name == "openai" else None,
    )
    assert result.request_parameters["seed"] == 1


@pytest.mark.parametrize("adapter_name", _ADAPTERS)
def test_rejected_extra_raises_configuration_error_before_post(
    adapter_name: str,
) -> None:
    transport = _transport()
    capabilities = _capabilities(accepted_extra_keys=frozenset())
    with pytest.raises(ProviderFault) as exc_info:
        _adapter(
            adapter_name,
            transport,
            capabilities,
            extras={"seed": 1},
        ).judge(_request())
    _assert_fault(exc_info, "configuration_error", retryable=False)
    assert transport.posts == []


@pytest.mark.parametrize(
    "base_url",
    [
        "https://api.example.com/v1",
        "http://localhost/v1",
        "http://127.0.0.1/v1",
        "http://[::1]/v1",
    ],
)
def test_openai_accepts_https_and_loopback_base_urls(base_url: str) -> None:
    request = _request()
    transport = _transport()
    capabilities = _capabilities(
        temperature=True,
        extended_thinking=False,
        reasoning_effort=None,
    )
    result = _adapter(
        "openai",
        transport,
        capabilities,
        base_url=base_url,
    ).judge(request)
    _assert_judged(
        result,
        transport,
        request,
        model=_OPENAI_MODEL,
        provider="openai-compatible",
        output="tool",
        temperature=0,
        base_url=base_url,
    )


@pytest.mark.parametrize(
    "base_url",
    [
        pytest.param("http://api.example.com/v1", id="http-public"),
        pytest.param("https://user:pass@api.example.com/v1", id="userinfo"),
        pytest.param("ftp://api.example.com/v1", id="ftp"),
        pytest.param("", id="empty"),
        pytest.param("https://", id="https-no-host"),
        pytest.param("https:///v1", id="https-empty-host"),
    ],
)
def test_openai_rejects_unsafe_base_url_before_post(base_url: str) -> None:
    transport = _transport()
    with pytest.raises(ProviderFault) as exc_info:
        _adapter(
            "openai",
            transport,
            _capabilities(),
            base_url=base_url,
        ).judge(_request())
    _assert_fault(exc_info, "configuration_error", retryable=False)
    assert transport.posts == []


@pytest.mark.parametrize("adapter_name", _ADAPTERS)
@pytest.mark.parametrize(
    "response",
    [
        pytest.param(_envelope(raw="not-json"), id="not-json"),
        pytest.param(
            _envelope(_document(include_usage=False)),
            id="missing-usage",
        ),
        pytest.param(_envelope(_document(clauses=[])), id="omits-c01"),
        pytest.param(
            _envelope(_document(clauses=[_clause(), _clause()])),
            id="duplicate-c01",
        ),
        pytest.param(
            _envelope(_document(clauses=[_clause(), _clause("c02")])),
            id="adds-c02",
        ),
        pytest.param(
            _envelope(_document(clauses=[{"clause_id": "c01", "rationale": "meets"}])),
            id="missing-grade",
        ),
        pytest.param(
            _envelope(
                _document(
                    clauses=[
                        {
                            "clause_id": "c01",
                            "grade": True,
                            "rationale": "meets",
                        }
                    ]
                )
            ),
            id="grade-boolean",
        ),
        pytest.param(
            _envelope(
                _document(
                    clauses=[
                        {
                            "clause_id": "c01",
                            "grade": 1.5,
                            "rationale": "meets",
                        }
                    ]
                )
            ),
            id="grade-float",
        ),
        pytest.param(
            _envelope(
                _document(
                    clauses=[
                        {
                            "clause_id": "c01",
                            "grade": "3",
                            "rationale": "meets",
                        }
                    ]
                )
            ),
            id="grade-string",
        ),
    ],
)
def test_malformed_response_is_retryable(
    adapter_name: str,
    response: dict[str, str],
) -> None:
    request = _request()
    transport = _transport(response)
    with pytest.raises(ProviderFault) as exc_info:
        _adapter(adapter_name, transport, _capabilities()).judge(request)
    _assert_fault(exc_info, "judge_malformed", retryable=True)
    assert len(transport.posts) == 1
    model, _provider = _identity(adapter_name)
    _url, body = transport.posts[0]
    assert body == _parameters(request, model=model, output="tool", temperature=0)


@pytest.mark.parametrize("adapter_name", _ADAPTERS)
def test_grade_out_of_scale_is_retryable(adapter_name: str) -> None:
    request = _request()
    transport = _transport(_envelope(_document([_clause(grade=5)])))
    with pytest.raises(ProviderFault) as exc_info:
        _adapter(adapter_name, transport, _capabilities()).judge(request)
    _assert_fault(exc_info, "judge_out_of_scale", retryable=True)
    assert len(transport.posts) == 1
    model, _provider = _identity(adapter_name)
    _url, body = transport.posts[0]
    assert body == _parameters(request, model=model, output="tool", temperature=0)
