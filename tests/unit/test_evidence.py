import hashlib
import io
import socket
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

import pytest

import assay
from assay import DependencyFailure, ValidationFailed
from assay.config.models import BUILTIN_SECRET_PATTERNS, ConfigLayers, resolve_config
from assay.contract.entities import ArtifactProducer, SourceDecl
from assay.contract.primitives import DecimalLexeme
from assay.contract.schema import EvidenceSubmission
from assay.extractors.csv import CsvExtractor
from assay.extractors.json_yaml import JsonExtractor, YamlExtractor
from assay.extractors.junit import JUnitExtractor
from assay.extractors.models import ExtractRequest, extracted_jcs, freeze_extracted
from assay.extractors.sarif import SarifExtractor
from assay.extractors.text import TextExtractor
from assay.intake.evidence import (
    EvidenceIntake,
    EvidenceTooLargeError,
    hash_and_buffer,
)
from assay.intake.redaction import REDACTION_TEXT, redact
from assay.resolvers.git import GitResolver
from assay.resolvers.https import HttpsResolver
from assay.resolvers.match import source_matches
from assay.resolvers.models import (
    EVIDENCE_RESOLVE_TIMEOUT_MS,
    LLD05_SAFE_ERROR_SUMMARIES,
    EvidenceContentError,
    EvidencePolicy,
    EvidenceRef,
    EvidenceResolveRequest,
    ResolvedEvidence,
    safe_error,
)
from assay.resolvers.normalize import (
    ReferenceNormalizationError,
    declared_host_keys,
    normalize_reference,
    parse_git,
)

MAX_INT = (1 << 53) - 1


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    root = tmp_path / "ws"
    root.mkdir()
    return root.resolve()


def _policy(**leaves: object) -> EvidencePolicy:
    return EvidencePolicy.from_config(
        resolve_config(ConfigLayers(file=dict(leaves))).config  # type: ignore[arg-type]
    )


# --- normalization -----------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "normalized"),
    [
        ("HTTPS://Example.COM/a/b", "https://example.com/a/b"),
        ("https://example.com:443/a", "https://example.com/a"),
        ("https://example.com:8443/a", "https://example.com:8443/a"),
        ("https://[::1]:8443/a", "https://[::1]:8443/a"),
        ("https://bücher.example/a", "https://xn--bcher-kva.example/a"),
        ("https://example.com/a/./b/../c", "https://example.com/a/c"),
        ("https://example.com/%7Euser/a%20b", "https://example.com/~user/a%20b"),
        ("https://example.com/a?b=2&a=1&b=3", "https://example.com/a?b=2&a=1&b=3"),
        ("https://example.com/a#frag", "https://example.com/a#frag"),
        ("https://example.com", "https://example.com/"),
    ],
)
def test_https_normalization(text: str, normalized: str, workspace: Path) -> None:
    ref = normalize_reference(text, workspace)
    assert ref == EvidenceRef(original=text, normalized=normalized, scheme="https")


@pytest.mark.parametrize(
    "text",
    [
        "https://user:secret@example.com/a",
        "https://user@example.com/a",
        "https://example.com/a\x01b",
        "https://example.com/a%FFb",
        "https://example.com/a%2Fb",
        "https://example.com/a%5Cb",
        "https://example.com/a%00b",
        "https://example.com/a\\b",
        "https://example.com/a%252Fb",
        "https://example.com/%252E%252E/secret",
        "://example.com/a",
        ":relative",
        "https:///a",
        "http://example.com/a",
        "ftp://example.com/a",
        "",
        "git:" + ("A" * 40) + ":reports/a.json",
        "git:" + ("a" * 39) + ":reports/a.json",
        "git:" + ("a" * 40),
        "git:" + ("a" * 40) + ":../secret",
        "git:" + ("a" * 40) + ":/etc/passwd",
        "git:" + ("a" * 40) + ":reports/%2Fsecret",
        "gh-artifact:acme:42:name",
        "gh-artifact:acme/app:abc:name",
        "gh-artifact:../app:1:name",
        "gh-artifact:acme/app:1:",
        "gh-artifact:acme/app%2Fsecret:1:name",
        "gh-artifact:acme/app:1:a%2Fb",
        "gh-artifact:acme/app:1:a%5Cb",
        "gh-artifact:acme/app:1:a%00b",
        "gh-artifact:acme/app:1:a%252Fb",
        "gh-artifact:acme/app:1:a%252Eb",
    ],
)
def test_unnormalizable_references(text: str, workspace: Path) -> None:
    with pytest.raises(ReferenceNormalizationError):
        normalize_reference(text, workspace)


def test_git_normalization_decodes_the_path_once(workspace: Path) -> None:
    object_id = "a" * 40
    ref = normalize_reference(f"GIT:{object_id}:reports/./a%20b.json", workspace)
    assert ref.normalized == f"git:{object_id}:reports/a b.json"
    assert ref.scheme == "git"
    dotted = normalize_reference(f"git:{object_id}:reports/sub/../a.json", workspace)
    assert dotted.normalized == f"git:{object_id}:reports/a.json"
    encoded = normalize_reference(f"git:{object_id}:reports/%2520x.json", workspace)
    assert encoded.normalized == f"git:{object_id}:reports/%20x.json"
    assert parse_git(encoded.normalized) == (object_id, "reports/%20x.json")
    space = normalize_reference(f"git:{object_id}:reports/%20x.json", workspace)
    assert space.normalized == f"git:{object_id}:reports/ x.json"
    assert source_matches(encoded, space.normalized, workspace) is False


def test_github_normalization_keeps_owner_case_and_name_colons(workspace: Path) -> None:
    ref = normalize_reference("GH-ARTIFACT:Acme/App:42:report:extra", workspace)
    assert ref == EvidenceRef(
        original="GH-ARTIFACT:Acme/App:42:report:extra",
        normalized="gh-artifact:Acme/App:42:report:extra",
        scheme="gh-artifact",
    )
    assert source_matches(ref, "gh-artifact:Acme/App:42:report:*", workspace)
    assert (
        source_matches(ref, "gh-artifact:acme/App:42:report:extra", workspace) is False
    )
    assert (
        source_matches(ref, "gh-artifact:Acme/App:99:report:extra", workspace) is False
    )
    dotted = normalize_reference("gh-artifact:acme/app:1:a%2Eb", workspace)
    assert dotted.normalized == "gh-artifact:acme/app:1:a%2Eb"


def test_file_forms_normalize_to_workspace_relative(workspace: Path) -> None:
    expected = "file:reports/a.json"
    for text in (
        "reports/a.json",
        "./reports/x/../a.json",
        f"{workspace}/reports/a.json",
        f"file://{workspace}/reports/a.json",
        "file:reports/a.json",
    ):
        ref = normalize_reference(text, workspace)
        assert (ref.normalized, ref.scheme) == (expected, "file"), text


@pytest.mark.parametrize(
    "text",
    [
        "../outside.json",
        "reports/../../outside.json",
        "/etc/passwd",
        "file:///etc/passwd",
        "file://localhost/reports/a.json",
        "file://host/reports/a.json",
        ".",
        "file:reports/a%2Fb.json",
    ],
)
def test_file_containment_failures(text: str, workspace: Path) -> None:
    with pytest.raises(ReferenceNormalizationError):
        normalize_reference(text, workspace)


def test_declared_host_keys_follow_the_host_key_rules() -> None:
    decls = [
        SourceDecl(source="https://Example.com:443/a/*", state="observed"),
        SourceDecl(source="https://example.com:8443/b", state="observed"),
        SourceDecl(source="https://[::1]/c", state="observed"),
        SourceDecl(source="file:reports/*.json", state="computed"),
    ]
    assert declared_host_keys(decls) == ("example.com", "example.com:8443", "[::1]")


# --- matching ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("ref", "pattern", "expected"),
    [
        ("https://h/cards/1", "https://h/cards/*", True),
        ("https://h/cards/1/x", "https://h/cards/*", False),
        ("https://h/runs/7/log", "https://h/runs/*/log", True),
        ("https://h/a/b/c/d.json", "https://h/a/**/d.json", True),
        ("https://h/a/d.json", "https://h/a/**/d.json", True),
        ("https://h/a/x.json", "https://h/a/**/d.json", False),
        ("https://h/a?x=1", "https://h/a", False),
        ("https://h/a#f", "https://h/a", True),
        ("https://h/a#f", "https://h/a#g", False),
        ("https://h/a#f", "https://h/a#f", True),
        ("https://h/a?x=1&y=2", "https://h/a?x=*&y=2", True),
        ("https://h/a?y=2&x=1", "https://h/a?x=*&y=2", False),
        ("https://h/a?x=1&y=2", "https://h/a?x=1", False),
        ("https://h/A", "https://h/a", False),
        ("https://H/a", "https://h/a", True),
        ("https://other/a", "https://h/a", False),
        ("https://h:8443/a", "https://h/a", False),
        ("https://h/a", "https://h/*", True),
        ("https://h/a/b", "https://*/a/b", False),
        ("file:reports/a.json", "file:reports/*.json", True),
        ("file:reports/sub/a.json", "file:reports/*.json", False),
        ("file:reports/sub/a.json", "file:reports/**/*.json", True),
        ("file:reports/a.json", "https://h/reports/a.json", False),
        (
            "git:" + ("a" * 40) + ":reports/a.json",
            "git:" + ("a" * 40) + ":reports/*.json",
            True,
        ),
        (
            "git:" + ("a" * 40) + ":reports/sub/a.json",
            "git:" + ("a" * 40) + ":reports/*.json",
            False,
        ),
        (
            "git:" + ("b" * 40) + ":reports/a.json",
            "git:" + ("a" * 40) + ":reports/*.json",
            False,
        ),
    ],
)
def test_source_matching(
    ref: str, pattern: str, expected: bool, workspace: Path
) -> None:
    normalized = normalize_reference(ref, workspace)
    assert source_matches(normalized, pattern, workspace) is expected


# --- safe errors and models --------------------------------------------------


def test_safe_error_registry_is_closed_and_summaries_are_exact() -> None:
    assert set(LLD05_SAFE_ERROR_SUMMARIES) == {
        "source_mismatch",
        "source_missing",
        "evidence_too_large",
        "malformed_archive",
        "malformed_json",
        "malformed_yaml",
        "malformed_xml",
        "malformed_sarif",
        "malformed_csv",
        "malformed_otlp",
        "invalid_utf8",
        "unsupported_media_type",
        "source_redirect",
        "source_private_address",
        "source_timeout",
        "source_auth",
        "source_unavailable",
        "credential_missing",
    }
    error = EvidenceContentError(code="malformed_json", size=3).to_safe_error()
    assert error.message == "Evidence is not valid JSON."
    assert error.retryable is False
    assert safe_error("source_timeout").retryable is True
    assert safe_error("source_unavailable", retryable=True).retryable is True
    assert safe_error("source_unavailable").retryable is False


def test_git_deadline_kills_the_read(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = workspace / "git"
    script.write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setattr("assay.resolvers.git._git_executable", lambda: str(script))
    request = EvidenceResolveRequest(
        ref=normalize_reference("git:" + ("a" * 40) + ":reports/a.json", workspace),
        source=None,
        declared_hosts=(),
        workspace_root=workspace,
        max_bytes=1000,
        timeout_ms=200,
        workspace_mode="persistent",
    )
    with pytest.raises(DependencyFailure) as caught:
        GitResolver().resolve(request)
    assert caught.value.detail.context["cause"] == "source_timeout"


def test_resolver_deadline_is_the_packet_constant(workspace: Path) -> None:
    assert EVIDENCE_RESOLVE_TIMEOUT_MS == 60_000
    request = EvidenceResolveRequest(
        ref=normalize_reference("a.json", workspace),
        source=None,
        declared_hosts=(),
        workspace_root=workspace,
        max_bytes=10,
        workspace_mode="persistent",
    )
    assert request.timeout_ms == 60_000


def test_policy_comes_from_config_and_redaction_list_replaces_builtins() -> None:
    default = _policy()
    assert default.max_bytes == 10_485_760
    assert default.redaction_patterns == BUILTIN_SECRET_PATTERNS
    explicit = _policy(**{"redaction.patterns": ["hunter2"]})
    assert explicit.redaction_patterns == ("hunter2",)


def test_protocol_types_are_public() -> None:
    for name in (
        "EvidenceResolver",
        "Extractor",
        "EvidenceRef",
        "EvidenceResolveRequest",
        "ResolvedEvidence",
        "ExtractRequest",
        "ExtractResult",
        "EvidenceContentError",
        "SourceDecl",
        "ArtifactProducer",
        "SafeError",
    ):
        assert name in assay.__all__, name


# --- extraction --------------------------------------------------------------


def _json(content: bytes, max_output: int = 1 << 20) -> object:
    result = JsonExtractor().extract(
        ExtractRequest(
            media_type="application/json",
            content=content,
            max_output_bytes=max_output,
        )
    )
    return result.error.code if result.error is not None else result.value


def test_json_numbers_keep_lexical_decimals() -> None:
    value = _json(b'{"a": 1.50, "b": 1e3, "c": -0.0, "d": 2, "e": [0.1e-2]}')
    assert value == {
        "a": DecimalLexeme(text="1.50"),
        "b": DecimalLexeme(text="1000"),
        "c": DecimalLexeme(text="0.0"),
        "d": 2,
        "e": (DecimalLexeme(text="0.001"),),
    }


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (str(MAX_INT).encode(), MAX_INT),
        (str(-MAX_INT).encode(), -MAX_INT),
        (str(MAX_INT + 1).encode(), "malformed_json"),
        (str(-MAX_INT - 1).encode(), "malformed_json"),
        (b'{"a": 1, "a": 2}', "malformed_json"),
        (b"NaN", "malformed_json"),
        (b"[1e400]", "malformed_json"),
        (b"{", "malformed_json"),
        (b'"\xff"', "invalid_utf8"),
    ],
)
def test_json_domain(content: bytes, expected: object) -> None:
    assert _json(content) == expected


def _extract(extractor: object, content: bytes, max_output: int = 1 << 20) -> object:
    result = extractor.extract(  # type: ignore[attr-defined]
        ExtractRequest(
            media_type=extractor.media_types[0],  # type: ignore[attr-defined]
            content=content,
            max_output_bytes=max_output,
        )
    )
    return result.error.code if result.error is not None else result.value


def test_junit_counts_cases_and_rejects_a_doctype() -> None:
    body = b"""<?xml version="1.0"?>
<testsuite time="1.50">
  <testcase name="a" classname="C" time="1"/>
  <testcase name="b" time="0.5"><failure message="no"/></testcase>
</testsuite>
"""
    value = _extract(JUnitExtractor(), body)
    assert value["tests"] == 2
    assert value["failures"] == 1
    assert value["errors"] == 0
    assert value["skipped"] == 0
    assert value["time"] == DecimalLexeme(text="1.50")
    assert "truncated" not in value
    assert value["cases"][0]["time"] == 1
    assert value["cases"][1]["status"] == "failure"
    assert _extract(JUnitExtractor(), b"<!DOCTYPE x [<!ENTITY a 'b'>]><x/>") == (
        "malformed_xml"
    )
    assert _extract(JUnitExtractor(), b'<testsuite time="soon"/>') == "malformed_xml"


def test_sarif_projects_results_in_order() -> None:
    body = b"""{"runs":[{"tool":{"driver":{"name":"demo"}},"results":[
        {"ruleId":"R1","level":"error","message":{"text":"bad"},
         "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"}}}]}
    ]}]}"""
    value = _extract(SarifExtractor(), body)
    assert "truncated" not in value
    assert value["runs"][0]["tool"] == "demo"
    assert value["runs"][0]["results"][0] == {
        "rule_id": "R1",
        "level": "error",
        "message": "bad",
        "locations": ("a.py",),
    }
    assert _extract(SarifExtractor(), b'{"runs":') == "malformed_sarif"


def test_csv_requires_unique_headers_and_can_truncate() -> None:
    value = _extract(CsvExtractor(), b"name,n\na,1\nb,2\n")
    assert value["headers"] == ("name", "n")
    assert value["row_count"] == 2
    assert value["rows"] == (("a", "1"), ("b", "2"))
    assert value["truncated"] is False
    assert _extract(CsvExtractor(), b"name,name\n") == "malformed_csv"
    assert _extract(CsvExtractor(), b"name,n\na\n") == "malformed_csv"
    truncated = _extract(CsvExtractor(), b"h\n" + b"x\n" * 20, max_output=80)
    assert truncated["truncated"] is True
    assert truncated["row_count"] == 20
    assert len(truncated["rows"]) < 20
    assert _extract(CsvExtractor(), b"h\n", max_output=58) == "evidence_too_large"
    cell = "x" * 200_000
    wide = _extract(CsvExtractor(), f"h\n{cell}\n".encode(), max_output=1 << 20)
    assert wide["rows"] == ((cell,),)


def test_inline_value_is_hashed_after_redaction(workspace: Path) -> None:
    intake = _intake(workspace, _SpyResolver())
    policy = _policy(**{"redaction.patterns": ["secret-value"]})
    result, retained = intake.intake_retained(
        EvidenceSubmission(
            name="note",
            media_type="application/json",
            inline={"token": "secret-value"},
        ),
        None,
        (),
        policy,
        consumed=False,
    )
    assert retained is None
    assert result.item is not None
    assert result.item.inline == {"token": REDACTION_TEXT}
    stored = extracted_jcs(freeze_extracted({"token": REDACTION_TEXT}))
    assert result.item.sha256 == hashlib.sha256(stored).hexdigest()
    assert result.item.size == len(stored)
    assert result.item.producer is not None
    assert result.item.producer.kind == "worker"
    number = EvidenceSubmission(
        name="count", media_type="application/json", inline={"n": 1}
    )
    counted, _kept = intake.intake_retained(
        number, None, (), _policy(**{"redaction.patterns": []}), consumed=False
    )
    assert counted.item is not None
    assert counted.item.inline == {"n": 1}
    assert counted.item.sha256 == hashlib.sha256(b'{"n":1}').hexdigest()
    assert counted.item.size == len(b'{"n":1}')
    mutable, _snapshot_retained = intake.intake_retained(
        EvidenceSubmission(
            name="note",
            media_type="application/json",
            inline={"t": "RED secret"},
        ),
        SourceDecl(source="file:note.json", state="modeled", mutable=True),
        (),
        _policy(**{"redaction.patterns": ["RED"]}),
        consumed=False,
    )
    assert mutable.item is not None
    assert mutable.item.inline == {"t": "[REDACTED] secret"}
    assert mutable.item.snapshot == mutable.item.inline
    with pytest.raises(ValidationFailed):
        intake.intake_retained(
            EvidenceSubmission(
                name="note", media_type="application/json", inline={"token": "x" * 40}
            ),
            None,
            (),
            _policy(**{"store.inline_max_bytes": 8}),
            consumed=False,
        )


def test_text_counts_lines_without_replacing_bytes() -> None:
    value = _extract(TextExtractor(), b"a\nb\n")
    assert value == {"text": "a\nb\n", "line_count": 2}
    assert _extract(TextExtractor(), b"\xff") == "invalid_utf8"


def test_json_output_is_bounded() -> None:
    assert _json(b'{"a": "' + b"x" * 64 + b'"}', max_output=16) == (
        "evidence_too_large"
    )


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"a: 1.25\nb: 7\nc: [x, true, null]\n", None),
        (b"a: &x 1\nb: *x\n", "malformed_yaml"),
        (b"a: 1\na: 2\n", "malformed_yaml"),
        (b"a: 2001-12-14\n", "malformed_yaml"),
        (b"a: 1.0e3\n", "malformed_yaml"),
        (f"a: {MAX_INT + 1}\n".encode(), "malformed_yaml"),
        (b"a: 1\n---\nb: 2\n", "malformed_yaml"),
        (b"a: \xff\n", "invalid_utf8"),
    ],
)
def test_yaml_extraction(content: bytes, expected: str | None) -> None:
    result = YamlExtractor().extract(
        ExtractRequest(
            media_type="application/yaml", content=content, max_output_bytes=1 << 20
        )
    )
    if expected is None:
        assert result.error is None
        assert result.value == {
            "a": DecimalLexeme(text="1.25"),
            "b": 7,
            "c": ("x", True, None),
        }
        assert result.output_bytes == len(extracted_jcs(result.value))
    else:
        assert result.error is not None and result.error.code == expected


def test_extracted_jcs_serializes_the_tagged_decimal_node() -> None:
    value = _json(b'{"b": 1.5, "a": [1]}')
    assert extracted_jcs(value) == b'{"a":[1],"b":{"kind":"decimal","text":"1.5"}}'  # type: ignore[arg-type]


# --- redaction ---------------------------------------------------------------


def test_redaction_rewrites_string_leaves_in_pattern_order() -> None:
    value = {
        "token: abcdefghijklmnopqrstuvwxyz": "Bearer abcdefghijklmnopqrstuvwxyz",
        "n": DecimalLexeme(text="1.5"),
        "list": ("AKIAABCDEFGHIJKLMNOP", 3, True, None),
    }
    redacted = redact(value, BUILTIN_SECRET_PATTERNS)
    assert REDACTION_TEXT == "[REDACTED]"
    assert redacted == {
        "token: abcdefghijklmnopqrstuvwxyz": "[REDACTED]",
        "n": DecimalLexeme(text="1.5"),
        "list": ("[REDACTED]", 3, True, None),
    }
    assert redact("ab", ("a", r"\[REDACTED\]b")) == "[REDACTED]"


# --- streaming and caps ------------------------------------------------------


def _resolved(content: bytes, size: int | None = None) -> ResolvedEvidence:
    return ResolvedEvidence(
        stream=io.BytesIO(content),
        size=size,
        media_type="application/json",
        producer=ArtifactProducer(kind="resolver", id="test"),
        produced_at=None,
        effective_url=None,
    )


def test_hash_and_buffer_enforces_the_cap_while_streaming() -> None:
    content = b"x" * 100
    digest, size, data = hash_and_buffer(_resolved(content), max_bytes=100)
    assert (digest, size, data) == (hashlib.sha256(content).hexdigest(), 100, content)
    with pytest.raises(EvidenceTooLargeError):
        hash_and_buffer(_resolved(content), max_bytes=99)
    with pytest.raises(EvidenceTooLargeError):
        hash_and_buffer(_resolved(b"", size=1000), max_bytes=99)


class _SpyResolver:
    def __init__(self, content: bytes = b"{}") -> None:
        self.calls: list[EvidenceResolveRequest] = []
        self.content = content

    @property
    def name(self) -> str:
        return "file"

    @property
    def version(self) -> str:
        return "spy"

    @property
    def schemes(self) -> tuple[str, ...]:
        return ("file", "https")

    def matches(self, ref: EvidenceRef, source: SourceDecl) -> bool:
        return source_matches(ref, source.source)

    def resolve(self, request: EvidenceResolveRequest) -> ResolvedEvidence:
        self.calls.append(request)
        stream: BinaryIO = io.BytesIO(self.content)
        return ResolvedEvidence(
            stream=stream,
            size=len(self.content),
            media_type="application/json",
            producer=ArtifactProducer(kind="resolver", id="spy"),
            produced_at=None,
            effective_url=None,
        )


def _intake(workspace: Path, spy: _SpyResolver) -> EvidenceIntake:
    return EvidenceIntake(
        workspace_root=workspace,
        resolvers={"file": spy, "https": spy},
        extractors=(JsonExtractor(), YamlExtractor()),
    )


@pytest.mark.parametrize(
    "ref",
    [
        "other/a.json",
        "../reports/a.json",
        "https://user:pw@h/reports/a.json",
        "https://h/a%2Fb",
        "reports/a\x07.json",
    ],
)
def test_mismatch_and_unnormalizable_refs_are_never_fetched(
    ref: str, workspace: Path
) -> None:
    spy = _SpyResolver()
    result = _intake(workspace, spy).intake_evidence(
        EvidenceSubmission(name="report", media_type="application/json", ref=ref),
        SourceDecl(source="file:reports/*.json", state="computed"),
        (),
        _policy(),
    )
    assert spy.calls == []
    assert result.refusal is None and result.item is not None
    item = result.item
    assert (item.fetch_state, item.source_match) == ("not_fetched", "mismatch")
    assert (item.sha256, item.size, item.producer) == (None, None, None)
    assert (item.fetch_error, item.extract_error) == (None, None)


def test_undeclared_reject_policy_is_not_fetched(workspace: Path) -> None:
    spy = _SpyResolver()
    result = _intake(workspace, spy).intake_evidence(
        EvidenceSubmission(name="x", media_type="application/json", ref="a.json"),
        None,
        (),
        _policy(**{"evidence.undeclared": "reject"}),
    )
    assert spy.calls == []
    assert result.item is not None
    assert (result.item.fetch_state, result.item.source_match) == (
        "not_fetched",
        "undeclared",
    )


def test_undeclared_accept_records_worker_state(workspace: Path) -> None:
    spy = _SpyResolver()
    intake = _intake(workspace, spy)
    omitted = intake.intake_evidence(
        EvidenceSubmission(name="x", media_type="application/json", ref="a.json"),
        None,
        (),
        _policy(),
    )
    computed = intake.intake_evidence(
        EvidenceSubmission(
            name="y", media_type="application/json", ref="a.json", state="computed"
        ),
        None,
        (),
        _policy(),
    )
    assert omitted.item is not None and computed.item is not None
    assert (omitted.item.state, omitted.item.source_match) == ("modeled", "undeclared")
    assert omitted.item.fetch_state == "resolved"
    assert computed.item.state == "computed"


def test_caller_cannot_raise_the_size_cap(workspace: Path) -> None:
    spy = _SpyResolver()
    policy = _policy(**{"evidence.max_extract_bytes": 16})
    raised = policy.model_copy(update={"max_bytes": 1 << 30})
    with pytest.raises(ValidationFailed):
        _intake(workspace, spy).intake_evidence(
            EvidenceSubmission(name="r", media_type="application/json", ref="a.json"),
            SourceDecl(source="file:a.json", state="computed"),
            (),
            raised,
        )
    unbuilt = EvidencePolicy(
        undeclared="accept",
        max_bytes=1 << 30,
        max_snapshot_bytes=1,
        provenance_max_bytes=1,
        inline_max_bytes=0,
        redaction_patterns=(),
        workspace_mode="persistent",
    )
    with pytest.raises(ValidationFailed):
        _intake(workspace, spy).intake_evidence(
            EvidenceSubmission(name="r", media_type="application/json", ref="a.json"),
            SourceDecl(source="file:a.json", state="computed"),
            (),
            unbuilt,
        )
    assert spy.calls == []


def test_snapshot_over_limit_refuses_intake(workspace: Path) -> None:
    spy = _SpyResolver(b'{"a": "' + b"x" * 64 + b'"}')
    with pytest.raises(ValidationFailed) as raised:
        _intake(workspace, spy).intake_evidence(
            EvidenceSubmission(name="r", media_type="application/json", ref="a.json"),
            SourceDecl(source="file:a.json", state="computed", mutable=True),
            (),
            _policy(**{"evidence.max_snapshot_bytes": 16}),
        )
    assert raised.value.code == "snapshot_too_large"


# --- HTTPS address authorization (no network) --------------------------------


class _ConnectSpy:
    def __init__(self) -> None:
        self.calls: list[tuple[str, int]] = []

    def __call__(self, address: tuple[str, int], timeout: float) -> socket.socket:
        self.calls.append(address)
        raise OSError("refused by test")


def _https(
    addresses: Sequence[str],
    *,
    allow_hosts: tuple[str, ...] = (),
    credentials: dict[str, str] | None = None,
    environ: dict[str, str] | None = None,
) -> tuple[HttpsResolver, _ConnectSpy, list[str]]:
    lookups: list[str] = []
    spy = _ConnectSpy()

    def lookup(host: str, port: int) -> Sequence[str]:
        lookups.append(host)
        return addresses

    resolver = HttpsResolver(
        allow_hosts=allow_hosts,
        credentials=credentials or {},
        environ=environ or {},
        resolve_addresses=lookup,
        connect=spy,
    )
    return resolver, spy, lookups


def _request(
    url: str,
    workspace: Path,
    *,
    declared: bool,
    declared_hosts: tuple[str, ...] = (),
) -> EvidenceResolveRequest:
    source = SourceDecl(source=url, state="observed") if declared else None
    return EvidenceResolveRequest(
        ref=normalize_reference(url, workspace),
        source=source,
        declared_hosts=declared_hosts,
        workspace_root=workspace,
        max_bytes=1024,
        workspace_mode="persistent",
    )


def _cause(error: DependencyFailure) -> object:
    return error.detail.context["cause"]


@pytest.mark.parametrize(
    "addresses",
    [
        ["93.184.216.34", "10.0.0.5"],
        ["::ffff:127.0.0.1"],
        ["169.254.169.254"],
        ["fd00::1"],
    ],
)
def test_undeclared_private_answers_are_refused_before_connecting(
    addresses: list[str], workspace: Path
) -> None:
    resolver, spy, _ = _https(addresses, allow_hosts=("evidence.example",))
    with pytest.raises(DependencyFailure) as raised:
        resolver.resolve(
            _request("https://evidence.example/a", workspace, declared=False)
        )
    assert _cause(raised.value) == "source_private_address"
    assert spy.calls == []


def test_undeclared_host_outside_allow_hosts_is_never_resolved(
    workspace: Path,
) -> None:
    resolver, spy, lookups = _https(["93.184.216.34"])
    with pytest.raises(DependencyFailure) as raised:
        resolver.resolve(
            _request("https://evidence.example/a", workspace, declared=False)
        )
    assert _cause(raised.value) == "source_private_address"
    assert (spy.calls, lookups) == ([], [])


def test_host_keys_are_exact(workspace: Path) -> None:
    resolver, _, lookups = _https(["93.184.216.34"], allow_hosts=("example.com",))
    for url in ("https://example.com:8443/a", "https://sub.example.com/a"):
        with pytest.raises(DependencyFailure):
            resolver.resolve(_request(url, workspace, declared=False))
    assert lookups == []


@pytest.mark.parametrize("address", ["224.0.0.1", "0.0.0.0", "240.0.0.1"])
def test_never_authorized_addresses_fail_even_when_declared(
    address: str, workspace: Path
) -> None:
    resolver, spy, _ = _https([address])
    url = f"https://{address}/a"
    with pytest.raises(DependencyFailure) as raised:
        resolver.resolve(
            _request(url, workspace, declared=True, declared_hosts=(address,))
        )
    assert _cause(raised.value) == "source_private_address"
    assert spy.calls == []


def test_declared_host_key_authorizes_private_answers_only_for_that_host(
    workspace: Path,
) -> None:
    resolver, spy, _ = _https(["10.0.0.5"])
    with pytest.raises(DependencyFailure) as raised:
        resolver.resolve(
            _request(
                "https://policy.internal/a",
                workspace,
                declared=True,
                declared_hosts=("policy.internal",),
            )
        )
    assert _cause(raised.value) == "source_unavailable"
    assert spy.calls == [("10.0.0.5", 443)]


def test_declared_address_literal_authorizes_that_address(workspace: Path) -> None:
    resolver, spy, lookups = _https([])
    with pytest.raises(DependencyFailure):
        resolver.resolve(
            _request(
                "https://10.1.2.3:8443/a",
                workspace,
                declared=True,
                declared_hosts=("10.1.2.3:8443",),
            )
        )
    assert lookups == []
    assert spy.calls == [("10.1.2.3", 8443)]


def test_missing_credential_variable_fails_before_connecting(
    workspace: Path,
) -> None:
    resolver, spy, lookups = _https(
        ["93.184.216.34"], credentials={"api.example": "ASSAY_TEST_TOKEN"}
    )
    with pytest.raises(DependencyFailure) as raised:
        resolver.resolve(
            _request(
                "https://api.example/a",
                workspace,
                declared=True,
                declared_hosts=("api.example",),
            )
        )
    assert _cause(raised.value) == "credential_missing"
    assert (spy.calls, lookups) == ([], [])
