"""CLI runtime: the shared command decorator, named-input reading and rendering (LLD-01 §7.6, §8)."""

import functools
import inspect
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Annotated, Any, Literal, TypeVar, cast

import typer
from pydantic import BaseModel, ValidationError
from typer._click import exceptions as click_exceptions
from typer.core import TyperArgument, TyperGroup, TyperOption

from assay.actors import Actor, caller_actor
from assay.contract.dod import decode_yaml_document
from assay.contract.primitives import DecimalLexeme, JsonValue
from assay.errors import (
    CliUsageError,
    InputError,
    ProcessFailure,
    ValidationFailed,
    validate_field_ref,
    validation_failed_from_pydantic,
)
from assay.results import (
    OperationContext,
    OperationResult,
    OperationSpec,
    error_result,
    to_result,
)

R = TypeVar("R", bound=BaseModel)

_JSON_PARAM = "assay_json_output"
_AS_PARAM = "assay_as_actor"
_CLI_FORMS = re.compile(r"^(?:--[a-z][a-z0-9-]{0,62}|[A-Z][A-Z0-9_]{0,63})$")


def operation_command(
    spec: OperationSpec[R],
) -> Callable[[Callable[..., Callable[[Actor | None], R]]], Callable[..., None]]:
    """Add ``--json`` and ``--as`` to a command and run it through ``to_result``."""

    def decorate(
        build: Callable[..., Callable[[Actor | None], R]],
    ) -> Callable[..., None]:
        signature = inspect.signature(build)
        if _JSON_PARAM in signature.parameters or _AS_PARAM in signature.parameters:
            raise TypeError("the command already declares a reserved parameter name")
        json_annotation = Annotated[
            bool, typer.Option("--json", help="Write the result as one JSON line.")
        ]
        as_annotation = Annotated[
            str | None,
            typer.Option("--as", metavar="KIND:ID", help="Act as this actor."),
        ]

        @functools.wraps(build)
        def command(**kwargs: Any) -> None:
            json_mode = bool(kwargs.pop(_JSON_PARAM))
            token: str | None = kwargs.pop(_AS_PARAM)

            def call() -> R:
                try:
                    actor = (
                        None
                        if token is None
                        else caller_actor(token, source="cli_flag")
                    )
                    invoke = build(**kwargs)
                except ValidationError as exc:
                    raise validation_failed(exc) from None
                return invoke(actor)

            result = to_result(spec, call, context=OperationContext())
            raise typer.Exit(render(result, spec, json_mode=json_mode))

        parameters = [
            *signature.parameters.values(),
            inspect.Parameter(
                _JSON_PARAM,
                inspect.Parameter.KEYWORD_ONLY,
                default=False,
                annotation=json_annotation,
            ),
            inspect.Parameter(
                _AS_PARAM,
                inspect.Parameter.KEYWORD_ONLY,
                default=None,
                annotation=as_annotation,
            ),
        ]
        annotations = {
            name: value
            for name, value in getattr(build, "__annotations__", {}).items()
            if name != "return"
        }
        command.__signature__ = signature.replace(  # type: ignore[attr-defined]
            parameters=parameters, return_annotation=None
        )
        command.__annotations__ = {
            **annotations,
            _JSON_PARAM: json_annotation,
            _AS_PARAM: as_annotation,
            "return": None,
        }
        command.__assay_operation__ = str(spec.id)  # type: ignore[attr-defined]
        return command

    return decorate


def validation_failed(exc: ValidationError) -> ValidationFailed:
    """Map a request-model ``ValidationError`` to ``validation_failed``, dropping all values."""
    return validation_failed_from_pydantic(exc)


def read_input(parameter: str, path: Path, /) -> str:
    """Read a named input as UTF-8 text; failures name ``parameter``, never the path."""
    try:
        if not path.exists():
            raise _unreadable(parameter, "missing")
        if not path.is_file():
            raise _unreadable(parameter, "not_file")
        data = path.read_bytes()
    except FileNotFoundError:
        raise _unreadable(parameter, "missing") from None
    except PermissionError:
        raise _unreadable(parameter, "permission") from None
    except OSError:
        raise _unreadable(parameter, "not_file") from None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise _unreadable(parameter, "not_utf8") from None


def _unreadable(parameter: str, reason: str) -> InputError:
    return InputError(
        "input_unreadable",
        field=parameter,
        context={"parameter": parameter, "reason": reason},
    )


class _Malformed(Exception):
    def __init__(self, line: int | None = None, column: int | None = None) -> None:
        super().__init__()
        self.line = line
        self.column = column


def _reject_constant(_: str) -> None:
    raise _Malformed


def decode_input(
    parameter: str, text: str, /, *, format: Literal["yaml", "json"]
) -> JsonValue:
    """Decode a named input with a safe loader; non-integer numbers stay as their text."""
    if format == "yaml":
        value = _yaml_json_value(decode_yaml_document(text, parameter=parameter))
        if not _is_json_value(value):
            raise _malformed(parameter, format, None, None)
        return cast(JsonValue, value)
    try:
        value = json.loads(text, parse_float=str, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise _malformed(parameter, format, exc.lineno, exc.colno) from None
    except _Malformed as exc:
        raise _malformed(parameter, format, exc.line, exc.column) from None
    except (ValueError, RecursionError):
        raise _malformed(parameter, format, None, None) from None
    return cast(JsonValue, value)


def _yaml_json_value(value: object) -> object:
    if isinstance(value, DecimalLexeme):
        return value.text
    if isinstance(value, list):
        return [_yaml_json_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _yaml_json_value(item) for key, item in value.items()}
    return value


def _malformed(
    parameter: str, format: str, line: int | None, column: int | None
) -> InputError:
    context: dict[str, JsonValue] = {"parameter": parameter, "format": format}
    if line is not None and column is not None:
        context.update(line=line, column=column)
    return InputError("input_malformed", field=parameter, context=context)


def _is_json_value(value: object) -> bool:
    pending = [value]
    while pending:
        item = pending.pop()
        if item is None or isinstance(item, (bool, int, str)):
            continue
        if isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, dict):
            if not all(isinstance(key, str) for key in item):
                return False
            pending.extend(item.values())
        else:
            return False
    return True


def envelope_line(result: OperationResult[Any]) -> str:
    """Render the §8.2 JSON envelope: one compact UTF-8 line."""
    payload = result.model_dump(mode="json", by_alias=True)
    for key in ("data", "decision", "error"):
        if payload[key] is None:
            del payload[key]
    if isinstance(result.data, BaseModel):
        payload["data"] = result.data.model_dump(mode="json", by_alias=True)
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"


def human_output(result: OperationResult[Any]) -> tuple[str, str]:
    """Render human mode as ``(stdout, stderr)`` text (§8.3)."""
    if result.error is not None:
        lines = [f"error[{result.error.code}]: {result.error.message}"]
        if result.error.field is not None:
            lines.append(f"field: {result.error.field}")
        lines.extend(
            f"{key}={_text(value)}" for key, value in result.error.context.items()
        )
        return "", _joined(lines)
    out: list[str] = []
    if result.decision is not None:
        out.append(f"decision: {result.decision}")
    if isinstance(result.data, BaseModel):
        dumped = result.data.model_dump(mode="json", by_alias=True)
        out.extend(f"{key}: {_text(value)}" for key, value in dumped.items())
    warnings = [f"warning[{w.code}]: {w.message}" for w in result.warnings]
    return _joined(out), _joined(warnings)


def _text(value: object) -> str:
    if isinstance(value, str) and value.isprintable():
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _joined(lines: list[str]) -> str:
    return "".join(f"{line}\n" for line in lines)


def render(
    result: OperationResult[Any], spec: OperationSpec[Any], *, json_mode: bool
) -> int:
    """Write ``result`` to the §8.3 streams and return the process exit code."""
    out, err = (envelope_line(result), "") if json_mode else human_output(result)
    for stream, text in (("stdout", out), ("stderr", err)):
        if not text:
            continue
        try:
            _write(stream, text)
        except (OSError, ValueError):
            return _report_output_failure(spec, stream, json_mode=json_mode)
    return result.exit_code


def _report_output_failure(
    spec: OperationSpec[Any], stream: str, *, json_mode: bool
) -> int:
    _discard_stream(stream)
    failure = error_result(
        spec,
        ProcessFailure("output_failure", context={"stream": stream}),
        context=OperationContext(),
    )
    assert failure.error is not None
    line = (
        envelope_line(failure)
        if json_mode
        else f"error[{failure.error.code}]: {failure.error.message}\n"
    )
    other_stream = "stderr" if stream == "stdout" else "stdout"
    try:
        _write(other_stream, line)
    except (OSError, ValueError):
        _discard_stream(other_stream)
    return failure.exit_code


def _write(stream: str, text: str) -> None:
    target = sys.stdout if stream == "stdout" else sys.stderr
    if target is None:
        raise OSError
    buffer = getattr(target, "buffer", None)
    if buffer is None:
        target.write(text)
        target.flush()
        return
    target.flush()
    buffer.write(text.encode("utf-8"))
    buffer.flush()


def _discard_stream(stream: str) -> None:
    target = sys.stdout if stream == "stdout" else sys.stderr
    if target is None:
        return
    try:
        descriptor = target.fileno()
        with open(os.devnull, "wb", buffering=0) as sink:
            os.dup2(sink.fileno(), descriptor)
    except (AttributeError, OSError, ValueError):
        pass


def json_requested(argv: Sequence[str]) -> bool:
    """Pre-scan for ``--json`` before any ``--`` terminator (§8.2)."""
    for token in argv:
        if token == "--":
            return False
        if token == "--json":
            return True
    return False


def cli_usage_error(exc: click_exceptions.UsageError) -> CliUsageError:
    """Classify a Typer usage exception; never echoes a token the caller typed."""
    parameter: str | None = None
    if isinstance(exc, click_exceptions.NoSuchOption):
        reason = "no_such_option"
    elif isinstance(exc, click_exceptions.MissingParameter):
        reason, parameter = "missing_argument", _declared_parameter(exc.param)
    elif isinstance(exc, click_exceptions.BadParameter):
        reason, parameter = "bad_parameter", _declared_parameter(exc.param)
    elif isinstance(exc, click_exceptions.BadOptionUsage):
        reason, parameter = "bad_parameter", _cli_form(exc.option_name)
    elif isinstance(exc, click_exceptions.BadArgumentUsage):
        reason = "bad_parameter"
    elif exc.ctx is not None and isinstance(exc.ctx.command, TyperGroup):
        reason = "no_such_command"
    else:
        reason = "extra_argument"
    context: dict[str, JsonValue] = {"reason": reason}
    if parameter is not None:
        context["parameter"] = parameter
    return CliUsageError("cli_usage", field=parameter, context=context)


def _declared_parameter(param: object) -> str | None:
    if isinstance(param, TyperOption):
        names = [name for name in param.opts if name.startswith("--")]
        return _cli_form(names[0]) if names else None
    if isinstance(param, TyperArgument):
        return _cli_form(param.metavar or (param.name or "").upper())
    return None


def _cli_form(name: object) -> str | None:
    if not isinstance(name, str) or not _CLI_FORMS.fullmatch(name):
        return None
    try:
        return validate_field_ref(name)
    except ValueError:
        return None
