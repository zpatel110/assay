"""Verify one human SSH-signed request before a command writes (LLD-08 §5)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import rfc8785
from pydantic import ValidationError

from assay.errors import SignatureError
from assay.events.payloads import SignedHumanRequest, SignedRequestProof

_SIGNATURE_BEGIN = "-----BEGIN SSH SIGNATURE-----"
_SIGNATURE_END = "-----END SSH SIGNATURE-----"
_WINDOW_SECONDS = 300

CommandName = Literal["task.register", "task.cancel", "resolve", "audit.review"]


def verify_signed_request(
    *,
    command: CommandName,
    body: dict[str, object],
    signature_file: str,
    workspace: Path,
    allowed_signers: str,
    now: datetime | None = None,
) -> SignedRequestProof:
    """Return the proof for a required signature, or raise before any write."""

    request, armored = _envelope(command, signature_file, workspace)
    namespace, public_key = _signature_fields(command, armored)
    if namespace != "assay":
        raise _signature(command, "signature_namespace_mismatch")
    if request.command != command or request.body_sha256 != _body_sha256(body):
        raise _signature(command, "signature_body_mismatch")
    if request.workspace_id != _workspace_id(workspace):
        raise _signature(command, "signature_workspace_mismatch")
    current = datetime.now(UTC) if now is None else _aware(now)
    if abs((current - _aware(request.issued_at)).total_seconds()) > _WINDOW_SECONDS:
        raise _signature(command, "signature_expired")
    signing_bytes = _jcs(request.model_dump(mode="json", by_alias=True))
    signers = _allowed_signers(workspace, allowed_signers)
    if not _ssh_verify(signing_bytes, armored, signers, request.actor.id):
        raise SignatureError(
            "signature_invalid",
            context={"command": command, "reason": "verify_failed"},
        )
    return SignedRequestProof(
        request=request,
        openssh_signature=armored,
        signer_fingerprint=_fingerprint(public_key),
    )


def _envelope(
    command: CommandName, signature_file: str, workspace: Path
) -> tuple[SignedHumanRequest, str]:
    try:
        text = _contained(workspace, signature_file).read_text(encoding="utf-8")
        value, end = json.JSONDecoder().raw_decode(text)
        if text[end:].strip() or not isinstance(value, dict):
            raise ValueError
        if set(value) != {"request", "openssh_signature"}:
            raise ValueError
        armored = value["openssh_signature"]
        if not isinstance(armored, str) or armored == "":
            raise ValueError
        request = SignedHumanRequest.model_validate(value["request"])
    except (OSError, UnicodeError, ValidationError, ValueError):
        raise _signature(command, "signature_malformed") from None
    return request, armored


def _signature_fields(command: CommandName, armored: str) -> tuple[str, bytes]:
    lines = [line.strip() for line in armored.splitlines() if line.strip()]
    try:
        if (
            len(lines) < 3
            or lines[0] != _SIGNATURE_BEGIN
            or lines[-1] != _SIGNATURE_END
        ):
            raise ValueError
        blob = base64.b64decode("".join(lines[1:-1]), validate=True)
        if not blob.startswith(b"SSHSIG") or int.from_bytes(blob[6:10], "big") != 1:
            raise ValueError
        public_key, offset = _ssh_string(blob, 10)
        namespace, _ = _ssh_string(blob, offset)
        return namespace.decode("ascii"), public_key
    except (ValueError, UnicodeError):
        raise _signature(command, "signature_malformed") from None


def _ssh_string(blob: bytes, offset: int) -> tuple[bytes, int]:
    length = int.from_bytes(blob[offset : offset + 4], "big")
    start = offset + 4
    end = start + length
    if offset + 4 > len(blob) or end > len(blob):
        raise ValueError
    return blob[start:end], end


def _body_sha256(body: dict[str, object]) -> str:
    return hashlib.sha256(_jcs(body)).hexdigest()


def _jcs(value: Any) -> bytes:
    encoded = rfc8785.dumps(value)
    if isinstance(encoded, str):
        encoded = encoded.encode("utf-8")
    return encoded + b"\n"


def _workspace_id(workspace: Path) -> str:
    return hashlib.sha256(os.fsencode(os.path.realpath(workspace))).hexdigest()


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _contained(workspace: Path, value: str) -> Path:
    root = workspace.resolve()
    candidate = Path(value)
    resolved = (
        candidate.resolve() if candidate.is_absolute() else (root / candidate).resolve()
    )
    if root != resolved and root not in resolved.parents:
        raise ValueError
    return resolved


def _allowed_signers(workspace: Path, value: str) -> Path:
    candidate = Path(value)
    return candidate if candidate.is_absolute() else workspace / candidate


def _ssh_verify(
    signing_bytes: bytes, armored: str, allowed_signers: Path, principal: str
) -> bool:
    descriptor, name = tempfile.mkstemp()
    try:
        with os.fdopen(descriptor, "wb") as temporary:
            temporary.write(armored.encode("utf-8"))
        completed = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-n",
                "assay",
                "-f",
                str(allowed_signers),
                "-I",
                principal,
                "-s",
                name,
            ],
            input=signing_bytes,
            shell=False,
            capture_output=True,
            check=False,
        )
    except OSError:
        return False
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass
    return completed.returncode == 0


def _fingerprint(public_key: bytes) -> str:
    digest = hashlib.sha256(public_key).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _signature(
    command: CommandName,
    code: Literal[
        "signature_malformed",
        "signature_namespace_mismatch",
        "signature_body_mismatch",
        "signature_workspace_mismatch",
        "signature_expired",
    ],
) -> SignatureError:
    return SignatureError(code, context={"command": command})
