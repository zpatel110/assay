from __future__ import annotations

import base64
import inspect
import re
import secrets

import pytest

from assay.errors import RuntimeConfigurationFailure
from assay.signing.ci_secret import load_ci_secret_signer

_SECRET_PATTERN = re.compile(r"[A-Za-z0-9+/]{43}=")


def _standard_secret() -> str:
    secret = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    assert secret.isascii()
    assert len(secret) == 44
    assert _SECRET_PATTERN.fullmatch(secret)
    return secret


def _invalid_secrets() -> list[object]:
    secret = _standard_secret()
    raw_31 = secrets.token_bytes(31)
    encoded_31 = base64.b64encode(raw_31).decode("ascii")
    assert len(raw_31) == 31
    assert len(base64.b64decode(encoded_31)) == 31
    urlsafe = f"{secret[:20]}-{secret[21:]}"
    assert urlsafe[20] == "-"
    missing_pad = secret[:-1]
    assert re.fullmatch(r"[A-Za-z0-9+/]{43}", missing_pad)
    whitespace = f"{secret[:20]} {secret[21:]}"
    assert whitespace[20] == " "
    assert not whitespace.startswith(" ")
    assert not whitespace.endswith(" ")
    return [
        pytest.param(None, id="none"),
        pytest.param("", id="empty"),
        pytest.param(secret + "\r\n", id="crlf"),
        pytest.param(secret + "\n\n", id="two-lfs"),
        pytest.param(urlsafe, id="urlsafe"),
        pytest.param(missing_pad, id="missing-pad"),
        pytest.param(whitespace, id="whitespace"),
        pytest.param(encoded_31, id="thirty-one-bytes"),
    ]


def test_load_ci_secret_signer_takes_only_the_secret() -> None:
    parameters = inspect.signature(load_ci_secret_signer).parameters
    assert list(parameters) == ["secret"]
    assert "directory" not in parameters


def test_load_ci_secret_signer_signs_standard_secret_and_one_lf() -> None:
    secret = _standard_secret()
    signer = load_ci_secret_signer(secret)
    signature = signer.sign(b"assay")
    assert isinstance(signature, bytes)
    assert len(signature) == 64
    public_key = signer.public_key()
    assert isinstance(public_key, bytes)
    assert len(public_key) == 32
    assert isinstance(signer.key_id, str)
    assert signer.key_id != ""
    with_lf = load_ci_secret_signer(secret + "\n")
    assert with_lf.key_id == signer.key_id


@pytest.mark.parametrize("secret", _invalid_secrets())
def test_load_ci_secret_signer_rejects_unavailable_secret(secret: object) -> None:
    with pytest.raises(RuntimeConfigurationFailure) as caught:
        load_ci_secret_signer(secret)
    error = caught.value
    assert error.code == "signer_unavailable"
    assert error.detail.context["backend"] == "ci_secret"
