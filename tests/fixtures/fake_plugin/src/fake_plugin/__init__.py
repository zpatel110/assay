"""A third-party plugin that imports no Assay internals."""

from __future__ import annotations


class DemoContext:
    @property
    def name(self) -> str:
        return "demo-context"

    def resolve(self, request: object) -> object:
        return request

    def close(self) -> None:
        return None


class DemoResolver:
    @property
    def name(self) -> str:
        return "demo-resolver"

    @property
    def version(self) -> str:
        return "1"

    @property
    def schemes(self) -> tuple[str, ...]:
        return ("demo",)

    def matches(self, ref: object, source: object) -> bool:
        del ref, source
        return False

    def resolve(self, request: object) -> object:
        return request


class DemoExtractor:
    @property
    def media_types(self) -> tuple[str, ...]:
        return ("application/x-demo",)

    def extract(self, request: object) -> object:
        return request


class DemoJudge:
    @property
    def name(self) -> str:
        return "demo-judge"


def context_factory() -> DemoContext:
    return DemoContext()


def resolver_factory() -> DemoResolver:
    return DemoResolver()


def extractor_factory() -> DemoExtractor:
    return DemoExtractor()


class JsonOverlap:
    @property
    def media_types(self) -> tuple[str, ...]:
        return ("application/json",)

    def extract(self, request: object) -> object:
        return request


def json_extractor() -> JsonOverlap:
    return JsonOverlap()


def judge_factory() -> DemoJudge:
    return DemoJudge()


class DemoRunner:
    @property
    def name(self) -> str:
        return "demo-runner"

    @property
    def version(self) -> str:
        return "1"

    @property
    def artifact_versions(self) -> tuple[str, ...]:
        return ("1",)

    def compile(self, source: object, environment: object) -> object:
        del source, environment
        return None

    def check_compatibility(self, artifact: object) -> object:
        return artifact

    def execute(self, artifact: object, inputs: object) -> object:
        del inputs
        return artifact


class DemoSigner:
    @property
    def key_id(self) -> str:
        return "demo-signer"

    def unlock(self, secret: object) -> None:
        del secret

    def public_key(self) -> bytes:
        return b""

    def sign(self, payload: bytes) -> bytes:
        return payload


class DemoStore:
    def __init__(self, request: object) -> None:
        self.request = request

    def append(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        return None

    def compare_and_append(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        return None

    def events(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        return ()

    def get(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        return None

    def query(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        return ()

    def rebuild(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        return None

    def backup(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        return None


def runner_factory() -> DemoRunner:
    return DemoRunner()


def signer_factory() -> DemoSigner:
    return DemoSigner()


def store_factory(request: object) -> DemoStore:
    return DemoStore(request)
