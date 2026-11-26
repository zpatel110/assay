import importlib
from pathlib import Path

import assay

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "conventions"


def test_all_matches_public_imports_fixture() -> None:
    expected = (FIXTURES / "public_imports.txt").read_text("utf-8").split()
    assert len(assay.__all__) == len(set(assay.__all__))
    assert sorted(assay.__all__) == sorted(expected)


def test_exports_resolve_and_are_not_private() -> None:
    for name in assay.__all__:
        assert name == "__version__" or not name.startswith("_"), name
        value = getattr(assay, name)
        module = getattr(value, "__module__", None)
        if isinstance(value, type) and module is not None:
            assert module.startswith("assay."), (name, module)
            assert not any(part.startswith("_") for part in module.split(".")), (
                name,
                module,
            )
            assert getattr(importlib.import_module(module), value.__name__) is value


def test_star_import_exposes_exactly_all() -> None:
    namespace: dict[str, object] = {}
    exec("from assay import *", namespace)  # noqa: S102
    namespace.pop("__builtins__")
    assert set(namespace) == set(assay.__all__)
