import ast
from collections.abc import Iterator
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "assay"
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "conventions"
DENYLIST = set((FIXTURES / "framework_import_denylist.txt").read_text("utf-8").split())


def _module_name(path: Path) -> str:
    parts = list(path.relative_to(SRC.parent).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _imports(path: Path) -> Iterator[str]:
    module = _module_name(path)
    package = module if path.name == "__init__.py" else module.rpartition(".")[0]
    for node in ast.walk(ast.parse(path.read_text("utf-8"), filename=str(path))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package.split(".")
                base = base[: len(base) - (node.level - 1)]
                target = ".".join([*base, node.module] if node.module else base)
            else:
                target = node.module or ""
            for alias in node.names:
                yield target if alias.name == "*" else f"{target}.{alias.name}"


def _sources() -> list[Path]:
    return sorted(SRC.rglob("*.py"))


def _is_cli(path: Path) -> bool:
    name = _module_name(path)
    return name == "assay.cli" or name.startswith("assay.cli.")


def test_scan_sees_the_package() -> None:
    names = {_module_name(p) for p in _sources()}
    assert {
        "assay",
        "assay.errors",
        "assay.results",
        "assay.actors",
        "assay.cli",
    } <= names


def test_non_cli_modules_import_no_denylisted_package() -> None:
    for path in _sources():
        if _is_cli(path):
            continue
        for target in _imports(path):
            assert target.split(".")[0] not in DENYLIST, (path, target)


def test_no_non_cli_module_imports_assay_cli() -> None:
    for path in _sources():
        if _is_cli(path):
            continue
        for target in _imports(path):
            assert target != "assay.cli" and not target.startswith("assay.cli."), (
                path,
                target,
            )


def test_cli_imports_only_composition_from_internal() -> None:
    allowed = "assay._internal.composition"
    for path in _sources():
        if not _is_cli(path):
            continue
        for target in _imports(path):
            if target == "assay._internal" or target.startswith("assay._internal."):
                assert target == allowed or target.startswith(allowed + "."), (
                    path,
                    target,
                )


def test_only_the_sqlite_store_package_imports_sqlite3() -> None:
    importers = {
        _module_name(path)
        for path in _sources()
        if any(target.split(".")[0] == "sqlite3" for target in _imports(path))
    }
    assert importers, "the built-in SQLite store must exist"
    assert all(
        name == "assay.store.sqlite" or name.startswith("assay.store.sqlite.")
        for name in importers
    ), importers
