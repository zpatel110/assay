from pathlib import Path

import pytest

TESTS_ROOT = Path(__file__).parent
TAXONOMY_DIRECTORIES = {
    "unit": pytest.mark.unit,
    "integration": pytest.mark.integration,
    "conformance": pytest.mark.conformance,
    "scenarios": pytest.mark.scenario,
    "live": pytest.mark.live,
}


def pytest_configure(config: pytest.Config) -> None:
    # Required so unit/ and integration/ can carry the same module basename.
    config.option.importmode = "importlib"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        try:
            directory = item.path.relative_to(TESTS_ROOT).parts[0]
        except ValueError:
            continue
        marker = TAXONOMY_DIRECTORIES.get(directory)
        if marker is not None:
            item.add_marker(marker)
