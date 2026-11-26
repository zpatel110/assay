import importlib.util
import tomllib
from email.message import Message
from importlib import metadata
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKER = REPO_ROOT / "scripts" / "check_dependency_licenses.py"
PYPROJECT = REPO_ROOT / "pyproject.toml"


class FakeDistribution:
    def __init__(
        self,
        name: str,
        license_text: str | None = "MIT",
        *,
        requires: list[str] | None = None,
        extras: tuple[str, ...] = (),
        license_file: Path | None = None,
    ) -> None:
        self.metadata = Message()
        self.metadata["Name"] = name
        if license_text is not None:
            self.metadata["License-Expression"] = license_text
        if license_file is not None:
            self.metadata["License-File"] = license_file.name
        for extra in extras:
            self.metadata["Provides-Extra"] = extra
        self.requires = requires
        self.files = (
            [metadata.PackagePath(str(license_file))]
            if license_file is not None
            else []
        )

    @staticmethod
    def locate_file(path: metadata.PackagePath) -> Path:
        return Path(path)


def _load_checker() -> ModuleType:
    spec = importlib.util.spec_from_file_location("dependency_license_checker", CHECKER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_license_checker_dependency_is_declared_directly() -> None:
    project = tomllib.loads(PYPROJECT.read_text("utf-8"))
    dev_dependencies = project["dependency-groups"]["dev"]

    assert any(
        requirement.partition(">=")[0] == "packaging"
        for requirement in dev_dependencies
    )


@pytest.mark.parametrize(
    "license_text",
    ["MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0"],
)
def test_classifier_allows_the_td28_license_families(license_text: str) -> None:
    checker = _load_checker()
    assert checker.is_allowed_license("ordinary-package", license_text)


def test_classifier_rejects_a_disallowed_license() -> None:
    checker = _load_checker()
    assert not checker.is_allowed_license("copyleft-package", "GPL-3.0-only")


@pytest.mark.parametrize(
    ("package_name", "license_text"),
    [
        ("typing_extensions", "PSF-2.0"),
        ("shellingham", "ISC"),
        ("cffi", "MIT-0"),
    ],
)
def test_classifier_allows_the_reviewed_exceptions(
    package_name: str, license_text: str
) -> None:
    checker = _load_checker()
    assert checker.is_allowed_license(package_name, license_text)


def test_reviewed_exception_list_is_exact() -> None:
    checker = _load_checker()
    assert checker._REVIEWED_EXCEPTIONS == {
        "typing-extensions": "PSF-2.0",
        "shellingham": "ISC",
        "cffi": "MIT-0",
    }


def test_classifier_does_not_allow_mit_zero_generically() -> None:
    checker = _load_checker()
    assert not checker.is_allowed_license("fourth-helper", "MIT-0")


def test_checker_rejects_a_disallowed_transitive_dependency(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    checker = _load_checker()
    distributions = [
        FakeDistribution("assay", requires=["unsafe-helper>=1"]),
        FakeDistribution("unsafe-helper", "GPL-3.0-only"),
    ]
    monkeypatch.setattr(checker.metadata, "distributions", lambda: distributions)

    assert checker.main() == 1
    assert "unsafe-helper: GPL-3.0-only" in capsys.readouterr().err


def test_checker_rejects_missing_license_metadata(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    checker = _load_checker()
    distributions = [FakeDistribution("assay", None)]
    monkeypatch.setattr(checker.metadata, "distributions", lambda: distributions)

    assert checker.main() == 1
    assert "assay: <missing licence metadata>" in capsys.readouterr().err


def test_checker_classifies_a_bundled_apache_license(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    checker = _load_checker()
    license_file = tmp_path / "LICENSE"
    license_file.write_text(
        "Apache License\nVersion 2.0, January 2004\n"
        "http://www.apache.org/licenses/\n"
        "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n",
        "utf-8",
    )
    distributions = [
        FakeDistribution(
            "assay",
            requires=["cel-expr-python==0.1.4"],
        ),
        FakeDistribution("cel-expr-python", None, license_file=license_file),
    ]
    monkeypatch.setattr(checker.metadata, "distributions", lambda: distributions)

    assert checker.main() == 0
    assert "Dependency licences allowed: 2 runtime packages." in capsys.readouterr().out


def test_checker_rejects_an_unrecognized_bundled_license(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    checker = _load_checker()
    license_file = tmp_path / "LICENSE"
    license_file.write_text("Custom proprietary terms\n", "utf-8")
    distributions = [
        FakeDistribution("assay", requires=["unknown-helper==1"]),
        FakeDistribution("unknown-helper", None, license_file=license_file),
    ]
    monkeypatch.setattr(checker.metadata, "distributions", lambda: distributions)

    assert checker.main() == 1
    assert "unknown-helper: <missing licence metadata>" in capsys.readouterr().err


def test_checker_rejects_a_missing_root_distribution(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    checker = _load_checker()
    monkeypatch.setattr(checker.metadata, "distributions", list)

    assert checker.main() == 1
    assert "assay" in capsys.readouterr().err


def test_checker_rejects_an_applicable_missing_requirement(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    checker = _load_checker()
    distributions = [
        FakeDistribution(
            "assay",
            requires=["missing-helper>=1; implementation_name != 'extra'"],
        )
    ]
    monkeypatch.setattr(checker.metadata, "distributions", lambda: distributions)

    assert checker.main() == 1
    assert "missing-helper" in capsys.readouterr().err


def test_checker_traverses_every_assay_extra(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    checker = _load_checker()
    distributions = [
        FakeDistribution(
            "assay",
            requires=["extra-helper>=1; extra == 'anthropic'"],
            extras=("anthropic",),
        ),
        FakeDistribution("extra-helper", "GPL-3.0-only"),
    ]
    monkeypatch.setattr(checker.metadata, "distributions", lambda: distributions)

    assert checker.main() == 1
    assert "extra-helper: GPL-3.0-only" in capsys.readouterr().err
