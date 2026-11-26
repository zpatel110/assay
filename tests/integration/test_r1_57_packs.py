"""R1-57 built-in business-ops and applied-science packs."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from assay._internal.cel import CelExprCheckRunner
from assay.actors import Actor
from assay.config.models import ConfigLayers
from assay.contract.dod import NormalizedRegistration, TemplateReference
from assay.contract.normalize import PackageTemplateRegistry, normalize_task_file

DOD_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "contract" / "dod"
SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src" / "assay"
_RECORDED_AT = datetime(2026, 11, 15, 8, tzinfo=UTC)
_FORBIDDEN_PRODUCT_TEXT = (
    "billing-dispute",
    "churn-experiment",
    "business-ops",
    "applied-science",
)


def _read_fixture(name: str) -> str:
    return (DOD_FIXTURES / name).read_text(encoding="utf-8")


def _normalize(document: str) -> NormalizedRegistration:
    return normalize_task_file(
        document,
        task_id_override=None,
        actor=Actor(kind="human", id="owner"),
        next_version=1,
        recorded_at=_RECORDED_AT,
        template_registry=PackageTemplateRegistry(),
        config_layers=ConfigLayers(),
        runner=CelExprCheckRunner(),
    )


@pytest.mark.parametrize(
    ("ref", "task_type", "work_type", "non_gating_kpi"),
    [
        ("packs/software/delivery@1", "software-change", None, False),
        ("packs/software/discovery@1", "software-discovery", "discovery", False),
        ("packs/business-ops/billing-dispute@1", "billing-dispute", None, False),
        (
            "packs/applied-science/churn-experiment@1",
            "churn-experiment",
            "discovery",
            True,
        ),
    ],
)
def test_builtin_pack_resolves(
    ref: str,
    task_type: str,
    work_type: str | None,
    non_gating_kpi: bool,
) -> None:
    resolved = PackageTemplateRegistry().resolve(TemplateReference.from_string(ref))
    document = resolved.document
    assert resolved.source == "builtin"
    assert document.task is None
    assert document.task_type == task_type
    if work_type is not None:
        assert document.work_type == work_type
    if non_gating_kpi:
        matches = [
            criterion
            for criterion in document.dod.criteria
            if criterion.id == "kpi-target"
        ]
        assert len(matches) == 1
        assert matches[0].gating is False


def test_shorthand_fixture_normalizes() -> None:
    registration = _normalize(_read_fixture("ad-5.2-shorthand.yaml"))
    assert isinstance(registration, NormalizedRegistration)


def test_billing_dispute_fixture_uses_builtin_standard() -> None:
    billing = _normalize(_read_fixture("sa-s2-billing-dispute.yaml"))
    assert billing.task.task_type == "billing-dispute"
    assert billing.standard.ref == "packs/business-ops/billing-dispute"


def test_applied_science_fixture_keeps_non_gating_kpi() -> None:
    science = _normalize(_read_fixture("sa-s3-applied-science.yaml"))
    assert science.task.task_type == "churn-experiment"
    assert science.task.work_type == "discovery"
    matches = [
        criterion for criterion in science.dod.criteria if criterion.id == "kpi-target"
    ]
    assert len(matches) == 1
    assert matches[0].gating is False


def test_domain_identifiers_stay_out_of_product_python() -> None:
    paths = sorted(SOURCE_ROOT.rglob("*.py"))
    assert paths
    for path in paths:
        text = path.read_text(encoding="utf-8")
        for token in _FORBIDDEN_PRODUCT_TEXT:
            assert token not in text, f"{path} contains {token}"
