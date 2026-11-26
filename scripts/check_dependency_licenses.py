"""Fail when an installed Assay runtime dependency violates TD-28."""

from __future__ import annotations

import re
import sys
from importlib import metadata

from packaging.requirements import InvalidRequirement, Requirement

_ALLOWED_LICENSES = frozenset({"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0"})
_REVIEWED_EXCEPTIONS = {
    "typing-extensions": "PSF-2.0",
    "shellingham": "ISC",
    "cffi": "MIT-0",
}
_LICENSE_ALIASES = {
    "mit license": "MIT",
    "apache software license": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "bsd license": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "isc license": "ISC",
}
_CLASSIFIER_LICENSES = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
}
_EXPRESSION_SEPARATOR = re.compile(r"\s+(?:AND|OR)\s+", re.IGNORECASE)
_LICENSE_FILE_LIMIT = 256 * 1024


def _license_from_text(text: str) -> str:
    normalized = text.replace("\r\n", "\n")
    if all(
        marker in normalized
        for marker in (
            "Apache License",
            "Version 2.0, January 2004",
            "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION",
        )
    ):
        return "Apache-2.0"
    if all(
        marker in normalized
        for marker in (
            "Permission is hereby granted, free of charge",
            'THE SOFTWARE IS PROVIDED "AS IS"',
        )
    ):
        return "MIT"
    if all(
        marker in normalized
        for marker in (
            "Redistribution and use in source and binary forms",
            "Neither the name",
            "THIS SOFTWARE IS PROVIDED",
        )
    ):
        return "BSD-3-Clause"
    if all(
        marker in normalized
        for marker in (
            "Redistribution and use in source and binary forms",
            "THIS SOFTWARE IS PROVIDED",
        )
    ):
        return "BSD-2-Clause"
    return ""


def _canonical_package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _license_identifiers(license_text: str) -> tuple[str, ...]:
    identifiers = []
    for part in _EXPRESSION_SEPARATOR.split(license_text.strip()):
        identifier = part.strip("() ")
        identifier = _LICENSE_ALIASES.get(identifier.lower(), identifier)
        if identifier:
            identifiers.append(identifier)
    return tuple(identifiers)


def is_allowed_license(package_name: str, license_text: str) -> bool:
    identifiers = _license_identifiers(license_text)
    exception = _REVIEWED_EXCEPTIONS.get(_canonical_package_name(package_name))
    if exception is not None:
        return identifiers == (exception,)
    return bool(identifiers) and all(
        identifier in _ALLOWED_LICENSES for identifier in identifiers
    )


def _declared_license(distribution: metadata.Distribution) -> str:
    for field in ("License-Expression", "License"):
        value = distribution.metadata.get(field)
        if value and value.strip():
            return value.strip()
    for classifier in distribution.metadata.get_all("Classifier") or []:
        if classifier in _CLASSIFIER_LICENSES:
            return _CLASSIFIER_LICENSES[classifier]
    declared_files = {
        value.rsplit("/", 1)[-1]
        for value in distribution.metadata.get_all("License-File") or []
    }
    for package_path in distribution.files or ():
        if str(package_path).rsplit("/", 1)[-1] not in declared_files:
            continue
        path = distribution.locate_file(package_path)
        try:
            if path.stat().st_size > _LICENSE_FILE_LIMIT:
                continue
            license_text = path.read_text("utf-8")
        except (OSError, UnicodeError):
            continue
        identifier = _license_from_text(license_text)
        if identifier:
            return identifier
    return ""


def _requirement_applies(
    requirement: Requirement, selected_extras: frozenset[str]
) -> bool:
    if requirement.marker is None:
        return True
    return any(
        requirement.marker.evaluate({"extra": extra})
        for extra in ("", *sorted(selected_extras))
    )


def _runtime_distributions() -> tuple[list[metadata.Distribution], list[str]]:
    installed = {
        _canonical_package_name(distribution.metadata["Name"]): distribution
        for distribution in metadata.distributions()
        if distribution.metadata.get("Name")
    }
    root = installed.get("assay")
    if root is None:
        return [], ["assay: distribution is not installed"]

    root_extras = frozenset(root.metadata.get_all("Provides-Extra") or ())
    pending = [("assay", root_extras)]
    seen: set[tuple[str, frozenset[str]]] = set()
    selected: dict[str, metadata.Distribution] = {}
    failures: set[str] = set()
    while pending:
        package_name, selected_extras = pending.pop()
        state = (package_name, selected_extras)
        if state in seen:
            continue
        seen.add(state)
        distribution = installed.get(package_name)
        if distribution is None:
            failures.add(f"{package_name}: distribution is not installed")
            continue
        selected[package_name] = distribution
        source_name = distribution.metadata["Name"]
        for requirement_text in distribution.requires or []:
            try:
                requirement = Requirement(requirement_text)
            except InvalidRequirement:
                failures.add(
                    f"{source_name}: invalid requirement metadata {requirement_text!r}"
                )
                continue
            if not _requirement_applies(requirement, selected_extras):
                continue
            dependency_name = _canonical_package_name(requirement.name)
            if dependency_name not in installed:
                failures.add(
                    f"{source_name}: required dependency {requirement.name} "
                    "is not installed"
                )
                continue
            pending.append((dependency_name, frozenset(requirement.extras)))
    return sorted(
        selected.values(),
        key=lambda distribution: distribution.metadata["Name"].lower(),
    ), sorted(failures)


def main() -> int:
    distributions, failures = _runtime_distributions()
    if not distributions:
        failures.append("No dependency distributions were scanned.")
    for distribution in distributions:
        package_name = distribution.metadata["Name"]
        license_text = _declared_license(distribution)
        if not is_allowed_license(package_name, license_text):
            failures.append(
                f"{package_name}: {license_text or '<missing licence metadata>'}"
            )
    if failures:
        print("Dependency licence check failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1
    print(f"Dependency licences allowed: {len(distributions)} runtime packages.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
