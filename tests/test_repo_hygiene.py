"""Portfolio-facing repository hygiene checks."""

from __future__ import annotations

from pathlib import Path
import tomllib


PORTFOLIO_DOCS = (
    Path("README.md"),
    Path("architecture/decisions.md"),
    Path("docs/api.md"),
    Path("docs/interface-inventory.md"),
    Path("docs/service-api.md"),
    Path("scripts/review_walkthrough.sh"),
)

FORBIDDEN_PUBLIC_REFERENCES = (
    "identity_lifecycle_lab",
    "identity-lifecycle-lab",
    "/Users/",
)


def test_portfolio_docs_do_not_expose_legacy_branding_or_local_paths(project_root: Path) -> None:
    violations: dict[str, list[str]] = {}

    for relative_path in PORTFOLIO_DOCS:
        content = (project_root / relative_path).read_text(encoding="utf-8")
        matches = [token for token in FORBIDDEN_PUBLIC_REFERENCES if token in content]
        if matches:
            violations[str(relative_path)] = matches

    assert not violations, f"Portfolio docs contain legacy or local-only references: {violations}"


def test_pyproject_exposes_descartes_package_metadata(project_root: Path) -> None:
    payload = tomllib.loads((project_root / "pyproject.toml").read_text(encoding="utf-8"))

    assert payload["project"]["name"] == "descartes"
    assert payload["project"]["scripts"] == {
        "descartes": "descartes.cli:main",
        "descartes-web": "descartes.web:main",
    }
    assert payload["tool"]["setuptools"]["package-data"]["descartes"] == [
        "templates/*.html",
        "static/*.css",
        "static/*.js",
    ]
