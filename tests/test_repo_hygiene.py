"""Portfolio-facing repository hygiene checks."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tomllib


FORBIDDEN_REPOSITORY_REFERENCES = (
    "identity_lifecycle_lab",
    "identity-lifecycle-lab",
    "/Users/",
)

EXCLUDED_SCAN_PATHS = {
    Path("tests/test_repo_hygiene.py"),
}

TRACKED_RUNTIME_ARTIFACT_SUFFIXES = (
    ".db",
    ".sqlite3",
)


def _tracked_files(project_root: Path) -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files"],
        cwd=project_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return [Path(line) for line in result.stdout.splitlines() if line]


def test_tracked_text_files_do_not_expose_legacy_branding_or_local_paths(project_root: Path) -> None:
    violations: dict[str, list[str]] = {}

    for relative_path in _tracked_files(project_root):
        if relative_path in EXCLUDED_SCAN_PATHS:
            continue

        file_path = project_root / relative_path
        if not file_path.is_file():
            continue

        try:
            content = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        matches = [token for token in FORBIDDEN_REPOSITORY_REFERENCES if token in content]
        if matches:
            violations[str(relative_path)] = matches

    assert not violations, f"Tracked files contain legacy or local-only references: {violations}"


def test_repository_has_no_tracked_runtime_or_packaging_artifacts(project_root: Path) -> None:
    tracked = _tracked_files(project_root)

    violations = [
        str(path)
        for path in tracked
        if (
            path.name != ".gitkeep"
            and path.parts[:1] == ("state",)
            and path.suffix in TRACKED_RUNTIME_ARTIFACT_SUFFIXES
        )
        or ".egg-info" in path.parts
    ]

    assert not violations, f"Tracked runtime or packaging artifacts remain in version control: {violations}"


def test_pyproject_exposes_descartes_package_metadata(project_root: Path) -> None:
    payload = tomllib.loads((project_root / "pyproject.toml").read_text(encoding="utf-8"))

    assert payload["project"]["name"] == "descartes"
    assert payload["project"]["scripts"] == {
        "descartes": "descartes.cli:main",
        "descartes-web": "descartes.web:main",
        "descartes-worker": "descartes.worker:main",
        "descartes-scheduler": "descartes.scheduler:main",
    }
    assert payload["tool"]["setuptools"]["package-data"]["descartes"] == [
        "templates/*.html",
        "static/*.css",
        "static/*.js",
    ]
