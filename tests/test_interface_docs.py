"""Documentation drift protection for interface inventories."""

from __future__ import annotations

import argparse
import ast
import re
from pathlib import Path

import yaml

from descartes.cli import build_parser
from descartes.web import create_app


HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
ROUTE_ROW_PATTERN = re.compile(r"^\| `(GET|POST|PUT|PATCH|DELETE)` \| `([^`]+)` \|", re.MULTILINE)
COMMAND_ROW_PATTERN = re.compile(r"^\| `([a-z0-9-]+)` \|", re.MULTILINE)
SERVICE_DOC_PATTERN = re.compile(r"^(?:### |\| )`([a-z_][a-z0-9_]*)\([^`]*\)`", re.MULTILINE)
COMMAND_DOC_ROW_PATTERN = re.compile(
    r"^\| `(?P<command>[a-z0-9-]+)` \| (?P<purpose>.*?) \| (?P<inputs>.*?) \| (?P<output>.*?) \| (?P<related>.*?) \|$",
    re.MULTILINE,
)
ROUTE_DOC_ROW_PATTERN = re.compile(
    r"^\| `(?P<method>GET|POST|PUT|PATCH|DELETE)` \| `(?P<path>[^`]+)` \| (?P<purpose>.*?) \| (?P<inputs>.*?) \| (?P<response>.*?) \| (?P<csrf>Yes\.?|No\.?) \| (?P<intended>.*?) \| (?P<stability>.*?) \| (?P<related>.*?) \|$",
    re.MULTILINE,
)
TOKEN_PATTERN = re.compile(r"`([a-zA-Z0-9_.:-]+)`")
PARAM_TOKEN_PATTERN = re.compile(r"`([a-z_][a-z0-9_]*)`")
PATH_PLACEHOLDER_PATTERN = re.compile(r"<(?:[^:>]+:)?([^>]+)>")
LABEL_BOUNDARY_PATTERN = r"(?=(?:Path params?:|Query params?:|Form fields:|$))"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _sorted_mapping_repr(mapping: dict[str, set[str]]) -> dict[str, list[str]]:
    return {key: sorted(value) for key, value in sorted(mapping.items())}


def _docs_paths(project_root: Path) -> tuple[Path, Path, Path]:
    return (
        project_root / "docs" / "interface-inventory.md",
        project_root / "docs" / "service-api.md",
        project_root / "docs" / "openapi.yaml",
    )


def _documented_routes(api_doc: str) -> set[tuple[str, str]]:
    return {(match.group(1), match.group(2)) for match in ROUTE_ROW_PATTERN.finditer(api_doc)}


def _documented_commands(api_doc: str) -> set[str]:
    commands = {match.group(1) for match in COMMAND_ROW_PATTERN.finditer(api_doc)}
    return {command for command in commands if command.upper() not in HTTP_METHODS}


def _documented_service_methods(service_doc: str) -> set[str]:
    return {match.group(1) for match in SERVICE_DOC_PATTERN.finditer(service_doc)}


def _documented_command_flags(api_doc: str) -> dict[str, set[str]]:
    commands: dict[str, set[str]] = {}
    for match in COMMAND_DOC_ROW_PATTERN.finditer(api_doc):
        command = match.group("command")
        if command.upper() in HTTP_METHODS:
            continue
        commands[command] = {
            token
            for token in TOKEN_PATTERN.findall(match.group("inputs"))
            if token.startswith("--")
        }
    return commands


def _label_tokens(text: str, label_pattern: str) -> set[str]:
    match = re.search(rf"{label_pattern}: (?P<body>.*?){LABEL_BOUNDARY_PATTERN}", text)
    if not match:
        return set()
    return set(PARAM_TOKEN_PATTERN.findall(match.group("body")))


def _documented_route_inputs(api_doc: str) -> dict[tuple[str, str], dict[str, object]]:
    routes: dict[tuple[str, str], dict[str, object]] = {}
    for match in ROUTE_DOC_ROW_PATTERN.finditer(api_doc):
        method = match.group("method")
        path = match.group("path")
        inputs = match.group("inputs")
        routes[(method, path)] = {
            "path": _label_tokens(inputs, r"Path params?"),
            "query": _label_tokens(inputs, r"Query params?"),
            "form": _label_tokens(inputs, r"Form fields"),
            "csrf": match.group("csrf").rstrip("."),
        }
    return routes


def _cli_commands() -> set[str]:
    parser = build_parser()
    subparsers = next(
        action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
    )
    return set(subparsers.choices)


def _cli_command_flags() -> dict[str, set[str]]:
    parser = build_parser()
    subparsers = next(
        action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
    )
    command_flags: dict[str, set[str]] = {}
    for command, subparser in subparsers.choices.items():
        flags = {
            option
            for action in subparser._actions
            for option in action.option_strings
            if option.startswith("--") and option != "--help"
        }
        command_flags[command] = flags
    return command_flags


def _http_routes(*, config_dir: Path, database_path: Path) -> set[tuple[str, str]]:
    app = create_app(config_dir=config_dir, database_path=database_path, secret_key="docs-test-secret")
    routes = set()
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            routes.add((method, rule.rule))
    return routes


def _ui_http_routes(*, config_dir: Path, database_path: Path) -> set[tuple[str, str]]:
    return {
        route
        for route in _http_routes(config_dir=config_dir, database_path=database_path)
        if not route[1].startswith("/api/v1")
    }


def _api_http_routes(*, config_dir: Path, database_path: Path) -> set[tuple[str, str]]:
    return {
        (method, _openapi_style_path(path))
        for method, path in _http_routes(config_dir=config_dir, database_path=database_path)
        if path.startswith("/api/v1")
    }


def _http_route_inputs(project_root: Path) -> dict[tuple[str, str], dict[str, set[str]]]:
    source = _read(project_root / "src" / "descartes" / "web.py")
    source += "\n" + _read(project_root / "src" / "descartes" / "interfaces" / "portal.py")
    module = ast.parse(source)
    routes: dict[tuple[str, str], dict[str, set[str]]] = {}

    for node in ast.walk(module):
        if not isinstance(node, ast.FunctionDef):
            continue
        decorators = [
            decorator
            for decorator in node.decorator_list
            if isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and isinstance(decorator.func.value, ast.Name)
            and decorator.func.value.id in {"app", "portal"}
            and decorator.func.attr in {"get", "post", "put", "patch", "delete"}
            and decorator.args
            and isinstance(decorator.args[0], ast.Constant)
            and isinstance(decorator.args[0].value, str)
        ]
        if not decorators:
            continue

        query_params: set[str] = set()
        form_fields: set[str] = set()
        for inner in ast.walk(node):
            if not isinstance(inner, ast.Call) or not isinstance(inner.func, ast.Attribute):
                continue
            base = inner.func.value
            if (
                isinstance(base, ast.Attribute)
                and isinstance(base.value, ast.Name)
                and base.value.id == "request"
                and base.attr in {"args", "form"}
                and inner.func.attr == "get"
                and inner.args
                and isinstance(inner.args[0], ast.Constant)
                and isinstance(inner.args[0].value, str)
            ):
                if base.attr == "args":
                    query_params.add(inner.args[0].value)
                else:
                    form_fields.add(inner.args[0].value)

        for decorator in decorators:
            method = decorator.func.attr.upper()
            path = decorator.args[0].value
            if path.startswith("/api/v1/"):
                continue
            routes[(method, path)] = {
                "path": set(PATH_PLACEHOLDER_PATTERN.findall(path)),
                "query": set(query_params),
                "form": set(form_fields),
            }
    return routes


def _documented_openapi_routes(openapi_doc: str) -> set[tuple[str, str]]:
    payload = yaml.safe_load(openapi_doc)
    paths = payload.get("paths", {}) if isinstance(payload, dict) else {}
    documented = set()
    for path, operations in paths.items():
        if not isinstance(operations, dict):
            continue
        for method in operations:
            if method.upper() in HTTP_METHODS:
                documented.add((method.upper(), path))
    return documented


def _openapi_style_path(path: str) -> str:
    return PATH_PLACEHOLDER_PATTERN.sub(r"{\1}", path)


def _public_service_methods(project_root: Path) -> set[str]:
    source = _read(project_root / "src" / "descartes" / "application" / "service.py")
    module = ast.parse(source)
    for node in module.body:
        if isinstance(node, ast.ClassDef) and node.name == "IdentityLifecycleService":
            return {
                item.name
                for item in node.body
                if isinstance(item, ast.FunctionDef) and not item.name.startswith("_")
            }
    raise AssertionError("IdentityLifecycleService definition was not found.")


def test_api_doc_tracks_cli_command_inventory(project_root: Path) -> None:
    interface_doc_path, _, _ = _docs_paths(project_root)
    documented = _documented_commands(_read(interface_doc_path))
    actual = _cli_commands()

    assert documented == actual, (
        "docs/interface-inventory.md command inventory is out of sync with src/descartes/cli.py. "
        f"Documented={sorted(documented)} actual={sorted(actual)}"
    )


def test_api_doc_tracks_cli_command_flags(project_root: Path) -> None:
    interface_doc_path, _, _ = _docs_paths(project_root)
    documented = _documented_command_flags(_read(interface_doc_path))
    actual = _cli_command_flags()

    assert documented == actual, (
        "docs/interface-inventory.md CLI flag documentation is out of sync with src/descartes/cli.py. "
        f"Documented={_sorted_mapping_repr(documented)} "
        f"actual={_sorted_mapping_repr(actual)}"
    )


def test_api_doc_tracks_http_route_inventory(
    project_root: Path,
    config_dir: Path,
    database_path: Path,
) -> None:
    interface_doc_path, _, _ = _docs_paths(project_root)
    documented = _documented_routes(_read(interface_doc_path))
    actual = _ui_http_routes(config_dir=config_dir, database_path=database_path)

    assert documented == actual, (
        "docs/interface-inventory.md route inventory is out of sync with src/descartes/web.py. "
        f"Documented={sorted(documented)} actual={sorted(actual)}"
    )


def test_api_doc_tracks_http_route_inputs(project_root: Path) -> None:
    interface_doc_path, _, _ = _docs_paths(project_root)
    documented = _documented_route_inputs(_read(interface_doc_path))
    actual = _http_route_inputs(project_root)

    assert set(documented) == set(actual), (
        "docs/interface-inventory.md route input documentation is out of sync with src/descartes/web.py. "
        f"Documented routes={sorted(documented)} actual routes={sorted(actual)}"
    )

    for route, actual_inputs in sorted(actual.items()):
        documented_inputs = documented[route]
        expected_form = set(actual_inputs["form"])
        expected_csrf = "Yes" if route[0] in STATE_CHANGING_METHODS else "No"
        if expected_csrf == "Yes":
            expected_form.add("_csrf_token")

        assert documented_inputs["path"] == actual_inputs["path"], (
            f"docs/interface-inventory.md path params are out of sync for route {route}. "
            f"Documented={sorted(documented_inputs['path'])} actual={sorted(actual_inputs['path'])}"
        )
        assert documented_inputs["query"] == actual_inputs["query"], (
            f"docs/interface-inventory.md query params are out of sync for route {route}. "
            f"Documented={sorted(documented_inputs['query'])} actual={sorted(actual_inputs['query'])}"
        )
        assert documented_inputs["form"] == expected_form, (
            f"docs/interface-inventory.md form fields are out of sync for route {route}. "
            f"Documented={sorted(documented_inputs['form'])} actual={sorted(expected_form)}"
        )
        assert documented_inputs["csrf"] == expected_csrf, (
            f"docs/interface-inventory.md CSRF flag is out of sync for route {route}. "
            f"Documented={documented_inputs['csrf']} actual={expected_csrf}"
        )


def test_openapi_doc_tracks_api_route_inventory(
    project_root: Path,
    config_dir: Path,
    database_path: Path,
) -> None:
    _, _, openapi_doc_path = _docs_paths(project_root)
    documented = _documented_openapi_routes(_read(openapi_doc_path))
    actual = _api_http_routes(config_dir=config_dir, database_path=database_path)

    assert documented == actual, (
        "docs/openapi.yaml route inventory is out of sync with the registered /api/v1 routes. "
        f"Documented={sorted(documented)} actual={sorted(actual)}"
    )


def test_openapi_doc_does_not_double_prefix_versioned_paths(project_root: Path) -> None:
    _, _, openapi_doc_path = _docs_paths(project_root)
    payload = yaml.safe_load(_read(openapi_doc_path))

    servers = payload.get("servers", []) if isinstance(payload, dict) else []
    paths = payload.get("paths", {}) if isinstance(payload, dict) else {}
    documented_paths = {path for path in paths if isinstance(path, str)}

    if any(path.startswith("/api/v1") for path in documented_paths):
        assert {server.get("url") for server in servers if isinstance(server, dict)} == {"/"}, (
            "docs/openapi.yaml uses versioned paths, so the OpenAPI server base must stay at '/'."
        )


def test_service_api_doc_tracks_public_service_methods(project_root: Path) -> None:
    _, service_doc_path, _ = _docs_paths(project_root)
    documented = _documented_service_methods(_read(service_doc_path))
    actual = _public_service_methods(project_root)

    assert documented == actual, (
        "docs/service-api.md documented method inventory is out of sync with "
        "src/descartes/application/service.py. "
        f"Documented={sorted(documented)} actual={sorted(actual)}"
    )
