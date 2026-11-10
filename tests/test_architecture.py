"""Structural rules for the package: one home per concern and one import direction.

Do not weaken these rules to get a change through. If a rule is wrong, change it on its own.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = "ntad"
PACKAGE_DIR = Path(__file__).resolve().parents[1] / "src" / PACKAGE

# A module may import only modules that come before it.
IMPORT_ORDER = (
    "contracts",
    "integrity",
    "registry",
    "config",
    "manifest",
    "flows",
    "features",
    "detectors",
    "alerts",
    "narrative",
    "llm",
    "evaluation",
    "pipeline",
    "cli",
)

# Standard-library and third-party modules that only one home may import.
SINGLE_HOME_IMPORTS: dict[str, frozenset[str]] = {
    "hashlib": frozenset({"contracts", "integrity"}),
    "socket": frozenset({"llm"}),
    "ssl": frozenset({"llm"}),
    "http.client": frozenset({"llm"}),
    "urllib.request": frozenset({"llm"}),
    "requests": frozenset({"llm"}),
    "httpx": frozenset({"llm"}),
    "aiohttp": frozenset({"llm"}),
}

ENVIRONMENT_HOME = "config"
SHARED_NAMES_ALLOWED = frozenset({"main"})


def _imported_modules(tree: ast.AST) -> list[str]:
    """Return the dotted names of every module imported anywhere in the tree."""
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.append(node.module)
            if node.module == PACKAGE:
                found.extend(f"{PACKAGE}.{alias.name}" for alias in node.names)
    return found


def _matches(imported: str, restricted: str) -> bool:
    return imported == restricted or imported.startswith(restricted + ".")


def layering_violations(module: str, source: str) -> list[str]:
    """Return a message for each import in ``module`` that breaks the import order."""
    if module == "__init__":
        return []
    if module not in IMPORT_ORDER:
        return [f"{module}: not in IMPORT_ORDER. Add it there first."]
    own_rank = IMPORT_ORDER.index(module)
    problems = []
    for imported in _imported_modules(ast.parse(source)):
        parts = imported.split(".")
        if parts[0] != PACKAGE or len(parts) < 2 or parts[1] == module:
            continue
        target = parts[1]
        if target in IMPORT_ORDER and IMPORT_ORDER.index(target) > own_rank:
            problems.append(f"{module} imports {PACKAGE}.{target}, which is a later stage")
    return problems


def single_home_violations(module: str, source: str) -> list[str]:
    """Return a message for each restricted import or environment read outside its home."""
    tree = ast.parse(source)
    problems = [
        f"{module} imports {imported}; only {sorted(homes)} may"
        for imported in _imported_modules(tree)
        for restricted, homes in SINGLE_HOME_IMPORTS.items()
        if _matches(imported, restricted) and module not in homes
    ]
    if module != ENVIRONMENT_HOME:
        for node in ast.walk(tree):
            reads_env = (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "os"
                and node.attr in {"environ", "getenv"}
            )
            if reads_env:
                problems.append(
                    f"{module} reads the environment; only {PACKAGE}.{ENVIRONMENT_HOME} may"
                )
    return problems


def public_names(source: str) -> list[str]:
    """Return the names of public top-level functions and classes."""
    definitions = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    return [
        node.name
        for node in ast.parse(source).body
        if isinstance(node, definitions) and not node.name.startswith("_")
    ]


def _module_name(path: Path) -> str:
    return path.relative_to(PACKAGE_DIR).parts[0].removesuffix(".py")


def _sources() -> list[tuple[str, Path, str]]:
    return [
        (_module_name(path), path, path.read_text(encoding="utf-8"))
        for path in sorted(PACKAGE_DIR.rglob("*.py"))
    ]


def test_package_was_found() -> None:
    assert len(_sources()) >= 4


def test_imports_follow_the_module_order() -> None:
    problems = [p for module, _, source in _sources() for p in layering_violations(module, source)]
    assert not problems, "\n".join(problems)


def test_restricted_concerns_stay_in_their_home_module() -> None:
    problems = [
        p for module, _, source in _sources() for p in single_home_violations(module, source)
    ]
    assert not problems, "\n".join(problems)


def test_public_names_are_unique_across_modules() -> None:
    seen: dict[str, Path] = {}
    duplicates = []
    for _, path, source in _sources():
        for name in public_names(source):
            if name in SHARED_NAMES_ALLOWED:
                continue
            if name in seen:
                duplicates.append(f"{name}: {seen[name].name} and {path.name}")
            seen[name] = path
    assert not duplicates, "same public name defined twice:\n" + "\n".join(duplicates)


# The checks below prove the rules above actually detect violations.


@pytest.mark.parametrize(
    ("module", "source"),
    [
        ("flows", "from ntad.alerts import x"),
        ("flows", "import ntad.pipeline"),
        ("contracts", "from ntad import integrity"),
        ("brand_new_module", "import json"),
    ],
)
def test_layering_rule_detects_violations(module: str, source: str) -> None:
    assert layering_violations(module, source)


@pytest.mark.parametrize(
    ("module", "source"),
    [
        ("flows", "from ntad.contracts import FlowKey"),
        ("detectors", "from ntad.detectors.base import helper"),
        ("cli", "import ntad.pipeline\nimport json"),
    ],
)
def test_layering_rule_accepts_valid_imports(module: str, source: str) -> None:
    assert not layering_violations(module, source)


@pytest.mark.parametrize(
    ("module", "source"),
    [
        ("features", "import hashlib"),
        ("flows", "from hashlib import sha256"),
        ("narrative", "import urllib.request"),
        ("alerts", "def f():\n    import requests"),
        ("flows", "import os\nx = os.environ['A']"),
        ("flows", "import os\nx = os.getenv('A')"),
    ],
)
def test_single_home_rule_detects_violations(module: str, source: str) -> None:
    assert single_home_violations(module, source)


@pytest.mark.parametrize(
    ("module", "source"),
    [
        ("integrity", "import hashlib"),
        ("llm", "import httpx"),
        ("narrative", "import urllib.parse"),
        ("config", "import os\nx = os.environ.get('A')"),
    ],
)
def test_single_home_rule_accepts_the_home_module(module: str, source: str) -> None:
    assert not single_home_violations(module, source)


def test_public_names_ignores_private_and_nested_definitions() -> None:
    source = "def a(): ...\ndef _b(): ...\nclass C:\n    def method(self): ...\n"
    assert public_names(source) == ["a", "C"]
