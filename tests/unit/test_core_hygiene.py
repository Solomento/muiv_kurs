"""Core source-purity and import-boundary gate for ``authsvc.core`` (marker ``hygiene``).

Run on its own with ``pytest -m hygiene``. This file is one of the two enforcement points
for the purity of the core package (the other being the ruff rule config in
``pyproject.toml``), so it must be runnable as its own gate.

Scope, stated exactly: every check in this file scans **the core package only**
(``src/authsvc/core``). Nothing here is enforced for the rest of the application; a
whole-application gate is a later, separately assigned piece of work and no claim is made
about it here.

What is enforced, by AST scan of the shipped source rather than by importing it:

* only declared standard-library modules are imported by absolute name;
* relative imports are resolved against ``authsvc.core`` and rejected when they escape it,
  so ``from ..storage import repo`` cannot pass as if it were a local import;
* dynamic import (``__import__``) is rejected like any other dynamic call;
* no imports from application packages (storage/adapters/api/auth/...);
* no console output, ``sys.exit`` or file IO calls;
* the module set of the core package stays inside the declared list of core files,
  plus ``enums.py`` that holds the step-state table;
* the public surface of ``authsvc.core`` is declared explicitly in ``__all__`` and every
  exported name is declared by some core module's own ``__all__``;
* ``uuid4`` is called in exactly one place **among direct and statically aliased
  calls** - the gate resolves import aliases, so ``from uuid import uuid7 as fresh``
  cannot smuggle a constructor call past it, and importing a uuid constructor outside
  ``ids.py`` is itself a violation - and no core module other than the clock module
  makes a direct or aliased system-clock call, so time and id creation stay
  centralised and injectable for every call this AST scan can see.

What these checks deliberately do NOT claim: they are a syntactic AST gate over the
source text, so a value obtained dynamically at run time is invisible to them. A uuid
constructor fetched with ``getattr(uuid, "uuid7")`` or through ``uuid.__dict__``, a
system-clock read fetched the same way and stored under another name, and a callable
obtained through some other indirection would not be classified by these rules. The
current core source uses no such retrieval - that is a statement about the present
bytes, not a proof about all possible code - and the sibling
``tests/unit/test_stand_config.py`` model gate has the same limit for model imports,
where only static ``Import``/``ImportFrom`` nodes are inspected and ``__import__`` is
not among its forbidden call names. These gates must not be read as a whole-application
or dynamic-enforcement guarantee.

These checks say nothing about the *content* of a diagnostic string: purity is about
imports and side effects, not about classifying text.
"""

from __future__ import annotations

import ast
import importlib
from collections.abc import Mapping
from pathlib import Path

import pytest

pytestmark = pytest.mark.hygiene

CORE_DIR = Path(__file__).resolve().parents[2] / "src" / "authsvc" / "core"
CORE_PACKAGE = "authsvc.core"
ALLOWED_STDLIB = {
    "__future__",
    "collections",
    "dataclasses",
    "datetime",
    "enum",
    "re",
    "threading",
    "types",
    "typing",
    "uuid",
}
# The declared core files, plus enums.py. The step-state table that validate_replay
# enforces lives there.
ALLOWED_CORE_MODULES = {
    "__init__",
    "cancellation",
    "clock",
    "enums",
    "errors",
    "events",
    "ids",
}
FORBIDDEN_SIMPLE_CALLS = {
    "print",
    "exit",
    "quit",
    "open",
    "eval",
    "exec",
    "compile",
    "input",
    "breakpoint",
    "getenv",
    "environ",
    "__import__",
}
FORBIDDEN_DOTTED_CALLS = {"os.getenv", "os.environ.get", "sys.exit", "builtins.print"}
FORBIDDEN_ATTRIBUTES = {"os.environ", "sys.argv", "sys.executable", "os.getcwd"}
SYSTEM_CLOCK_READS = {"now", "utcnow", "today", "time", "monotonic", "monotonic_ns"}


def _dotted(node: ast.expr) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_inside_core(module: str) -> bool:
    """True only for authsvc.core and its submodules.

    A plain string prefix is wrong here: authsvc.core_adapters and authsvc.corestorage
    share the prefix with authsvc.core but are different packages, and the import-lint
    rule forbids them.
    """
    return module == CORE_PACKAGE or module.startswith(f"{CORE_PACKAGE}.")


def _resolve_relative(module: str | None, level: int, package: str = CORE_PACKAGE) -> str:
    """Resolve ``from <dots> x import y`` against the package that contains it.

    Returns the dotted module name a relative import actually reaches. ``level`` 1 means
    the package itself, level 2 its parent, and so on; a level deeper than the package
    climbs above it and is reported as such rather than being silently accepted.
    """
    parts = package.split(".")
    climb = level - 1
    if climb < 0:
        raise ValueError(f"relative import level must be >= 1, got {level}")
    if climb >= len(parts):
        return ".".join(["<above-package>"] + ([module] if module else []))
    base = parts[: len(parts) - climb] if climb else parts
    return ".".join([*base, *(module.split(".") if module else [])])


def _forbidden_relative_imports(sources: Mapping[str, ast.Module]) -> list[str]:
    """Any relative import that leaves the core package is a violation."""
    offenders: list[str] = []
    for name, tree in sources.items():
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or node.level == 0:
                continue
            resolved = _resolve_relative(node.module, node.level)
            if not _is_inside_core(resolved):
                offenders.append(
                    f"{name}:{node.lineno} from {'.' * node.level}{node.module or ''} -> {resolved}"
                )
    return offenders


def _undeclared_stdlib_imports(sources: Mapping[str, ast.Module]) -> list[str]:
    """Absolute imports of anything outside authsvc must be declared stdlib."""
    offenders: list[str] = []
    for name, tree in sources.items():
        for node in ast.walk(tree):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules = [node.module]
            for module in modules:
                if _is_inside_core(module) or module.split(".")[0] == "authsvc":
                    continue  # intra-package, or reported by _application_imports
                if module.split(".")[0] not in ALLOWED_STDLIB:
                    offenders.append(f"{name}:{node.lineno} {module}")
    return offenders


def _application_imports(sources: Mapping[str, ast.Module]) -> list[str]:
    """Absolute imports of another authsvc package are violations."""
    offenders: list[str] = []
    for name, tree in sources.items():
        for node in ast.walk(tree):
            module = None
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                module = node.module
            elif isinstance(node, ast.Import):
                offenders.extend(
                    f"{name}:{node.lineno} {alias.name}"
                    for alias in node.names
                    if alias.name.startswith("authsvc") and not _is_inside_core(alias.name)
                )
                continue
            if module and module.startswith("authsvc") and not _is_inside_core(module):
                offenders.append(f"{name}:{node.lineno} {module}")
    return offenders


def _forbidden_calls(sources: Mapping[str, ast.Module]) -> list[str]:
    """Console output, process exit, file IO and dynamic import, by call target."""
    offenders: list[str] = []
    for name, tree in sources.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                target = _dotted(node.func)
                if target.split(".")[0] == "re":
                    continue  # pure stdlib helper, matched by its own name only
                if (
                    target in FORBIDDEN_DOTTED_CALLS
                    or target.split(".")[-1] in FORBIDDEN_SIMPLE_CALLS
                ):
                    offenders.append(f"{name}:{node.lineno} {target}")
            elif isinstance(node, ast.Attribute):
                if _dotted(node) in FORBIDDEN_ATTRIBUTES:
                    offenders.append(f"{name}:{node.lineno} {_dotted(node)}")
    return offenders


def _off_package_module_reads(
    sources: Mapping[str, ast.Module], owner: str, names: set[str]
) -> list[str]:
    """Reads of the named callables are confined to ``owner`` inside the core package."""
    return [
        f"{name}:{node.lineno} {_dotted(node.func)}"
        for name, tree in sources.items()
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and _dotted(node.func).split(".")[-1] in names
        and name != owner
    ]


def _is_uuid_constructor(name: str) -> bool:
    """uuid1/3/4/5/6/7/8 on 3.14, plus the UUID class itself used as a constructor."""
    return name == "UUID" or (name.startswith("uuid") and name[4:].isdigit())


def _uuid_bindings(tree: ast.Module) -> dict[str, str]:
    """Map each uuid-related local binding to the uuid name it actually binds.

    ``from uuid import uuid7 as fresh`` binds ``fresh`` -> ``uuid7``; ``import uuid
    as u`` binds ``u`` -> ``uuid``; a plain name maps to itself. Calls made through
    a bound name are classified by what the name binds, not by its spelling.
    """
    bindings: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "uuid":
            for alias in node.names:
                bindings[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "uuid":
                    bindings[alias.asname or alias.name] = alias.name
    return bindings


def _uuid_constructor_offenders(sources: Mapping[str, ast.Module]) -> list[str]:
    """Identifiers may only be built by ids.new_env_id, and only with uuid4().

    Import aliases are resolved before a call is classified, and importing a uuid
    constructor outside ``ids`` is reported even when the name is never called.
    Inside ``ids``, ``uuid4`` is the only constructor that may be called, and
    ``UUID`` and ``uuid4`` are the only constructor names it may import.
    """
    offenders: list[str] = []
    for name, tree in sources.items():
        bindings = _uuid_bindings(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "uuid":
                for alias in node.names:
                    local = alias.asname or alias.name
                    if _is_uuid_constructor(alias.name) and (
                        name != "ids" or alias.name not in ("UUID", "uuid4")
                    ):
                        bound = f"{alias.name} as {local}" if local != alias.name else alias.name
                        offenders.append(f"{name}:{node.lineno} imports {bound}")
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            called = _dotted(node.func).split(".")[-1]
            if isinstance(node.func, ast.Name):
                called = bindings.get(called, called)
            if not _is_uuid_constructor(called):
                continue
            if name != "ids" or called != "uuid4":
                offenders.append(f"{name}:{node.lineno} {called}")
    return offenders


def _core_sources() -> list[Path]:
    return sorted(CORE_DIR.glob("*.py"))


def _parse_sources() -> dict[str, ast.Module]:
    sources = _core_sources()
    assert sources, f"hygiene scan found no source under {CORE_DIR} - scan path is stale"
    return {
        path.stem: ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for path in sources
    }


def _declared_api() -> set[str]:
    """Union of the core modules' own ``__all__`` declarations, package init excluded."""
    declared: set[str] = set()
    for path in _core_sources():
        if path.stem == "__init__":
            continue
        declared |= set(importlib.import_module(f"{CORE_PACKAGE}.{path.stem}").__all__)
    return declared


# --------------------------------------------------------------------------- #
# gate
# --------------------------------------------------------------------------- #


def test_hygiene_scan_covers_the_core_package() -> None:
    assert {"enums", "errors", "events", "cancellation"} <= set(_parse_sources())


def test_core_imports_only_declared_stdlib_modules() -> None:
    offenders = _undeclared_stdlib_imports(_parse_sources())
    assert not offenders, f"undeclared imports in core: {offenders}"


def test_core_does_not_import_application_packages() -> None:
    offenders = _application_imports(_parse_sources())
    assert not offenders, f"core must not depend on application packages: {offenders}"


def test_core_does_not_escape_the_package_with_relative_imports() -> None:
    offenders = _forbidden_relative_imports(_parse_sources())
    assert not offenders, f"relative import left {CORE_PACKAGE}: {offenders}"


def test_core_never_calls_console_exit_or_io() -> None:
    offenders = _forbidden_calls(_parse_sources())
    assert not offenders, f"core purity violation: {offenders}"


def test_core_package_has_no_unexpected_modules() -> None:
    """Guards against a future module dropping business logic into the core package.

    The bound is ALLOWED_CORE_MODULES: the declared core files plus enums.py, which holds
    the step-state table.
    """
    assert {path.stem for path in _core_sources()} <= ALLOWED_CORE_MODULES


def test_core_public_surface_is_declared_explicitly() -> None:
    import authsvc.core as core

    assert core.__all__, "authsvc.core must declare its public surface"
    for name in core.__all__:
        assert hasattr(core, name), f"authsvc.core.__all__ advertises missing name {name}"
    assert len(set(core.__all__)) == len(core.__all__), "duplicate name in authsvc.core.__all__"


def test_exported_names_are_declared_by_a_core_module() -> None:
    """Checked against the modules' ``__all__``, not against everything in their namespace.

    Building the contract from ``dir(module)`` would also accept ``uuid4``, ``Mapping`` or
    any other imported helper, which is exactly the leak this check must catch.
    """
    import authsvc.core as core

    undeclared = sorted(set(core.__all__) - _declared_api())
    assert not undeclared, f"authsvc.core exports names no core module declares: {undeclared}"


def test_new_env_id_is_the_only_identifier_constructor_used() -> None:
    """One rule for every constructor: only ids.py, and only a fresh uuid4.

    Python 3.14 adds uuid6, uuid7 and uuid8; uuid7 is time-derived and uuid1 embeds the
    host MAC and clock, so all of them break the declared fresh-uuid4 rule.
    """
    offenders = _uuid_constructor_offenders(_parse_sources())
    assert not offenders, f"only new_env_id may build identifiers: {offenders}"


def test_only_the_clock_module_reads_the_system_clock() -> None:
    """The Clock port exists so time is injectable; a direct read elsewhere bypasses it."""
    offenders = _off_package_module_reads(_parse_sources(), "clock", SYSTEM_CLOCK_READS)
    assert not offenders, f"read the system clock through the Clock port instead: {offenders}"


# --------------------------------------------------------------------------- #
# self-test of the gate itself
# --------------------------------------------------------------------------- #


def test_gate_rejects_a_relative_import_that_escapes_the_package() -> None:
    """Synthetic negative: proves the gate can fail, so a green run means something."""
    synthetic = ast.parse(
        "from ..storage import repo\nfrom .. import adapters\nfrom ... import sql\n"
    )
    offenders = _forbidden_relative_imports({"synthetic": synthetic})
    assert len(offenders) == 3, offenders


def test_gate_rejects_a_dynamic_import_of_an_application_package() -> None:
    synthetic = ast.parse("__import__('authsvc.storage')\n")
    assert _forbidden_calls({"synthetic": synthetic})


def test_gate_rejects_a_time_derived_uuid_constructor() -> None:
    """Python 3.14 ships uuid6/uuid7/uuid8; a time-derived id is not a fresh uuid4."""
    synthetic = ast.parse("from uuid import uuid7\nuuid7()\n")
    assert _uuid_constructor_offenders({"ids": synthetic})
    synthetic_classes = ast.parse("from uuid import UUID\nUUID(int=0)\n")
    assert _uuid_constructor_offenders({"ids": synthetic_classes})


def test_gate_rejects_a_uuid_constructor_outside_the_ids_module() -> None:
    synthetic = ast.parse("from uuid import uuid1\nuuid1()\n")
    assert _uuid_constructor_offenders({"events": synthetic})


def test_gate_rejects_an_aliased_uuid_constructor() -> None:
    """'from uuid import uuid7 as fresh' must not slip past a last-segment name check."""
    synthetic = ast.parse("from uuid import uuid7 as fresh\nfresh()\n")
    assert _uuid_constructor_offenders({"events": synthetic})


def test_alias_resolution_is_what_catches_the_aliased_constructor() -> None:
    """Negative control for the negative above: the naive check misses this source.

    Without binding resolution the called name is classified by its last dotted
    segment, so ``fresh()`` reads as ``fresh`` - not a uuid constructor - and the
    module passes. This asserts that blind spot exists and is closed, so the
    alias test cannot silently become vacuous if the gate is later rewritten.
    """
    synthetic = ast.parse("from uuid import uuid7 as fresh\nfresh()\n")
    called = [
        _dotted(node.func).split(".")[-1]
        for node in ast.walk(synthetic)
        if isinstance(node, ast.Call)
    ]
    assert called == ["fresh"]
    assert not any(_is_uuid_constructor(name) for name in called), (
        "the naive last-segment check no longer misses this case; revisit the alias "
        "resolution and this control together"
    )
    assert _uuid_bindings(synthetic) == {"fresh": "uuid7"}
    offenders = _uuid_constructor_offenders({"events": synthetic})
    assert any("uuid7" in entry for entry in offenders), offenders


def test_gate_rejects_an_aliased_constructor_inside_the_ids_module() -> None:
    """Aliasing must not become a way around the ids.py rule either.

    ``ids`` may import only ``UUID`` and ``uuid4``; an alias of any other
    constructor is rejected on the import, even though the import name is allowed
    by the stdlib allowlist.
    """
    for source in (
        "from uuid import uuid7 as fresh\nfresh()\n",
        "from uuid import uuid1 as make\nu()\n",
    ):
        assert _uuid_constructor_offenders({"ids": ast.parse(source)}), source
    allowed_alias = ast.parse("from uuid import UUID, uuid4 as new\n")
    assert not _uuid_constructor_offenders({"ids": allowed_alias})


def test_gate_rejects_a_uuid_constructor_module_import_aliased() -> None:
    synthetic = ast.parse("import uuid as u\nu.uuid7()\n")
    assert _uuid_constructor_offenders({"entities": synthetic})


def test_gate_rejects_a_uuid_constructor_imported_outside_ids_even_if_unused() -> None:
    """Importing the constructor is itself the breach, independent of calling it."""
    synthetic = ast.parse("from uuid import uuid7\n")
    assert _uuid_constructor_offenders({"entities": synthetic})


def test_gate_accepts_uuid_import_only_inside_the_ids_module() -> None:
    clean = ast.parse(
        "from uuid import UUID, uuid4\ndef new_env_id() -> UUID:\n    return uuid4()\n"
    )
    assert not _uuid_constructor_offenders({"ids": clean})


def test_gate_rejects_a_sibling_package_that_shares_the_core_prefix() -> None:
    """authsvc.core_adapters is not inside authsvc.core; a string prefix would accept it."""
    relative = ast.parse("from ..core_adapters import deployer\n")
    assert _forbidden_relative_imports({"synthetic": relative})
    absolute = ast.parse("import authsvc.core_api\nfrom authsvc.corestorage import repo\n")
    assert len(_application_imports({"synthetic": absolute})) == 2


def test_gate_accepts_a_clean_synthetic_module() -> None:
    synthetic = ast.parse(
        "import re\nfrom .events import StepEvent\nfrom authsvc.core.enums import StepState\n"
    )
    assert not _forbidden_relative_imports({"synthetic": synthetic})
    assert not _undeclared_stdlib_imports({"synthetic": synthetic})
    assert not _application_imports({"synthetic": synthetic})
    assert not _forbidden_calls({"synthetic": synthetic})


def test_relative_import_resolution_is_anchored_at_the_core_package() -> None:
    assert _resolve_relative("events", 1) == "authsvc.core.events"
    assert _resolve_relative(None, 1) == "authsvc.core"
    assert _resolve_relative("storage", 2) == "authsvc.storage"
    assert _resolve_relative(None, 2) == "authsvc"
    assert _resolve_relative("secrets", 3) == "<above-package>.secrets"
