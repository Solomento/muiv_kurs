"""Unit tests for the Secret Service foundation.

The fake implements only the injected low-level keyring protocol. Tests always
instantiate the real ``LibsecretBackend`` and never access a real user keyring.
"""

from __future__ import annotations

import ast
import inspect
import sys
import types
from collections.abc import Callable

import pytest

from authsvc.core.errors import AuthSvcError, ErrorCode
from authsvc.secrets import libsecret_backend as backend_module
from authsvc.secrets.libsecret_backend import PROBE_REF_PREFIX, LibsecretBackend
from authsvc.secrets.port import SecretRef, SecretValue, validate_ref, validate_version

pytestmark = pytest.mark.unit


class FakeSecretStore:
    """Low-level keyring API double without backend or product logic."""

    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], str] = {}
        self.deleted: list[tuple[str, str]] = []
        self.delete_attempts: list[tuple[str, str]] = []
        self.written: list[str] = []
        self.set_hook: Callable[[str, str, str], None] | None = None
        self.get_hook: Callable[[str, str], str | None] | None = None
        self.delete_hook: Callable[[str, str], None] | None = None

    def set_password(self, service: str, name: str, password: str) -> None:
        self.written.append(password)
        if self.set_hook is not None:
            self.set_hook(service, name, password)
            return
        self.entries[(service, name)] = password

    def get_password(self, service: str, name: str) -> str | None:
        if self.get_hook is not None:
            return self.get_hook(service, name)
        return self.entries.get((service, name))

    def delete_password(self, service: str, name: str) -> None:
        self.delete_attempts.append((service, name))
        if self.delete_hook is not None:
            self.delete_hook(service, name)
            return
        self.deleted.append((service, name))
        self.entries.pop((service, name), None)


@pytest.fixture
def store() -> FakeSecretStore:
    return FakeSecretStore()


@pytest.fixture
def backend(store: FakeSecretStore) -> LibsecretBackend:
    return LibsecretBackend(keyring_store=store)


def ref(name: str = "db/bootstrap") -> SecretRef:
    return SecretRef(f"authsvc/{name}")


def assert_safe_error(error: AuthSvcError, canary: str) -> None:
    assert error.code is ErrorCode.UNCLASSIFIED
    assert error.__cause__ is None
    assert error.__context__ is None
    assert canary not in str(error)
    assert canary not in repr(error)
    assert canary not in str(error.to_payload())
    assert canary not in repr(error.to_payload())


def assert_exception_chain_excludes(exception: BaseException, canary: str) -> None:
    current: BaseException | None = exception
    visited: set[int] = set()
    while current is not None and id(current) not in visited:
        visited.add(id(current))
        assert canary not in str(current)
        assert canary not in repr(current)
        current = current.__cause__ or current.__context__


class TestValidation:
    @pytest.mark.parametrize(
        ("value", "match"),
        [
            ("other/db", "namespace"),
            ("authsvc/db boot", "invalid"),
            ("authsvc/db/../x", "invalid"),
            ("authsvc/.", "invalid"),
            ("authsvc/..", "invalid"),
            ("authsvc/" + "a" * 200, "128"),
        ],
    )
    def test_invalid_ref(self, value: str, match: str) -> None:
        with pytest.raises(ValueError, match=match):
            validate_ref(value)

    @pytest.mark.parametrize("value", ["1", "v1", True, False, 1.0, None])
    def test_invalid_version_type(self, value: object) -> None:
        with pytest.raises(TypeError, match="exact int"):
            validate_version(value)

    def test_int_subclass_is_rejected(self) -> None:
        class Version(int):
            pass

        with pytest.raises(TypeError, match="exact int"):
            validate_version(Version(1))

    @pytest.mark.parametrize("value", [0, -1, -(10**100)])
    def test_invalid_version_value(self, value: int) -> None:
        with pytest.raises(ValueError, match=">= 1"):
            validate_version(value)

    def test_large_positive_version_is_accepted(self) -> None:
        assert validate_version(10**100) == 10**100

    def test_ref_is_immutable(self) -> None:
        subject = ref()
        with pytest.raises((AttributeError, TypeError)):
            subject.value = "authsvc/changed"  # type: ignore[misc]

    def test_exact_maximum_ref_is_valid(self) -> None:
        maximum = "authsvc/" + "a" * 64 + "/" + "b" * 55
        assert len(maximum) == 128
        assert validate_ref(maximum) == maximum


class TestPutGet:
    def test_production_class_put_get(self, backend: LibsecretBackend) -> None:
        state = backend.put(ref(), 1, SecretValue("actual-secret"))
        assert state.stored is True
        assert state.ref == ref()
        assert state.version == 1
        found = backend.get(ref(), 1)
        assert found is not None
        assert found.reveal() == "actual-secret"

    def test_overwrite_refused(self, backend: LibsecretBackend) -> None:
        backend.put(ref(), 1, SecretValue("first"))
        with pytest.raises(AuthSvcError, match="already exists"):
            backend.put(ref(), 1, SecretValue("second"))
        found = backend.get(ref(), 1)
        assert found is not None
        assert found.reveal() == "first"

    @pytest.mark.parametrize("version", ["v1", True, 0, -1])
    def test_invalid_version_is_safe(
        self,
        backend: LibsecretBackend,
        version: object,
    ) -> None:
        with pytest.raises(AuthSvcError, match="exact positive int"):
            backend.put(ref(), version, SecretValue("x"))  # type: ignore[arg-type]

    def test_int_subclass_is_rejected_before_lowlevel_operations(
        self,
        store: FakeSecretStore,
    ) -> None:
        class HostileVersion(int):
            def __format__(self, format_spec: str) -> str:
                raise AssertionError("hostile version was formatted")

        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(AuthSvcError, match="exact positive int"):
            subject.put(ref(), HostileVersion(1), SecretValue("x"))
        with pytest.raises(AuthSvcError, match="exact positive int"):
            subject.get(ref(), HostileVersion(1))
        assert store.entries == {}
        assert store.written == []
        assert store.deleted == []
        assert store.delete_attempts == []

    def test_hostile_str_is_never_called(self, backend: LibsecretBackend) -> None:
        class Hostile:
            def __str__(self) -> str:
                raise AssertionError("hostile value was stringified")

        with pytest.raises(AuthSvcError) as excinfo:
            backend.put(Hostile(), 1, SecretValue("x"))  # type: ignore[arg-type]
        assert excinfo.value.to_payload()["opaque_refs"] == []

    def test_valid_maximum_ref_supports_large_positive_version(
        self,
        backend: LibsecretBackend,
    ) -> None:
        maximum = "authsvc/" + "a" * 64 + "/" + "b" * 55
        version = 10**100
        state = backend.put(SecretRef(maximum), version, SecretValue("large-version"))
        assert state.ref == SecretRef(maximum)
        assert state.version == version
        found = backend.get(SecretRef(maximum), version)
        assert found is not None
        assert found.reveal() == "large-version"

    def test_decimal_conversion_limit_fails_safely_without_lowlevel_operations(
        self,
        store: FakeSecretStore,
    ) -> None:
        maximum = "authsvc/" + "a" * 64 + "/" + "b" * 55
        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(AuthSvcError) as excinfo:
            subject.put(SecretRef(maximum), 10**5000, SecretValue("x"))
        assert_safe_error(excinfo.value, "5000")
        assert store.entries == {}
        assert store.written == []
        assert store.deleted == []
        assert store.delete_attempts == []

    def test_secret_value_is_redacted(self) -> None:
        value = SecretValue("TOPSECRET")
        assert "TOPSECRET" not in repr(value)
        assert "TOPSECRET" not in str(value)


class TestSafeFailures:
    def test_read_failure_does_not_retain_cause_context_or_canary(
        self,
        store: FakeSecretStore,
    ) -> None:
        canary = "backend-canary-secret"

        def fail(service: str, name: str) -> str | None:
            raise RuntimeError(canary)

        store.get_hook = fail
        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(AuthSvcError) as excinfo:
            subject.get(ref(), 1)
        assert_safe_error(excinfo.value, canary)

    def test_write_failure_does_not_retain_cause_context_or_canary(
        self,
        store: FakeSecretStore,
    ) -> None:
        canary = "write-canary-secret"

        def fail(service: str, name: str, password: str) -> None:
            raise RuntimeError(canary)

        store.set_hook = fail
        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(AuthSvcError) as excinfo:
            subject.put(ref(), 1, SecretValue("x"))
        assert_safe_error(excinfo.value, canary)

    def test_validation_failure_has_no_exception_chain(
        self,
        backend: LibsecretBackend,
    ) -> None:
        with pytest.raises(AuthSvcError) as excinfo:
            backend.get(ref(), "v1")  # type: ignore[arg-type]
        assert_safe_error(excinfo.value, "v1")

    def test_delete_staged_is_unconditional_and_non_deleting(
        self,
        backend: LibsecretBackend,
        store: FakeSecretStore,
    ) -> None:
        backend.put(ref(), 1, SecretValue("kept"))
        with pytest.raises(AuthSvcError, match="fail-closed"):
            backend.delete_staged(ref(), 1)
        assert store.deleted == []
        found = backend.get(ref(), 1)
        assert found is not None
        assert found.reveal() == "kept"


class TestProbe:
    def test_success_writes_reads_deletes_and_verifies(
        self,
        backend: LibsecretBackend,
        store: FakeSecretStore,
    ) -> None:
        health = backend.probe()
        assert health.available is True
        assert health.detail == "probe completed"
        assert len(store.deleted) == 1
        assert not any(name.startswith(f"{PROBE_REF_PREFIX}/") for _, name in store.entries)

    def test_collision_preserves_existing_entry(
        self,
        backend: LibsecretBackend,
        store: FakeSecretStore,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        class FixedUuid:
            hex = "collision"

        monkeypatch.setattr(backend_module.uuid, "uuid4", FixedUuid)
        name = "authsvc/probe/collision@1"
        store.entries[("authsvc", name)] = "foreign"
        health = backend.probe()
        assert health.available is False
        assert store.entries[("authsvc", name)] == "foreign"
        assert store.deleted == []
        assert store.delete_attempts == []

    def test_initial_read_failure_does_not_write_or_delete(
        self,
        store: FakeSecretStore,
    ) -> None:
        def fail(service: str, name: str) -> str | None:
            raise RuntimeError("read failed")

        store.get_hook = fail
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert health.available is False
        assert store.deleted == []
        assert store.delete_attempts == []
        assert not store.entries

    def test_write_failure_before_side_effect(
        self,
        store: FakeSecretStore,
    ) -> None:
        def fail(service: str, name: str, password: str) -> None:
            raise RuntimeError("write failed")

        store.set_hook = fail
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert health.available is False
        assert not store.entries
        assert store.deleted == []
        assert store.delete_attempts == []

    def test_write_failure_after_side_effect_is_guarded(
        self,
        store: FakeSecretStore,
    ) -> None:
        def fail_after(service: str, name: str, password: str) -> None:
            store.entries[(service, name)] = password
            raise RuntimeError("uncertain write")

        store.set_hook = fail_after
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert health.available is False
        assert not store.entries
        assert len(store.deleted) == 1
        assert len(store.delete_attempts) == 1

    def test_unverifiable_write_outcome_reports_residue_possible(
        self,
        store: FakeSecretStore,
    ) -> None:
        reads = 0

        def fail_after(service: str, name: str, password: str) -> None:
            store.entries[(service, name)] = password
            raise RuntimeError("uncertain write")

        def fail_cleanup_read(service: str, name: str) -> str | None:
            nonlocal reads
            reads += 1
            if reads == 1:
                return None
            raise RuntimeError("cannot verify")

        store.set_hook = fail_after
        store.get_hook = fail_cleanup_read
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert health.available is False
        assert "unverified" in health.detail
        assert store.deleted == []
        assert store.delete_attempts == []
        assert len(store.entries) == 1

    def test_foreign_readback_is_preserved(
        self,
        store: FakeSecretStore,
    ) -> None:
        calls = 0

        def replace_after_write(service: str, name: str) -> str | None:
            nonlocal calls
            calls += 1
            if calls == 2:
                store.entries[(service, name)] = "foreign"
            return store.entries.get((service, name))

        store.get_hook = replace_after_write
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert health.available is False
        assert len(store.entries) == 1
        assert next(iter(store.entries.values())) == "foreign"
        assert store.deleted == []
        assert store.delete_attempts == []

    def test_readback_failure_attempts_owned_cleanup(
        self,
        store: FakeSecretStore,
    ) -> None:
        calls = 0

        def fail_second_read(service: str, name: str) -> str | None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError("readback failed")
            return store.entries.get((service, name))

        store.get_hook = fail_second_read
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert health.available is False
        assert len(store.deleted) == 1
        assert len(store.delete_attempts) == 1
        assert not store.entries

    def test_delete_failure_marks_unavailable(
        self,
        store: FakeSecretStore,
    ) -> None:
        def fail_delete(service: str, name: str) -> None:
            raise RuntimeError("delete failed")

        store.delete_hook = fail_delete
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert health.available is False
        assert len(store.entries) == 1
        assert len(store.delete_attempts) == 1
        assert store.deleted == []

    def test_noop_delete_is_unavailable(
        self,
        store: FakeSecretStore,
    ) -> None:
        def noop(service: str, name: str) -> None:
            return None

        store.delete_hook = noop
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert health.available is False
        assert len(store.entries) == 1
        assert len(store.delete_attempts) == 1
        assert store.deleted == []

    def test_cleanup_verification_failure_marks_unavailable(
        self,
        store: FakeSecretStore,
    ) -> None:
        calls = 0
        canary = "cleanup-verification-canary"

        def fail_verification(service: str, name: str) -> str | None:
            nonlocal calls
            calls += 1
            if calls == 4:
                raise RuntimeError(canary)
            return store.entries.get((service, name))

        store.get_hook = fail_verification
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert health.available is False
        assert len(store.deleted) == 1
        assert len(store.delete_attempts) == 1
        assert canary not in health.detail
        assert canary not in repr(health)

    def test_cancel_before_create_is_propagated_without_write(
        self,
        store: FakeSecretStore,
    ) -> None:
        cancellation = KeyboardInterrupt("cancel-before")

        def cancel(service: str, name: str) -> str | None:
            raise cancellation

        store.get_hook = cancel
        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(KeyboardInterrupt) as excinfo:
            subject.probe()
        assert excinfo.value is cancellation
        assert not store.entries
        assert store.deleted == []
        assert store.delete_attempts == []

    def test_cancel_after_write_is_propagated_after_guarded_cleanup(
        self,
        store: FakeSecretStore,
    ) -> None:
        cancellation = KeyboardInterrupt("cancel-readback")
        calls = 0

        def cancel_readback(service: str, name: str) -> str | None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise cancellation
            return store.entries.get((service, name))

        store.get_hook = cancel_readback
        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(KeyboardInterrupt) as excinfo:
            subject.probe()
        assert excinfo.value is cancellation
        assert len(store.deleted) == 1
        assert len(store.delete_attempts) == 1
        assert not store.entries

    def test_cleanup_cancellation_does_not_mask_primary_cancellation(
        self,
        store: FakeSecretStore,
    ) -> None:
        cancellation = KeyboardInterrupt("primary-cancel")
        calls = 0

        def cancel_readback(service: str, name: str) -> str | None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise cancellation
            return store.entries.get((service, name))

        def cancel_delete(service: str, name: str) -> None:
            raise KeyboardInterrupt("secondary-cancel")

        store.get_hook = cancel_readback
        store.delete_hook = cancel_delete
        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(KeyboardInterrupt) as excinfo:
            subject.probe()
        assert excinfo.value is cancellation

    def test_secondary_cleanup_cancellation_is_not_converted_to_health(
        self,
        store: FakeSecretStore,
    ) -> None:
        def fail_after(service: str, name: str, password: str) -> None:
            store.entries[(service, name)] = password
            raise RuntimeError("ordinary write failure")

        def cancel_delete(service: str, name: str) -> None:
            raise KeyboardInterrupt("cleanup-cancel")

        store.set_hook = fail_after
        store.delete_hook = cancel_delete
        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(KeyboardInterrupt):
            subject.probe()

    def test_write_failure_cleanup_cancellation_excludes_raw_backend_exception(
        self,
        store: FakeSecretStore,
    ) -> None:
        canary = "write-failure-canary"
        cancellation = KeyboardInterrupt("cleanup-cancel")

        def fail_after(service: str, name: str, password: str) -> None:
            store.entries[(service, name)] = password
            raise RuntimeError(canary)

        def cancel_delete(service: str, name: str) -> None:
            raise cancellation

        store.set_hook = fail_after
        store.delete_hook = cancel_delete
        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(KeyboardInterrupt) as excinfo:
            subject.probe()
        assert excinfo.value is cancellation
        assert excinfo.value.__cause__ is None
        assert excinfo.value.__context__ is None
        assert_exception_chain_excludes(excinfo.value, canary)

    def test_readback_failure_cleanup_cancellation_excludes_raw_backend_exception(
        self,
        store: FakeSecretStore,
    ) -> None:
        canary = "readback-failure-canary"
        cancellation = KeyboardInterrupt("cleanup-cancel")
        reads = 0

        def fail_readback(service: str, name: str) -> str | None:
            nonlocal reads
            reads += 1
            if reads == 2:
                raise RuntimeError(canary)
            return store.entries.get((service, name))

        def cancel_delete(service: str, name: str) -> None:
            raise cancellation

        store.get_hook = fail_readback
        store.delete_hook = cancel_delete
        subject = LibsecretBackend(keyring_store=store)
        with pytest.raises(KeyboardInterrupt) as excinfo:
            subject.probe()
        assert excinfo.value is cancellation
        assert excinfo.value.__cause__ is None
        assert excinfo.value.__context__ is None
        assert_exception_chain_excludes(excinfo.value, canary)

    def test_probe_value_never_appears_in_health(
        self,
        store: FakeSecretStore,
    ) -> None:
        subject = LibsecretBackend(keyring_store=store)
        health = subject.probe()
        assert store.written
        probe_value = store.written[0]
        assert probe_value not in health.detail
        assert probe_value not in repr(health)


class TestConstruction:
    def test_default_factory_selects_explicit_standard_class(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        selected: list[str] = []

        class StandardKeyring:
            def __init__(self) -> None:
                selected.append("standard")

        backends_module = types.ModuleType("keyring.backends")
        backends_module.SecretService = types.SimpleNamespace(  # type: ignore[attr-defined]
            Keyring=StandardKeyring
        )
        keyring_module = types.ModuleType("keyring")
        keyring_module.backends = backends_module  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "keyring", keyring_module)
        monkeypatch.setitem(sys.modules, "keyring.backends", backends_module)

        subject = LibsecretBackend()
        assert isinstance(subject, LibsecretBackend)
        assert selected == ["standard"]

    def test_constructor_failure_is_safe_without_context_or_canary(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        canary = "constructor-canary-secret"

        def broken_factory() -> object:
            raise RuntimeError(canary)

        backends_module = types.ModuleType("keyring.backends")
        backends_module.SecretService = types.SimpleNamespace(  # type: ignore[attr-defined]
            Keyring=broken_factory
        )
        keyring_module = types.ModuleType("keyring")
        keyring_module.backends = backends_module  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "keyring", keyring_module)
        monkeypatch.setitem(sys.modules, "keyring.backends", backends_module)

        with pytest.raises(AuthSvcError) as excinfo:
            LibsecretBackend()
        assert_safe_error(excinfo.value, canary)

    def test_constructor_cancellation_propagates(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cancellation = KeyboardInterrupt("constructor-cancel")

        def broken_factory() -> object:
            raise cancellation

        backends_module = types.ModuleType("keyring.backends")
        backends_module.SecretService = types.SimpleNamespace(  # type: ignore[attr-defined]
            Keyring=broken_factory
        )
        keyring_module = types.ModuleType("keyring")
        keyring_module.backends = backends_module  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "keyring", keyring_module)
        monkeypatch.setitem(sys.modules, "keyring.backends", backends_module)

        with pytest.raises(KeyboardInterrupt) as excinfo:
            LibsecretBackend()
        assert excinfo.value is cancellation

    def test_injected_store_constructs_without_importing_keyring(
        self,
        store: FakeSecretStore,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setitem(sys.modules, "keyring", None)
        subject = LibsecretBackend(keyring_store=store)
        assert isinstance(subject, LibsecretBackend)


class TestStaticBoundaries:
    def test_forbidden_calls_are_not_executed(self) -> None:
        tree = ast.parse(inspect.getsource(backend_module))
        forbidden = {"get_keyring", "set_keyring"}
        offenders: list[str] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name) and node.func.id in forbidden:
                offenders.append(node.func.id)
            if isinstance(node.func, ast.Attribute) and node.func.attr in forbidden:
                offenders.append(node.func.attr)
        assert offenders == []

    def test_explicit_standard_backend_is_constructed(self) -> None:
        source = inspect.getsource(LibsecretBackend.__init__)
        assert "from keyring.backends import SecretService" in source
        assert "SecretService.Keyring()" in source
