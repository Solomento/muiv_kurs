"""SQL metadata and OS-secret staging without external effects inside DB retries.

Stage metadata first, commit, write and verify the OS slot, then activate with
plan invalidation in one authorized transaction. Failure retains staged metadata.
Only initial runtime credentials can be admitted after the actual backend gate;
runtime rotation remains unavailable until a verified adapter contract exists.
"""

from __future__ import annotations

import contextlib
import hmac
import re
from uuid import uuid4

from sqlalchemy import func, select

from authsvc.auth.permissions import AccessScope
from authsvc.core.errors import AuthSvcError, ConfigError
from authsvc.secrets.port import SecretRef, SecretValue, validate_version
from authsvc.secrets.redact import Redactor
from authsvc.storage.environment_lock import lock_environment_workflow
from authsvc.storage.models import SecretRef as SecretRefModel
from authsvc.storage.repo_audit import AuditRepo
from authsvc.storage.repo_environments import EnvironmentRepo
from authsvc.storage.repo_secrets import SecretRefRepo

_NAMES = {
    "pg_password": "init_only",
    "iam_admin_bootstrap": "init_only",
    "iam_service_client_secret": "runtime",
    "iam_probe_password": "runtime",
}
_NAME = re.compile(r"[a-z][a-z0-9_]{0,47}")


class VersioningService:
    def __init__(
        self,
        tx,
        auth,
        backend,
        clock,
        *,
        backend_verified=False,
        runtime_rotation_enabled=False,
        redactor=None,
    ) -> None:
        self.tx = tx
        self.auth = auth
        self.backend = backend
        self.clock = clock
        self.backend_verified = backend_verified
        self.runtime_rotation_enabled = runtime_rotation_enabled
        self.redactor = redactor or Redactor()

    @staticmethod
    def ref_for(environment, name) -> SecretRef:
        if not isinstance(name, str) or _NAME.fullmatch(name) is None:
            raise ConfigError("Secret name is not a bounded metadata identifier.")
        return SecretRef(f"authsvc/{environment.installation_id.hex}/{environment.id.hex}/{name}")

    def _scope(self, environment_id):
        def resolve(uow, _principal):
            env = EnvironmentRepo(uow).get(environment_id)
            if env is None:
                raise AuthSvcError("Environment does not exist.")
            return AccessScope(env.project_id, environment_id)

        return resolve

    @staticmethod
    def _next_version(uow, environment_id, name) -> int:
        table = SecretRefModel.__table__
        maximum = uow.session.execute(
            select(func.max(table.c.version)).where(
                table.c.environment_id == environment_id, table.c.name == name
            )
        ).scalar_one()
        return (maximum or 0) + 1

    def _audit(self, uow, principal, row, action) -> None:
        AuditRepo(uow).append(
            occurred_at=self.clock.now(),
            actor_user_id=principal.user_id,
            actor_role="administrator",
            action_code=action,
            target_type="secret_ref",
            target_id=str(row.id),
            project_id=None,
            environment_id=row.environment_id,
            outcome="succeeded",
            detail={
                "name": row.name,
                "version": row.version,
                "class": row.secret_class,
                "state": row.state,
            },
        )

    def _check_class(self, name, secret_class) -> None:
        if name not in _NAMES or _NAMES[name] != secret_class:
            raise ConfigError("Secret name and class must match the fixed application schema.")
        if secret_class == "runtime" and not self.backend_verified:
            raise AuthSvcError("Runtime secret operation requires a verified OS backend.")

    @staticmethod
    def _check_initial(repo, environment_id, name, secret_class) -> None:
        if repo.get_active(environment_id, name) is not None:
            if secret_class == "init_only":
                raise AuthSvcError("Init-only credentials are immutable; create a new environment.")
            raise AuthSvcError("Runtime rotation is disabled pending a verified adapter contract.")

    def stage(self, token, environment_id, name, value, *, secret_class="init_only", version=None):
        self._check_class(name, secret_class)
        if isinstance(value, str):
            value = SecretValue(value)
        if not isinstance(value, SecretValue):
            raise ConfigError("Secret input requires a write-only text value.")
        raw = value.reveal()
        try:
            valid_value = bool(raw) and len(raw.encode("utf-8")) <= 4096 and "\x00" not in raw
        except UnicodeError:
            valid_value = False
        if not valid_value:
            raise ConfigError("Secret value violates the bounded text input policy.")
        self.auth.execute(
            token, "RA-10", self._scope(environment_id), lambda _uow, _principal: None
        )
        self.redactor.register(value)
        healthy = False
        with contextlib.suppress(Exception):
            healthy = self.backend.probe().available is True
        if not healthy:
            raise AuthSvcError("OS secret backend is unavailable; operation refused.")
        ref_id = uuid4()

        def stage_metadata(uow, principal):
            lock_environment_workflow(uow, environment_id)
            env = EnvironmentRepo(uow).get(environment_id)
            if env is None:
                raise AuthSvcError("Environment does not exist.")
            repo = SecretRefRepo(uow)
            self._check_initial(repo, environment_id, name, secret_class)
            next_version = self._next_version(uow, environment_id, name)
            if version is not None:
                try:
                    validate_version(version)
                except TypeError, ValueError:
                    raise ConfigError("Secret version must be a positive integer.") from None
                if version != next_version:
                    raise ConfigError("Secret version must be the next unallocated version.")
            row = repo.stage_secret(
                ref_id=ref_id,
                environment_id=environment_id,
                name=name,
                secret_class=secret_class,
                version=next_version,
            )
            self._audit(uow, principal, row, "secret.staged")
            return row, self.ref_for(env, name)

        row, ref = self.auth.execute(token, "RA-10", self._scope(environment_id), stage_metadata)
        verified = False
        try:
            self.backend.put(ref, row.version, value)
            retrieved = self.backend.get(ref, row.version)
            verified = isinstance(retrieved, SecretValue) and hmac.compare_digest(
                retrieved.reveal().encode("utf-8"), raw.encode("utf-8")
            )
        except Exception:
            pass
        if not verified:
            raise AuthSvcError("OS secret write or readback failed; metadata remains staged.")

        def activate(uow, principal):
            lock_environment_workflow(uow, environment_id)
            repo = SecretRefRepo(uow)
            self._check_initial(repo, environment_id, name, secret_class)
            active = repo.activate_secret(
                environment_id=environment_id,
                name=name,
                version=row.version,
                invalidated_at=self.clock.now(),
            )
            self._audit(uow, principal, active, "secret.activated")
            return active

        return self.auth.execute(token, "RA-10", self._scope(environment_id), activate)

    def list_refs(self, token, environment_id):
        def operation(uow, _principal):
            table = SecretRefModel.__table__
            rows = (
                uow.session.execute(
                    select(*SecretRefRepo._columns())
                    .where(table.c.environment_id == environment_id)
                    .order_by(table.c.name, table.c.version)
                )
                .mappings()
                .all()
            )
            return tuple(SecretRefRepo._to_row(row) for row in rows)

        return self.auth.execute(token, "RA-01", self._scope(environment_id), operation)
