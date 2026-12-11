"""Local SQL-backed authentication independent of the managed IAM stand.

The configurable default policy is an eight-hour absolute session and a thirty-minute
idle limit. These are explicit application policy choices, not measured guarantees.
Password work happens before a locking transaction. Every authorized mutation uses
one callback, locks users before sessions and reads current assignments under that lock.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select, text

from authsvc.auth.matrix import ROLE_IDS
from authsvc.auth.passwords import PasswordService, VerifyOutcome
from authsvc.auth.permissions import AccessScope, PermissionService
from authsvc.core.errors import AuthSvcError, ConfigError, PermissionDenied
from authsvc.storage.models import AppUser, Role
from authsvc.storage.models import Session as SessionModel
from authsvc.storage.repo_assignments import AssignmentRepo, AssignmentRow
from authsvc.storage.repo_audit import AuditRepo
from authsvc.storage.repo_environments import EnvironmentRepo
from authsvc.storage.repo_sessions import SessionTokenRepo
from authsvc.storage.repo_users import UserRepo, UserRow

_USERNAME = re.compile(r"[A-Za-z0-9._@-]{1,128}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


class AuthRateLimited(PermissionDenied):
    retry_after: int = 60


@dataclass(frozen=True, slots=True)
class SessionPolicy:
    absolute_lifetime: timedelta = timedelta(hours=8)
    idle_timeout: timedelta | None = timedelta(minutes=30)
    concurrent_kdfs: int = 2
    login_per_ip: int = 10
    login_global: int = 60
    login_window_seconds: float = 60.0

    def __post_init__(self) -> None:
        if self.absolute_lifetime <= timedelta(0):
            raise ConfigError("Session absolute lifetime must be positive.")
        if self.idle_timeout is not None and self.idle_timeout <= timedelta(0):
            raise ConfigError("Session idle timeout must be positive or disabled.")
        if type(self.concurrent_kdfs) is not int or not 2 <= self.concurrent_kdfs <= 4:
            raise ConfigError("Concurrent password operations must be between two and four.")
        for value in (self.login_per_ip, self.login_global):
            if type(value) is not int or value < 1:
                raise ConfigError("Login rate limits must be positive integers.")
        if self.login_window_seconds <= 0:
            raise ConfigError("Login rate window must be positive.")


class LoginAdmission:
    """Bounded in-process admission for the single local API process."""

    def __init__(
        self,
        *,
        per_ip=10,
        global_limit=60,
        window_seconds=60.0,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._per_ip = per_ip
        self._global_limit = global_limit
        self._window = window_seconds
        self._monotonic = monotonic
        self._events = deque()
        self._lock = threading.Lock()

    def admit(self, remote_ip: str) -> None:
        # No username-dependent counter and no unbounded map of client addresses.
        address = hashlib.sha256(str(remote_ip).encode("utf-8")).digest()
        with self._lock:
            now = self._monotonic()
            cutoff = now - self._window
            while self._events and self._events[0][0] <= cutoff:
                self._events.popleft()
            if (
                len(self._events) >= self._global_limit
                or sum(ip == address for _, ip in self._events) >= self._per_ip
            ):
                raise AuthRateLimited("Login admission limit reached.")
            self._events.append((now, address))


@dataclass(frozen=True, slots=True)
class UserView:
    id: UUID
    username: str
    is_disabled: bool
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_row(cls, row: UserRow) -> UserView:
        return cls(row.id, row.username, row.is_disabled, row.created_at, row.updated_at)


@dataclass(frozen=True, slots=True)
class Principal:
    user_id: UUID
    username: str
    session_id: UUID
    assignments: tuple[AssignmentRow, ...]
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class LoginResult:
    token: str = field(repr=False)
    expires_at: datetime
    user: UserView


def token_sha256(token: str) -> str:
    if not isinstance(token, str) or _TOKEN.fullmatch(token) is None:
        raise PermissionDenied("Authentication failed.")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class AuthService:
    def __init__(
        self, tx, clock, *, policy: SessionPolicy | None = None, passwords=None, permissions=None
    ) -> None:
        self.tx = tx
        self.clock = clock
        self.policy = policy or SessionPolicy()
        self.passwords = passwords or PasswordService()
        self.permissions = permissions or PermissionService()
        self._kdf_slots = threading.BoundedSemaphore(self.policy.concurrent_kdfs)
        self.admission = LoginAdmission(
            per_ip=self.policy.login_per_ip,
            global_limit=self.policy.login_global,
            window_seconds=self.policy.login_window_seconds,
        )

    def _kdf(self, fn, *args):
        if not self._kdf_slots.acquire(blocking=False):
            raise AuthRateLimited("Password operation admission limit reached.")
        try:
            return fn(*args)
        finally:
            self._kdf_slots.release()

    def _audit(self, uow, principal, action, *, target_id=None, outcome="succeeded", detail=None):
        roles = {a.role_code for a in principal.assignments} if principal else set()
        role = next((r for r in ("administrator", "operator", "observer") if r in roles), "system")
        AuditRepo(uow).append(
            occurred_at=self.clock.now(),
            actor_user_id=principal.user_id if principal else None,
            actor_role=role,
            action_code=action,
            target_type="user",
            target_id=str(target_id) if target_id else None,
            project_id=None,
            environment_id=None,
            outcome=outcome,
            detail=detail or {},
        )

    @staticmethod
    def _username(username) -> str:
        if not isinstance(username, str) or _USERNAME.fullmatch(username) is None:
            raise ConfigError("Username must be a bounded local account identifier.")
        return username

    @staticmethod
    def verify_role_seed(uow) -> None:
        table = Role.__table__
        found = dict(uow.session.execute(select(table.c.code, table.c.id)).all())
        if found != dict(ROLE_IDS):
            raise ConfigError("Fixed application roles have not been provisioned correctly.")

    def login(self, username, password, remote_ip="127.0.0.1") -> LoginResult:
        self.admission.admit(remote_ip)
        valid_name = isinstance(username, str) and _USERNAME.fullmatch(username) is not None
        row = self.tx.run_db_tx(
            lambda uow: UserRepo(uow).get_by_username(username) if valid_name else None
        )
        matched = self._kdf(
            self.passwords.verify_password, password, row.password_scrypt if row else None
        )
        if row is None or matched != VerifyOutcome.MATCH:
            self.tx.run_db_tx(lambda uow: self._audit(uow, None, "auth.login", outcome="denied"))
            raise PermissionDenied("Authentication failed.")
        token = secrets.token_urlsafe(32)
        digest = token_sha256(token)

        def issue(uow):
            locked = UserRepo(uow).lock_user(row.id)
            if (
                locked is None
                or locked.is_disabled
                or locked.password_scrypt != row.password_scrypt
            ):
                return None
            now = self.clock.now()
            expires = now + self.policy.absolute_lifetime
            session_id = SessionTokenRepo(uow).issue(
                user_id=locked.id, token_hash=digest, issued_at=now, expires_at=expires
            )
            assignments = AssignmentRepo(uow, self.clock).assignments_for_user(locked.id)
            principal = Principal(locked.id, locked.username, session_id, assignments, expires)
            self._audit(uow, principal, "auth.login", target_id=locked.id)
            return LoginResult(token, expires, UserView.from_row(locked))

        result = self.tx.run_db_tx(issue)
        if result is None:
            self.tx.run_db_tx(lambda uow: self._audit(uow, None, "auth.login", outcome="denied"))
            raise PermissionDenied("Authentication failed.")
        return result

    @staticmethod
    def _session_ids_for_user(uow, user_id) -> tuple[UUID, ...]:
        table = SessionModel.__table__
        return tuple(
            uow.session.execute(
                select(table.c.id).where(table.c.user_id == user_id, table.c.revoked_at.is_(None))
            )
            .scalars()
            .all()
        )

    def _principal(self, uow, token, *, touch=True, target_users=()) -> Principal:
        digest = token_sha256(token)
        sessions = SessionTokenRepo(uow)
        identified = sessions.get_by_token_hash(digest)
        if identified is None:
            raise PermissionDenied("Authentication failed.")
        users = UserRepo(uow)
        user_ids = sorted({identified.user_id, *target_users}, key=lambda value: value.bytes)
        locked_users = {uid: users.lock_user(uid) for uid in user_ids}
        actor = locked_users[identified.user_id]
        session_ids = {identified.id}
        for uid in target_users:
            session_ids.update(self._session_ids_for_user(uow, uid))
        locked_sessions = {
            sid: sessions.lock_by_id(sid)
            for sid in sorted(session_ids, key=lambda value: value.bytes)
        }
        current = locked_sessions[identified.id]
        now = self.clock.now()
        if (
            actor is None
            or actor.is_disabled
            or current is None
            or current.user_id != actor.id
            or current.token_hash != digest
            or current.revoked_at is not None
            or current.expires_at <= now
            or now < current.issued_at
            or (
                self.policy.idle_timeout is not None
                and now >= current.last_seen_at + self.policy.idle_timeout
            )
        ):
            raise PermissionDenied("Authentication failed.")
        assignments = AssignmentRepo(uow, self.clock).assignments_for_user(actor.id)
        if touch and now > current.last_seen_at:
            sessions.touch(current.id, last_seen_at=now)
        return Principal(actor.id, actor.username, current.id, assignments, current.expires_at)

    def session(self, token, touch=True) -> Principal:
        return self.tx.run_db_tx(lambda uow: self._principal(uow, token, touch=touch))

    def authorize_in_uow(self, uow, token, action_id, scope_or_resolver):
        """For trusted workflow callbacks: auth locks first in their existing UnitOfWork."""
        principal = self._principal(uow, token)
        scope = (
            scope_or_resolver(uow, principal) if callable(scope_or_resolver) else scope_or_resolver
        )
        self.permissions.require(principal, action_id, scope)
        return principal

    def execute(self, token, action_id, scope_or_resolver, fn):
        """Authorize and execute a DB-only callback in one transaction, never nested."""

        def operation(uow):
            principal = self._principal(uow, token)
            scope = (
                scope_or_resolver(uow, principal)
                if callable(scope_or_resolver)
                else scope_or_resolver
            )
            self.permissions.require(principal, action_id, scope)
            return fn(uow, principal)

        return self.tx.run_db_tx(operation)

    def logout(self, token) -> None:
        digest = token_sha256(token)

        def operation(uow):
            sessions = SessionTokenRepo(uow)
            identified = sessions.get_by_token_hash(digest)
            if identified is None:
                return
            user = UserRepo(uow).lock_user(identified.user_id)
            current = sessions.lock_by_id(identified.id)
            if current is not None and current.revoked_at is None:
                sessions.revoke_session(current.id, revoked_at=self.clock.now())
                assignments = AssignmentRepo(uow, self.clock).assignments_for_user(current.user_id)
                principal = (
                    Principal(user.id, user.username, current.id, assignments, current.expires_at)
                    if user
                    else None
                )
                self._audit(uow, principal, "auth.logout", target_id=current.user_id)

        self.tx.run_db_tx(operation)

    def bootstrap_admin(self, username, password) -> UserView:
        username = self._username(username)
        verifier = self._kdf(self.passwords.hash_password, password)
        user_id = uuid4()

        def operation(uow):
            uow.session.execute(text("SELECT pg_advisory_xact_lock(719331803107)"))
            self.verify_role_seed(uow)
            if uow.session.execute(select(AppUser.__table__.c.id).limit(1)).first() is not None:
                raise PermissionDenied("Bootstrap is already complete.")
            row = UserRepo(uow).create(
                username=username,
                password_scrypt=verifier,
                created_at=self.clock.now(),
                user_id=user_id,
            )
            AssignmentRepo(uow, self.clock).grant(
                user_id=row.id, role_id=ROLE_IDS["administrator"], scope_type="all"
            )
            self._audit(uow, None, "auth.bootstrap", target_id=row.id)
            return UserView.from_row(row)

        return self.tx.run_db_tx(operation)

    def create_user(self, token, username, password) -> UserView:
        self.execute(token, "RA-03", AccessScope(), lambda _uow, _principal: None)
        username = self._username(username)
        verifier = self._kdf(self.passwords.hash_password, password)
        user_id = uuid4()

        def operation(uow, principal):
            self.verify_role_seed(uow)
            row = UserRepo(uow).create(
                username=username,
                password_scrypt=verifier,
                created_at=self.clock.now(),
                user_id=user_id,
            )
            self._audit(uow, principal, "auth.user_created", target_id=row.id)
            return UserView.from_row(row)

        return self.execute(token, "RA-03", AccessScope(), operation)

    def _mutate_user(self, token, user_id, fn):
        def operation(uow):
            principal = self._principal(uow, token, target_users=(user_id,))
            self.permissions.require(principal, "RA-03", AccessScope())
            target = UserRepo(uow).get(user_id)
            if target is None:
                raise AuthSvcError("Target account does not exist.")
            return fn(uow, principal, target)

        return self.tx.run_db_tx(operation)

    def change_password(self, token, user_id, new_password) -> None:
        self.execute(token, "RA-03", AccessScope(), lambda _uow, _principal: None)
        verifier = self._kdf(self.passwords.hash_password, new_password)

        def operation(uow, principal, target):
            now = max(self.clock.now(), target.updated_at)
            if not UserRepo(uow).update_password(user_id, password_scrypt=verifier, updated_at=now):
                raise AuthSvcError("Account update did not complete.")
            SessionTokenRepo(uow).revoke_all_for_user(user_id, at=now)
            self._audit(uow, principal, "auth.password_changed", target_id=user_id)

        self._mutate_user(token, user_id, operation)

    def set_disabled(self, token, user_id, is_disabled=True) -> None:
        if type(is_disabled) is not bool:
            raise ConfigError("Disabled status must be a boolean.")

        def operation(uow, principal, target):
            now = max(self.clock.now(), target.updated_at)
            if not UserRepo(uow).set_disabled(user_id, is_disabled=is_disabled, updated_at=now):
                raise AuthSvcError("Account update did not complete.")
            if is_disabled:
                SessionTokenRepo(uow).revoke_all_for_user(user_id, at=now)
            self._audit(
                uow,
                principal,
                "auth.user_disabled" if is_disabled else "auth.user_enabled",
                target_id=user_id,
            )

        self._mutate_user(token, user_id, operation)

    def grant_role(
        self, token, user_id, role_code, *, scope_type="all", project_id=None, environment_id=None
    ) -> AssignmentRow:
        if role_code not in ROLE_IDS:
            raise ConfigError("Unknown application role.")
        valid_scope = (
            (scope_type == "all" and project_id is None and environment_id is None)
            or (scope_type == "project" and project_id is not None and environment_id is None)
            or (
                scope_type == "environment"
                and project_id is not None
                and environment_id is not None
            )
        )
        if not valid_scope:
            raise ConfigError("Assignment project and environment scope must be paired.")

        def operation(uow, principal, target):
            self.verify_role_seed(uow)
            if environment_id is not None:
                environment = EnvironmentRepo(uow).get(environment_id)
                if environment is None or environment.project_id != project_id:
                    raise ConfigError("Assignment environment does not belong to this project.")
            row = AssignmentRepo(uow, self.clock).grant(
                user_id=user_id,
                role_id=ROLE_IDS[role_code],
                scope_type=scope_type,
                project_id=project_id,
                environment_id=environment_id,
            )
            self._audit(
                uow,
                principal,
                "auth.role_granted",
                target_id=target.id,
                detail={"role": role_code, "scope_type": scope_type},
            )
            return row

        return self._mutate_user(token, user_id, operation)

    def revoke_role(self, token, user_id, assignment_id) -> bool:
        def operation(uow, principal, target):
            changed = AssignmentRepo(uow, self.clock).revoke(
                assignment_id=assignment_id, user_id=user_id
            )
            if changed:
                self._audit(uow, principal, "auth.role_revoked", target_id=target.id)
            return changed

        return self._mutate_user(token, user_id, operation)

    def list_users(self, token) -> tuple[UserView, ...]:
        def operation(uow, _principal):
            rows = (
                uow.session.execute(
                    select(*UserRepo._columns()).order_by(AppUser.__table__.c.username)
                )
                .mappings()
                .all()
            )
            return tuple(UserView.from_row(UserRepo._to_row(row)) for row in rows)

        return self.execute(token, "RA-03", AccessScope(), operation)

    def list_assignments(self, token, user_id) -> tuple[AssignmentRow, ...]:
        return self.execute(
            token,
            "RA-03",
            AccessScope(),
            lambda uow, _principal: AssignmentRepo(uow, self.clock).assignments_for_user(user_id),
        )
