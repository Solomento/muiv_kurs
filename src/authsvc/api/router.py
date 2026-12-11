"""Explicit loopback API routes with current SQL authorization and safe DTOs."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, fields, is_dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

from sqlalchemy import select, update

from authsvc.api.auth import bearer_token
from authsvc.api.errors import error_response
from authsvc.api.middleware import RequestError, checked_headers, json_body
from authsvc.auth.permissions import AccessScope
from authsvc.core.errors import AuthSvcError, ConfigError, PermissionDenied
from authsvc.export.report_data import collect_report
from authsvc.model.validation import validate_stand_config
from authsvc.planner.planner import normalize_config
from authsvc.secrets.redact import Redactor
from authsvc.storage.environment_lock import lock_environment_workflow
from authsvc.storage.models import AuditEvent, Environment, Plan
from authsvc.storage.models import Project as ProjectModel
from authsvc.storage.repo_approvals import ApprovalRepo
from authsvc.storage.repo_audit import AuditRepo
from authsvc.storage.repo_environments import EnvironmentRepo
from authsvc.storage.repo_ownership import OwnershipManifestRepo
from authsvc.storage.repo_plans import PlanRepo
from authsvc.storage.repo_projects import ProjectRepo
from authsvc.storage.repo_runs import RunRepo
from authsvc.storage.repo_steps import StepRepo


@dataclass(frozen=True, slots=True)
class Response:
    status: int = 200
    data: object = None
    headers: dict = field(default_factory=dict)
    body: bytes | None = None


def json_value(value):
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if is_dataclass(value) and not isinstance(value, type):
        forbidden = {"password_scrypt", "token_hash", "_secret"}
        if any(item.name in forbidden for item in fields(value)):
            raise ConfigError("Sensitive storage DTO cannot enter an API response.")
        return {
            item.name: json_value(getattr(value, item.name))
            for item in fields(value)
            if not item.name.startswith("_")
        }
    if isinstance(value, dict):
        return {str(key): json_value(child) for key, child in value.items()}
    if isinstance(value, (tuple, list)):
        return [json_value(child) for child in value]
    if value is None or type(value) in (str, bool, int, float):
        return value
    raise ConfigError("Unsupported response data type.")


def _uuid(value):
    try:
        return value if isinstance(value, UUID) else UUID(value)
    except ValueError, TypeError, AttributeError:
        raise RequestError(400, "A valid UUID identifier is required.") from None


def _fields(body, allowed, required=()):
    if set(body) - set(allowed) or not set(required) <= body.keys():
        raise RequestError(400, "Request contains unknown fields or lacks required fields.")


def _port_numbers(ports):
    return {
        name: binding.get("port") if isinstance(binding, dict) else binding
        for name, binding in ports.items()
    }


def _settings_changed(expected, current):
    """True when the settings a client read before its save differ from the saved ones."""
    if (
        not isinstance(expected, dict)
        or set(expected) - {"ports", "container_env"}
        or not all(isinstance(value, dict) for value in expected.values())
    ):
        raise RequestError(400, "expected: only the ports and container_env objects are compared.")
    if "ports" in expected and _port_numbers(expected["ports"]) != _port_numbers(
        current.ports or {}
    ):
        return True
    return "container_env" in expected and expected["container_env"] != (
        current.container_env or {}
    )


def _text(value, *, maximum=128, empty=False):
    if (
        not isinstance(value, str)
        or not value.isprintable()
        or (not empty and not value)
        or len(value) > maximum
    ):
        raise ConfigError("Text field violates the bounded printable input policy.")
    return value


class APIApp:
    def __init__(
        self,
        tx,
        auth,
        planner,
        versioning,
        executor,
        deployment,
        iam,
        backend,
        *,
        installation_id=None,
        allowed_hosts=("127.0.0.1", "localhost"),
        body_limit=16384,
    ):
        self.tx, self.auth, self.planner = tx, auth, planner
        self.versioning, self.executor = versioning, executor
        self.deployment, self.iam, self.backend = deployment, iam, backend
        self.installation_id = installation_id or uuid4()
        self.allowed_hosts = allowed_hosts
        self.body_limit = body_limit
        self.clock = auth.clock
        self.redactor = getattr(versioning, "redactor", None) or Redactor()

    def handle(self, method, target, headers, body=b"", *, remote_ip="127.0.0.1") -> Response:
        try:
            if remote_ip != "127.0.0.1":
                raise RequestError(403, "Only same-host loopback requests are allowed.")
            checked = checked_headers(headers, allowed_hosts=self.allowed_hosts)
            parsed = json_body(method, checked, body, limit=self.body_limit)
            url = urlsplit(target)
            if url.scheme or url.netloc or url.fragment or not url.path.startswith("/api/v1/"):
                raise RequestError(403, "Endpoint is not registered in the permission matrix.")
            query = parse_qs(url.query, keep_blank_values=True, max_num_fields=16)
            if any(len(values) != 1 for values in query.values()):
                raise RequestError(400, "Duplicate query parameter is not accepted.")
            query = {name: values[0] for name, values in query.items()}
            result = self._dispatch(method, url.path, query, checked, parsed, remote_ip)
            if isinstance(result, Response):
                return result
            return Response(200, self.redactor.payload(json_value(result)))
        except Exception as error:
            status, data = error_response(error)
            response_headers = {"Retry-After": "60"} if status == 429 else {}
            return Response(status, data, response_headers)

    dispatch = handle

    @staticmethod
    def _env(uow, environment_id):
        row = EnvironmentRepo(uow).get(environment_id)
        if row is None:
            raise RequestError(404, "Environment was not found.")
        return row

    def _env_scope(self, environment_id):
        def resolve(uow, _principal):
            row = self._env(uow, environment_id)
            return AccessScope(row.project_id, row.id)

        return resolve

    @staticmethod
    def _project_scope(project_id):
        def resolve(uow, _principal):
            if ProjectRepo(uow).get(project_id) is None:
                raise RequestError(404, "Project was not found.")
            return AccessScope(project_id)

        return resolve

    def _collection_scope(self, action):
        def resolve(_uow, principal):
            for assignment in principal.assignments:
                scope = AccessScope(assignment.project_id, assignment.environment_id)
                if self.auth.permissions.allows(principal, action, scope):
                    return scope
            return AccessScope()

        return resolve

    def _audit(
        self,
        uow,
        principal,
        action,
        target_type,
        target_id,
        *,
        project_id=None,
        environment_id=None,
        detail=None,
    ):
        roles = {item.role_code for item in principal.assignments}
        role = next(
            (name for name in ("administrator", "operator", "observer") if name in roles), "system"
        )
        AuditRepo(uow).append(
            occurred_at=self.clock.now(),
            actor_user_id=principal.user_id,
            actor_role=role,
            action_code=action,
            target_type=target_type,
            target_id=str(target_id),
            project_id=project_id,
            environment_id=environment_id,
            outcome="succeeded",
            detail=detail or {},
        )

    def _invalidate_approvals(self, uow, environment_id):
        lock_environment_workflow(uow, environment_id)
        table = Plan.__table__
        plan_ids = (
            uow.session.execute(
                select(table.c.id)
                .where(table.c.environment_id == environment_id, table.c.state == "approved")
                .order_by(table.c.id)
            )
            .scalars()
            .all()
        )
        for plan_id in plan_ids:
            plan = PlanRepo(uow).lock_plan(plan_id)
            if plan is None or plan.state != "approved":
                continue
            if plan.resume_only or self.planner._runs(uow, plan_id):
                raise AuthSvcError(
                    "An executed approved plan must be reconciled and superseded first."
                )
            ApprovalRepo(uow).spend_approvals_for_plan(plan_id, invalidated_at=self.clock.now())
            PlanRepo(uow).transition_state(plan_id, from_state="approved", to_state="validated")

    def _project_list(self, token):
        def operation(uow, principal):
            projects = ProjectRepo(uow).list_projects()
            env = Environment.__table__
            pairs = uow.session.execute(select(env.c.id, env.c.project_id)).all()
            return tuple(
                project
                for project in projects
                if self.auth.permissions.allows(principal, "RA-01", AccessScope(project.id))
                or any(
                    pid == project.id
                    and self.auth.permissions.allows(principal, "RA-01", AccessScope(pid, eid))
                    for eid, pid in pairs
                )
            )

        return self.auth.execute(token, "RA-01", self._collection_scope("RA-01"), operation)

    def _project_write(self, token, method, project_id, body):
        _fields(body, {"name", "description"})
        if method != "DELETE":
            for name, value in body.items():
                if value is not None:
                    _text(value, maximum=128 if name == "name" else 4096, empty=name != "name")
            self.redactor.leak_scan(body)

        def operation(uow, principal):
            repo = ProjectRepo(uow)
            if method == "DELETE":
                env = Environment.__table__
                if uow.session.execute(
                    select(env.c.id)
                    .where(env.c.project_id == project_id, env.c.removed_at.is_(None))
                    .limit(1)
                ).first():
                    raise AuthSvcError("Remove active environments before archiving their project.")
                repo.archive(project_id, archived_at=self.clock.now())
            else:
                repo.lock_project(project_id)
                if body:
                    uow.session.execute(
                        update(ProjectModel.__table__)
                        .where(ProjectModel.__table__.c.id == project_id)
                        .values(**body)
                    )
            self._audit(
                uow,
                principal,
                "project.archived" if method == "DELETE" else "project.updated",
                "project",
                project_id,
                project_id=project_id,
            )
            return repo.get(project_id)

        return self.auth.execute(token, "RA-08", self._project_scope(project_id), operation)

    def _environment_list(self, token, project_id):
        def operation(uow, principal):
            table = Environment.__table__
            rows = (
                uow.session.execute(
                    select(*EnvironmentRepo._columns())
                    .where(table.c.project_id == project_id)
                    .order_by(table.c.created_at)
                )
                .mappings()
                .all()
            )
            return tuple(
                EnvironmentRepo._to_row(row)
                for row in rows
                if self.auth.permissions.allows(
                    principal, "RA-01", AccessScope(project_id, row["id"])
                )
            )

        # Parent visibility never authorizes another environment's contents.
        def scope(_uow, principal):
            direct = AccessScope(project_id)
            if self.auth.permissions.allows(principal, "RA-01", direct):
                return direct
            for assignment in principal.assignments:
                if assignment.project_id == project_id:
                    candidate = AccessScope(project_id, assignment.environment_id)
                    if self.auth.permissions.allows(principal, "RA-01", candidate):
                        return candidate
            return direct

        return self.auth.execute(token, "RA-01", scope, operation)

    def _create_environment(self, token, project_id, body):
        from authsvc.adapters.deployment.template import typed_pins

        self.auth.execute(
            token, "RA-08", self._project_scope(project_id), lambda _uow, _principal: None
        )
        report = validate_stand_config(body, accepted_pins=typed_pins(self.deployment.pins))
        if not report.is_valid:
            first = report.errors[0]
            # The HTTP error stays CFG-1001; the validator's own code is kept in the
            # message so a platform digest (CFG-2012) is told apart from a typo.
            # Path and message are capped at 256 each; the error text is capped too.
            raise ConfigError(f"{first.code} {first.field_path}: {first.message}"[:256])
        config = report.normalized
        if config.secret_refs:
            raise ConfigError("Initial secret references are allocated by write-only staging.")
        identity = self.deployment.daemon_identity()
        env_id = uuid4()
        installation_id = uuid4()
        pins = self.deployment.pins

        def operation(uow, principal):
            row = EnvironmentRepo(uow).create(
                env_id=env_id,
                installation_id=installation_id,
                project_id=project_id,
                iam_version=config.iam_version,
                pg_major=config.pg_major,
                iam_digest=config.iam_digest,
                pg_digest=config.pg_digest,
                amd64_manifest_digests={
                    "iam": pins["iam"][config.iam_version]["linux_amd64_manifest_digest"],
                    "postgres": pins["postgres"][str(config.pg_major)][
                        "linux_amd64_manifest_digest"
                    ],
                },
                stand_dir=str(Path(self.deployment.stand_root) / env_id.hex),
                compose_project_name="authsvc_" + env_id.hex,
                ports={name: port.port for name, port in config.ports.items()},
                container_env=dict(config.container_env),
                daemon_id=identity["daemon_id"],
                daemon_root_dir=identity["daemon_root_dir"],
                docker_context=identity["docker_context"],
                daemon_rootless=identity["daemon_rootless"],
                created_at=self.clock.now(),
            )
            self._audit(
                uow,
                principal,
                "environment.created",
                "environment",
                env_id,
                project_id=project_id,
                environment_id=env_id,
            )
            return row

        created = self.auth.execute(token, "RA-08", self._project_scope(project_id), operation)
        readback = self.deployment.probe_state(created)
        if readback.get("consistent") is True and readback.get("state") == "absent":

            def mark_ready(uow, principal):
                lock_environment_workflow(uow, env_id)
                current = EnvironmentRepo(uow).lock_environment(env_id)
                if current.active_run_id is None and not current.quarantined:
                    EnvironmentRepo(uow).update_state(env_id, state="ready")
                    self._audit(
                        uow,
                        principal,
                        "environment.initial_readback",
                        "environment",
                        env_id,
                        project_id=project_id,
                        environment_id=env_id,
                        detail={"state": "absent"},
                    )
                return EnvironmentRepo(uow).get(env_id)

            return self.auth.execute(token, "RA-08", self._env_scope(env_id), mark_ready)
        return created

    def _environment_write(self, token, method, environment_id, body):
        action = "RA-08" if method == "DELETE" else "RA-09"

        def operation(uow, principal):
            env = self._env(uow, environment_id)
            lock_environment_workflow(uow, environment_id)
            if method == "DELETE":
                if env.removed_at is None:
                    raise AuthSvcError(
                        "A registry record can be archived only after approved removal."
                    )
                return env
            _fields(
                body,
                {
                    "ports",
                    "container_env",
                    "iam_version",
                    "pg_major",
                    "iam_digest",
                    "pg_digest",
                    "expected",
                },
            )
            changes = {name: value for name, value in body.items() if name != "expected"}
            # The row is read again under its lock: a request that waited for the
            # workflow lock merges its change into the settings saved meanwhile.
            current = EnvironmentRepo(uow).lock_environment(environment_id)
            if (
                current.active_run_id is not None
                or current.removed_at is not None
                or current.quarantined
                or OwnershipManifestRepo(uow).get_latest(environment_id) is not None
            ):
                # A created stand keeps the ports and container variables it was
                # created with: a plan for an existing stand does not recreate its
                # containers, so a changed setting would never reach them.
                raise RequestError(
                    409,
                    "Settings can be changed only before the stand is created, while no "
                    "run occupies the environment and it is neither quarantined nor removed.",
                )
            if "expected" in body and _settings_changed(body["expected"], current):
                # The client shows settings that changed after it read them, for
                # example by an import whose answer was lost; saving the fields it
                # did not edit would write the earlier values back.
                raise RequestError(409, "The environment settings changed after they were read.")
            desired = normalize_config(current, changes)
            self.redactor.leak_scan(desired)
            self._invalidate_approvals(uow, environment_id)
            uow.session.execute(
                update(Environment.__table__)
                .where(Environment.__table__.c.id == environment_id)
                .values(
                    ports={name: binding["port"] for name, binding in desired["ports"].items()},
                    container_env=desired["container_env"],
                )
            )
            self._audit(
                uow,
                principal,
                "environment.config_updated",
                "environment",
                environment_id,
                project_id=env.project_id,
                environment_id=environment_id,
            )
            return self._env(uow, environment_id)

        return self.auth.execute(token, action, self._env_scope(environment_id), operation)

    @staticmethod
    def _checked_iam(body):
        _fields(body, {"realm", "client_id", "username", "redirect_uri"})
        for name in ("realm", "client_id", "username"):
            if name in body and (
                not isinstance(body[name], str)
                or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", body[name]) is None
            ):
                raise ConfigError("IAM identifier violates the fixed input schema.")
        if "redirect_uri" in body:
            uri = urlsplit(body["redirect_uri"])
            if (
                uri.scheme != "http"
                or uri.hostname != "127.0.0.1"
                or uri.username
                or uri.password
                or uri.query
                or uri.fragment
                or uri.path != "/callback"
                or uri.port is None
            ):
                raise ConfigError("IAM redirect URI must be an exact local callback URI.")
        return body

    @staticmethod
    def _stored_iam(uow, environment_id):
        table = AuditEvent.__table__
        row = uow.session.execute(
            select(table.c.detail)
            .where(
                table.c.environment_id == environment_id, table.c.action_code == "iam.config.saved"
            )
            .order_by(table.c.id.desc())
            .limit(1)
        ).scalar_one_or_none()
        return row.get("config", {}) if row else {}

    def _iam_config(self, token, method, environment_id, body):
        def operation(uow, principal):
            env = self._env(uow, environment_id)
            if method == "PUT":
                config = self._checked_iam(body)
                self.redactor.leak_scan(config)
                self._invalidate_approvals(uow, environment_id)
                self._audit(
                    uow,
                    principal,
                    "iam.config.saved",
                    "environment",
                    environment_id,
                    project_id=env.project_id,
                    environment_id=environment_id,
                    detail={"config": config},
                )
                return config
            return self._stored_iam(uow, environment_id)

        return self.auth.execute(token, "RA-09", self._env_scope(environment_id), operation)

    def _run_scope(self, run_id, *, own=False):
        def scope(uow, _principal):
            run = RunRepo(uow).get(run_id)
            if run is None:
                raise RequestError(404, "Run was not found.")
            env = self._env(uow, run.environment_id)
            return AccessScope(env.project_id, env.id, run.submitted_by_user_id if own else None)

        return scope

    def _audit_rows(self, token, query):
        _fields(query, {"project_id", "environment_id", "limit", "after_id"})
        project_id = _uuid(query["project_id"]) if query.get("project_id") else None
        env_id = _uuid(query["environment_id"]) if query.get("environment_id") else None
        try:
            limit = int(query.get("limit", "100"))
            after = int(query["after_id"]) if query.get("after_id") else None
        except ValueError:
            raise ConfigError("Audit pagination requires integer values.") from None
        if not 1 <= limit <= 1000:
            raise ConfigError("Audit page size must be between one and one thousand.")
        scope = (
            self._env_scope(env_id)
            if env_id
            else (AccessScope(project_id) if project_id else self._collection_scope("RA-07"))
        )

        def operation(uow, principal):
            if env_id and project_id and self._env(uow, env_id).project_id != project_id:
                raise PermissionDenied("Requested project and environment do not match.")
            rows = AuditRepo(uow).query(
                project_id=project_id, environment_id=env_id, limit=limit, after_id=after
            )
            return tuple(
                row
                for row in rows
                if self.auth.permissions.allows(
                    principal, "RA-07", AccessScope(row.project_id, row.environment_id)
                )
            )

        return self.auth.execute(token, "RA-07", scope, operation)

    def _export(self, token, body):
        _fields(body, {"format", "project_id", "environment_id"}, {"format"})
        fmt = body["format"]
        if fmt not in ("docx", "xlsx"):
            raise ConfigError("Supported export formats are docx and xlsx.")
        project_id = _uuid(body["project_id"]) if body.get("project_id") else None
        env_id = _uuid(body["environment_id"]) if body.get("environment_id") else None
        scope = (
            self._env_scope(env_id)
            if env_id
            else (AccessScope(project_id) if project_id else self._collection_scope("RA-07"))
        )

        def operation(uow, principal):
            if env_id and project_id and self._env(uow, env_id).project_id != project_id:
                raise PermissionDenied("Requested project and environment do not match.")
            return collect_report(
                uow,
                principal,
                self.auth.permissions,
                self.clock,
                project_id=project_id,
                environment_id=env_id,
            )

        report = self.auth.execute(token, "RA-07", scope, operation)
        self.redactor.leak_scan(report.sections)
        if fmt == "docx":
            from authsvc.export.docx_report import build_report

            content_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        else:
            from authsvc.export.xlsx_report import build_report

            content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        raw = build_report(report)
        return Response(
            200,
            None,
            {
                "Content-Type": content_type,
                "Content-Disposition": f'attachment; filename="deployment-report.{fmt}"',
                "X-Content-SHA256": hashlib.sha256(raw).hexdigest(),
            },
            raw,
        )

    def _admin_users(self, token, method, body):
        if method == "GET":
            return self.auth.list_users(token)
        if method == "DELETE":
            _fields(body, {"user_id"}, {"user_id"})
            self.auth.set_disabled(token, _uuid(body["user_id"]), True)
            return {"disabled": True}
        op = body.get("op", "create")
        if op == "create":
            _fields(body, {"op", "username", "password"}, {"username", "password"})
            return self.auth.create_user(token, body["username"], body["password"])
        if op == "password":
            _fields(body, {"op", "user_id", "password"}, {"user_id", "password"})
            self.auth.change_password(token, _uuid(body["user_id"]), body["password"])
            return {"password_changed": True, "sessions_revoked": True}
        if op == "enable":
            _fields(body, {"op", "user_id"}, {"user_id"})
            self.auth.set_disabled(token, _uuid(body["user_id"]), False)
            return {"disabled": False}
        raise ConfigError("Unknown user management operation.")

    def _admin_assignments(self, token, method, query, body):
        if method == "GET":
            _fields(query, {"user_id"}, {"user_id"})
            return self.auth.list_assignments(token, _uuid(query["user_id"]))
        if method == "DELETE":
            _fields(body, {"user_id", "assignment_id"}, {"user_id", "assignment_id"})
            return {
                "revoked": self.auth.revoke_role(
                    token, _uuid(body["user_id"]), _uuid(body["assignment_id"])
                )
            }
        _fields(
            body,
            {"user_id", "role_code", "scope_type", "project_id", "environment_id"},
            {"user_id", "role_code", "scope_type"},
        )
        return self.auth.grant_role(
            token,
            _uuid(body["user_id"]),
            body["role_code"],
            scope_type=body["scope_type"],
            project_id=_uuid(body["project_id"]) if body.get("project_id") else None,
            environment_id=_uuid(body["environment_id"]) if body.get("environment_id") else None,
        )

    def _dispatch(self, method, path, query, headers, body, remote_ip):
        if path == "/api/v1/auth/login" and method == "POST":
            _fields(body, {"username", "password"}, {"username", "password"})
            result = self.auth.login(body["username"], body["password"], remote_ip=remote_ip)
            return {"token": result.token, "expires_at": result.expires_at, "user": result.user}
        token = bearer_token(headers)
        if path == "/api/v1/auth/session" and method == "DELETE":
            self.auth.logout(token)
            return {"logged_out": True}
        if path in ("/api/v1/me", "/api/v1/help") and method == "GET":
            return self.auth.execute(
                token,
                "RA-01",
                self._collection_scope("RA-01"),
                lambda _uow, principal: (
                    principal
                    if path.endswith("/me")
                    else {
                        "title": "Управление развёртыванием",
                        "workflow": [
                            "Создать проект и среду",
                            "Ввести учётные данные",
                            "Подготовить и согласовать план",
                            "Применить план и проверить результат",
                        ],
                        "secret_names": [
                            "pg_password",
                            "iam_admin_bootstrap",
                            "iam_service_client_secret",
                            "iam_probe_password",
                        ],
                        "rotation_enabled": False,
                    }
                ),
            )
        if path == "/api/v1/projects":
            if method == "GET":
                return self._project_list(token)
            if method == "POST":
                _fields(body, {"name", "description"}, {"name"})
                name = _text(body["name"])
                description = body.get("description")
                if description is not None:
                    _text(description, maximum=4096, empty=True)
                self.redactor.leak_scan(body)
                project_id = uuid4()

                def create(uow, principal):
                    row = ProjectRepo(uow).create(
                        name=name,
                        description=description,
                        created_at=self.clock.now(),
                        project_id=project_id,
                    )
                    self._audit(
                        uow, principal, "project.created", "project", row.id, project_id=row.id
                    )
                    return row

                return self.auth.execute(token, "RA-08", AccessScope(), create)
        matched = re.fullmatch(r"/api/v1/projects/([^/]+)(/environments)?", path)
        if matched:
            project_id = _uuid(matched.group(1))
            if matched.group(2):
                if method == "GET":
                    return self._environment_list(token, project_id)
                if method == "POST":
                    return self._create_environment(token, project_id, body)
            elif method == "GET":
                # A parent project can be read through an actually assigned environment.
                def project_read_scope(uow, principal):
                    self._project_scope(project_id)(uow, principal)
                    direct = AccessScope(project_id)
                    if self.auth.permissions.allows(principal, "RA-01", direct):
                        return direct
                    for item in principal.assignments:
                        if item.project_id == project_id:
                            scoped = AccessScope(project_id, item.environment_id)
                            if self.auth.permissions.allows(principal, "RA-01", scoped):
                                return scoped
                    return direct

                return self.auth.execute(
                    token,
                    "RA-01",
                    project_read_scope,
                    lambda uow, _principal: ProjectRepo(uow).get(project_id),
                )
            elif method in ("PATCH", "DELETE"):
                return self._project_write(token, method, project_id, body)
        matched = re.fullmatch(r"/api/v1/environments/([^/]+)(?:/(.+))?", path)
        if matched:
            env_id, action = _uuid(matched.group(1)), matched.group(2)
            if action is None:
                if method == "GET":
                    return self.auth.execute(
                        token,
                        "RA-01",
                        self._env_scope(env_id),
                        lambda uow, _principal: self._env(uow, env_id),
                    )
                if method in ("PATCH", "DELETE"):
                    return self._environment_write(token, method, env_id, body)
            if (action == "config" and method == "PUT") or (
                action == "config:import" and method == "POST"
            ):
                return self._environment_write(token, "PATCH", env_id, body)
            if action == "iam-config" and method in ("GET", "PUT"):
                return self._iam_config(token, method, env_id, body)
            if action == "plans" and method == "POST":
                _fields(body, {"operation", "config"}, {"operation"})
                plan = self.planner.create_plan(
                    token, env_id, body["operation"], body.get("config")
                )
                return self.planner.validate_plan(token, plan.id)
            if action in ("stop", "remove") and method == "POST":
                _fields(body, {"plan_id", "explicit"}, {"plan_id"})
                plan_id = _uuid(body["plan_id"])
                required = "stand.stop" if action == "stop" else "stand.destroy"

                def check(uow, _principal):
                    plan = PlanRepo(uow).get(plan_id)
                    if (
                        plan is None
                        or plan.environment_id != env_id
                        or not any(step["adapter_action"] == required for step in plan.steps)
                    ):
                        raise ConfigError("Selected approved plan does not match this operation.")

                scope = self._env_scope(env_id)
                if action == "remove":

                    def scope(uow, _principal):
                        env = self._env(uow, env_id)
                        return AccessScope(
                            env.project_id, env.id, explicit=body.get("explicit") is True
                        )

                self.auth.execute(token, "RA-04" if action == "stop" else "RA-05", scope, check)
                return self.planner.submit_plan(
                    token, plan_id, explicit=body.get("explicit") is True
                )
            if action in ("reconcile", "quarantine:release") and method == "POST":
                _fields(body, set())
                permission = "RA-12" if action == "reconcile" else "RA-13"
                principal, env = self.auth.execute(
                    token,
                    permission,
                    self._env_scope(env_id),
                    lambda uow, who: (who, self._env(uow, env_id)),
                )

                def authorize(uow):
                    return self.auth.authorize_in_uow(
                        uow, token, permission, AccessScope(env.project_id, env.id)
                    )

                if action == "reconcile":
                    return self.executor.reconcile(env_id, authorize=authorize)
                return self.executor.release_quarantine(
                    env_id, actor_user_id=principal.user_id, authorize=authorize
                )
        matched = re.fullmatch(
            r"/api/v1/plans/([^/]+)(?:/(approve|reject|supersede|apply|validate))?", path
        )
        if matched:
            plan_id, action = _uuid(matched.group(1)), matched.group(2)
            if action is None and method == "GET":
                return self.auth.execute(
                    token,
                    "RA-01",
                    self.planner._plan_scope(plan_id),
                    lambda uow, _principal: PlanRepo(uow).get(plan_id),
                )
            if method == "POST" and action:
                if action == "apply":
                    _fields(body, {"explicit", "resume_of_run_id"})
                    # A continuation names its run; an empty or malformed id is
                    # refused and never turns into a first run of the plan.
                    if "resume_of_run_id" in body:
                        return self.planner.resume_plan(
                            token,
                            plan_id,
                            _uuid(body["resume_of_run_id"]),
                            explicit=body.get("explicit") is True,
                        )
                    return self.planner.submit_plan(
                        token, plan_id, explicit=body.get("explicit") is True
                    )
                _fields(body, set())
                operation = {
                    "approve": self.planner.approve_plan,
                    "reject": self.planner.reject_plan,
                    "supersede": self.planner.supersede_plan,
                    "validate": self.planner.validate_plan,
                }[action]
                return operation(token, plan_id)
        matched = re.fullmatch(r"/api/v1/runs/([^/]+)(/cancel)?", path)
        if matched:
            run_id = _uuid(matched.group(1))
            if matched.group(2) and method == "POST":
                _fields(body, set())

                def cancel(uow, principal):
                    changed = RunRepo(uow).request_cancellation(run_id)
                    run = RunRepo(uow).get(run_id)
                    env = self._env(uow, run.environment_id)
                    self._audit(
                        uow,
                        principal,
                        "run.cancellation_requested",
                        "run",
                        run_id,
                        project_id=env.project_id,
                        environment_id=env.id,
                    )
                    return {"cancellation_requested": changed, "run": run}

                return self.auth.execute(token, "RA-11", self._run_scope(run_id, own=True), cancel)
            if matched.group(2) is None and method == "GET":
                return self.auth.execute(
                    token,
                    "RA-01",
                    self._run_scope(run_id),
                    lambda uow, _who: {
                        "run": RunRepo(uow).get(run_id),
                        "steps": StepRepo(uow).list_for_run(run_id),
                    },
                )
        if path == "/api/v1/audit" and method == "GET":
            return self._audit_rows(token, query)
        if path == "/api/v1/exports" and method == "POST":
            return self._export(token, body)
        if path == "/api/v1/admin/users" and method in ("GET", "POST", "DELETE"):
            return self._admin_users(token, method, body)
        if path == "/api/v1/admin/assignments" and method in ("GET", "POST", "DELETE"):
            return self._admin_assignments(token, method, query, body)
        if path == "/api/v1/admin/approvals-queue" and method == "GET":

            def queue(uow, _principal):
                table = Plan.__table__
                rows = (
                    uow.session.execute(
                        select(*PlanRepo._columns())
                        .where(table.c.state == "validated")
                        .order_by(table.c.created_at)
                    )
                    .mappings()
                    .all()
                )
                return tuple(PlanRepo._to_row(row) for row in rows)

            return self.auth.execute(token, "RA-03", AccessScope(), queue)
        if path == "/api/v1/admin/secrets" and method == "POST":
            _fields(
                body,
                {"environment_id", "name", "class", "value"},
                {"environment_id", "name", "class", "value"},
            )
            return self.versioning.stage(
                token,
                _uuid(body["environment_id"]),
                body["name"],
                body["value"],
                secret_class=body["class"],
            )
        if re.fullmatch(r"/api/v1/admin/secrets/.+/rotate", path) and method == "POST":
            self.auth.execute(token, "RA-10", AccessScope(), lambda _uow, _principal: None)
            raise RequestError(
                409, "Runtime rotation is disabled pending the verified adapter gate."
            )
        raise RequestError(403, "Endpoint is not registered in the permission matrix.")
