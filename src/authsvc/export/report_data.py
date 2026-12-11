"""Collect allowlisted records inside the caller's authorized SQL transaction."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from sqlalchemy import or_, select

from authsvc.auth.permissions import AccessScope
from authsvc.export.guards import FIELDS
from authsvc.storage.models import AuditEvent, Environment, Plan, Project, Run, Step

_SQL_PROVENANCE = object()
_TABLES = {
    "projects": Project.__table__,
    "environments": Environment.__table__,
    "plans": Plan.__table__,
    "runs": Run.__table__,
    "steps": Step.__table__,
    "audit": AuditEvent.__table__,
}


@dataclass(frozen=True, slots=True)
class StoredReport:
    sections: dict[str, tuple[dict, ...]]
    generated_at: datetime
    _provenance: object = field(repr=False)


def _scalar(value):
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def collect_report(
    uow, principal, permissions, clock, *, project_id=None, environment_id=None, limit=None
) -> StoredReport:
    """No adapter, OS backend, live status or raw log is consulted by this collector."""
    env_table = Environment.__table__
    env_rows = uow.session.execute(select(env_table.c.id, env_table.c.project_id)).all()
    env_projects = dict(env_rows)
    selected_envs = {
        eid
        for eid, pid in env_rows
        if (environment_id is None or environment_id == eid)
        and (project_id is None or project_id == pid)
        and permissions.allows(principal, "RA-07", AccessScope(pid, eid))
    }
    selected_projects = {env_projects[eid] for eid in selected_envs}
    projects = uow.session.execute(select(Project.__table__.c.id)).scalars().all()
    selected_projects.update(
        pid
        for pid in projects
        if (project_id is None or project_id == pid)
        and environment_id is None
        and permissions.allows(principal, "RA-07", AccessScope(pid))
    )
    sections = {}
    plan_ids = set()
    run_ids = set()
    for section, table in _TABLES.items():
        statement = select(*(table.c[name] for name in FIELDS[section]))
        if section == "projects":
            statement = statement.where(table.c.id.in_(selected_projects))
        elif section == "environments":
            statement = statement.where(table.c.id.in_(selected_envs))
        elif section == "plans":
            statement = statement.where(table.c.environment_id.in_(selected_envs))
        elif section == "runs":
            statement = statement.where(table.c.plan_id.in_(plan_ids))
        elif section == "steps":
            statement = statement.where(table.c.run_id.in_(run_ids))
        elif section == "audit":
            predicate = table.c.project_id.in_(selected_projects)
            if (
                project_id is None
                and environment_id is None
                and permissions.allows(principal, "RA-07", AccessScope())
            ):
                predicate = or_(predicate, table.c.project_id.is_(None))
            statement = statement.where(predicate)
        statement = statement.order_by(table.c.id)
        if limit is not None:
            statement = statement.limit(limit)
        rows = uow.session.execute(statement).mappings().all()
        if section == "audit":
            rows = [
                row
                for row in rows
                if (
                    row["environment_id"] is None
                    and permissions.allows(principal, "RA-07", AccessScope(row["project_id"]))
                )
                or row["environment_id"] in selected_envs
            ]
        if section == "plans":
            plan_ids = {row["id"] for row in rows}
        if section == "runs":
            run_ids = {row["id"] for row in rows}
        sections[section] = tuple(
            {key: _scalar(value) for key, value in row.items()} for row in rows
        )
    return StoredReport(sections, clock.now(), _SQL_PROVENANCE)
