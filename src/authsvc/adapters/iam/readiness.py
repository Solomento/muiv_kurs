"""Process, database, management health and login are separate observations."""

from dataclasses import asdict, dataclass

from authsvc.core.errors import AuthSvcError


@dataclass(frozen=True, slots=True)
class ReadinessReport:
    process: bool
    db: bool
    iam_health: bool
    functional_login: bool

    @property
    def ready(self):
        return all((self.process, self.db, self.iam_health, self.functional_login))

    def to_dict(self):
        value = asdict(self)
        value["ready"] = self.ready
        value["diagnostics"] = [
            name.upper() + "_NOT_READY"
            for name in ("process", "db", "iam_health", "functional_login")
            if not value[name]
        ]
        return value


def management_health(transport, port):
    try:
        response = transport.request("GET", f"http://127.0.0.1:{port}/health/ready")
        return response.status == 200 and response.json().get("status") == "UP"
    except AuthSvcError:
        return False


def require_ready(report):
    if report.get("ready") is True:
        return
    error = AuthSvcError("IAM readiness layers did not verify.")
    error.diagnostics = tuple(report.get("diagnostics", ()))
    raise error
