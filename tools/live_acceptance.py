"""Actual HTTP-only stand acceptance. Private credentials are read once from stdin.

Run only beside an already started API and its single worker. This program does
not start Docker/PostgreSQL or execute the core directly. A timed-out, failed or
quarantined run is a failure, never substituted with a simulated result.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import socket
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode

# Run from a source checkout without requiring an installation or ambient PYTHONPATH.
_SOURCE = Path(__file__).resolve().parents[1] / "src"
if str(_SOURCE) not in sys.path:
    sys.path.insert(0, str(_SOURCE))
from authsvc.client.api_client import APIClient, ClientError  # noqa: E402

_NAMES = {
    "pg_password": "init_only",
    "iam_admin_bootstrap": "init_only",
    "iam_service_client_secret": "runtime",
    "iam_probe_password": "runtime",
}


class AcceptanceFailureError(Exception):
    pass


def safe_run_summary(payload):
    run = payload["run"]
    return {
        "run_id": run["id"],
        "plan_id": run["plan_id"],
        "state": run["state"],
        "outcome": run.get("outcome"),
        "fencing_generation": run.get("fencing_generation"),
        "started_at": run.get("started_at"),
        "finished_at": run.get("finished_at"),
        "steps": [
            {
                "seq": row["seq"],
                "action": row["adapter_action"],
                "state": row["state"],
                "result": row.get("result"),
                "consequences": row.get("consequences"),
            }
            for row in payload.get("steps", [])
        ],
    }


def preservation_proof(before, after, before_verify, after_verify):
    def identity(report, kind):
        return {(item["id"], item.get("created")) for item in report["resources"][kind]}

    if (
        not before.get("consistent")
        or not after.get("consistent")
        or before.get("origin") != after.get("origin")
        or not before_verify.get("readiness", {}).get("ready")
        or not after_verify.get("readiness", {}).get("ready")
        or before_verify.get("managed") != after_verify.get("managed")
    ):
        raise AcceptanceFailureError("PRESERVATION_READBACK_FAILED")
    old_volume = identity(before, "volume")
    new_volume = identity(after, "volume")
    old_containers = identity(before, "container")
    new_containers = identity(after, "container")
    if (
        not old_volume
        or old_volume != new_volume
        or not old_containers
        or old_containers & new_containers
    ):
        raise AcceptanceFailureError("PRESERVATION_RESOURCE_IDENTITY_FAILED")
    return {
        "same_origin": True,
        "named_volume_identity_preserved": True,
        "container_identities_recreated": True,
        "managed_realm_clients_users_preserved": True,
        "post_recreate_live_pkce_verified": True,
    }


def _free_ports():
    for _ in range(50):
        first = socket.socket()
        second = socket.socket()
        postgres = socket.socket()
        try:
            first.bind(("127.0.0.1", 0))
            port = first.getsockname()[1]
            if port == 65535:
                continue
            second.bind(("127.0.0.1", port + 1))
            postgres.bind(("127.0.0.1", 0))
            return {"keycloak_http": port, "postgres": postgres.getsockname()[1]}
        except OSError:
            continue
        finally:
            first.close()
            second.close()
            postgres.close()
    raise AcceptanceFailureError("NO_FREE_LOOPBACK_PORTS")


class LiveAcceptance:
    def __init__(self, api, credentials, pins, *, timeout_s=1200):
        self.api = api
        self.credentials = credentials
        self.pins = pins
        self.timeout_s = timeout_s
        self.phase = "login"
        self.evidence = {
            "status": "RUNNING",
            "started_at": datetime.now(UTC).isoformat(),
            "source": "actual authenticated HTTP API and stored run/step results",
            "phases": [],
        }
        self.markers = {credentials["password"]}

    def _call(self, method, path, body=None):
        self.evidence["last_request"] = {"method": method, "path": path}
        return self.api.request(method, path, body)

    def _wait_run(self, run_id):
        deadline = time.monotonic() + self.timeout_s
        while time.monotonic() < deadline:
            payload = self._call("GET", "/runs/" + run_id)
            if payload["run"]["state"] == "finished":
                summary = safe_run_summary(payload)
                self.evidence["phases"].append({"phase": self.phase, **summary})
                if payload["run"]["outcome"] != "succeeded" or any(
                    row["state"] != "SUCCEEDED" for row in payload["steps"]
                ):
                    raise AcceptanceFailureError("STORED_RUN_DID_NOT_SUCCEED")
                return payload
            environment = self._call("GET", "/environments/" + payload["run"]["environment_id"])
            if environment.get("quarantined"):
                self.evidence["phases"].append({"phase": self.phase, **safe_run_summary(payload)})
                raise AcceptanceFailureError("ENVIRONMENT_QUARANTINED")
            time.sleep(1)
        raise AcceptanceFailureError("WORKER_RUN_TIMEOUT")

    def _run_plan(self, environment_id, operation):
        self.phase = operation
        plan = self._call(
            "POST", "/environments/" + environment_id + "/plans", {"operation": operation}
        )
        if plan.get("state") != "validated":
            raise AcceptanceFailureError("PLAN_NOT_VALIDATED")
        approval = self._call("POST", "/plans/" + plan["id"] + "/approve", {})
        if approval.get("plan_id") != plan["id"] or not approval.get("snapshot_sha256"):
            raise AcceptanceFailureError("APPROVAL_IDENTITY_MISMATCH")
        self.evidence.setdefault("approvals", []).append(
            {
                "plan_id": plan["id"],
                "approval_id": approval["id"],
                "snapshot_sha256": approval["snapshot_sha256"],
            }
        )
        run = self._call(
            "POST", "/plans/" + plan["id"] + "/apply", {"explicit": operation == "destroy"}
        )
        return self._wait_run(run["id"])

    def _stable_readback(self, environment_id, *, running):
        deadline = time.monotonic() + 180
        last = None
        while time.monotonic() < deadline:
            report = self._call("POST", "/environments/" + environment_id + "/reconcile", {})
            actual = report.get("readback", {})
            if report.get("quarantined") or not actual.get("consistent"):
                raise AcceptanceFailureError("RECONCILIATION_NOT_CONSISTENT")
            ready = (
                (actual.get("state") == "running" and actual.get("process") and actual.get("db"))
                if running
                else actual.get("state") == "stopped"
            )
            signature = json.dumps(actual, sort_keys=True, separators=(",", ":"))
            if ready and signature == last:
                return actual
            last = signature
            time.sleep(2)
        raise AcceptanceFailureError("STABLE_DAEMON_READBACK_TIMEOUT")

    @staticmethod
    def _verification(payload):
        rows = [row for row in payload["steps"] if row["adapter_action"] == "iam.verify"]
        if len(rows) != 1 or rows[0]["state"] != "SUCCEEDED":
            raise AcceptanceFailureError("LIVE_IAM_VERIFICATION_MISSING")
        return rows[0]["result"]

    def run(self):
        try:
            login = self.api.login(self.credentials["username"], self.credentials["password"])
            self.markers.add(login["token"])
            principal = self._call("GET", "/me")
            if not any(row.get("role_code") == "administrator" for row in principal["assignments"]):
                raise AcceptanceFailureError("ADMINISTRATOR_REQUIRED_FOR_FULL_ACCEPTANCE")
            self.phase = "create_project"
            project = self._call(
                "POST",
                "/projects",
                {
                    "name": "Приёмочный стенд " + datetime.now(UTC).strftime("%Y%m%d-%H%M%S"),
                    "description": (
                        "Синтетический стенд реальной проверки локального развёртывания."
                    ),
                },
            )
            self.evidence["project_id"] = project["id"]
            self.phase = "create_environment"
            iam_version = next(iter(self.pins["iam"]))
            pg_major = next(iter(self.pins["postgres"]))
            body = {
                "iam_version": iam_version,
                "pg_major": int(pg_major),
                "iam_digest": self.pins["iam"][iam_version]["index_digest"],
                "pg_digest": self.pins["postgres"][pg_major]["index_digest"],
                "ports": self.credentials.get("ports") or _free_ports(),
                "container_env": {},
            }
            environment = self._call("POST", "/projects/" + project["id"] + "/environments", body)
            env_id = environment["id"]
            self.evidence["environment_id"] = env_id
            self.evidence["pins"] = {"iam": body["iam_digest"], "postgres": body["pg_digest"]}
            if environment.get("state") != "ready":
                raise AcceptanceFailureError("INITIAL_DAEMON_BINDING_NOT_READY")
            self.phase = "stage_os_secrets"
            values = self.credentials.get("secret_values", {})
            for name, secret_class in _NAMES.items():
                value = values.get(name) or secrets.token_urlsafe(32)
                self.markers.add(value)
                result = self._call(
                    "POST",
                    "/admin/secrets",
                    {"environment_id": env_id, "name": name, "class": secret_class, "value": value},
                )
                if result.get("state") != "active" or result.get("active_version") != result.get(
                    "version"
                ):
                    raise AcceptanceFailureError("SECRET_OS_READBACK_OR_ACTIVATION_FAILED")
            self._call(
                "PUT",
                "/environments/" + env_id + "/iam-config",
                {
                    "realm": "authsvc",
                    "client_id": "authsvc-public",
                    "username": "demo",
                    "redirect_uri": "http://127.0.0.1:18443/callback",
                },
            )
            deployed = self._run_plan(env_id, "deploy")
            before_verify = self._verification(deployed)
            before = self._stable_readback(env_id, running=True)
            self._run_plan(env_id, "stop")
            self._stable_readback(env_id, running=False)
            self._run_plan(env_id, "start")
            after = self._stable_readback(env_id, running=True)
            # Verification does not configure/import, so missing data cannot be re-seeded here.
            verified = self._run_plan(env_id, "verify")
            after_verify = self._verification(verified)
            self.evidence["preservation"] = preservation_proof(
                before, after, before_verify, after_verify
            )
            self.evidence["readiness"] = after_verify["readiness"]
            self.evidence["managed_actual"] = after_verify["managed"]
            self.evidence["audit_rows_returned"] = len(
                self._call("GET", "/audit?" + urlencode({"environment_id": env_id, "limit": 1000}))
            )
            self.evidence["status"] = "PASS"
        except ClientError as error:
            self.evidence.update(
                status="FAIL",
                failed_phase=self.phase,
                diagnostic="HTTP_REQUEST_REFUSED",
                http_status=error.status,
            )
        except AcceptanceFailureError as error:
            self.evidence.update(status="FAIL", failed_phase=self.phase, diagnostic=str(error))
        except Exception:
            self.evidence.update(
                status="FAIL", failed_phase=self.phase, diagnostic="UNEXPECTED_RUNTIME_FAILURE"
            )
        finally:
            with contextlib.suppress(Exception):
                self.api.logout()
            self.evidence["finished_at"] = datetime.now(UTC).isoformat()
        encoded = json.dumps(self.evidence, ensure_ascii=False, allow_nan=False)
        if any(marker and marker in encoded for marker in self.markers):
            return {
                "status": "FAIL",
                "diagnostic": "OUTPUT_SECRET_SCAN_REFUSED",
                "failed_phase": self.phase,
            }
        return self.evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8765")
    parser.add_argument(
        "--pins",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "config" / "accepted-pins.json",
    )
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--timeout", type=int, default=1200)
    args = parser.parse_args()
    evidence = {"status": "FAIL", "diagnostic": "PRIVATE_INPUT_INVALID"}
    try:
        raw = sys.stdin.buffer.read(16385)
        if len(raw) > 16384:
            raise ValueError
        credentials = json.loads(raw.decode("utf-8"))
        if (
            not isinstance(credentials, dict)
            or not isinstance(credentials.get("username"), str)
            or not isinstance(credentials.get("password"), str)
        ):
            raise ValueError
        if not 1 <= args.timeout <= 3600:
            raise ValueError
        with args.pins.open(encoding="utf-8") as handle:
            pins = json.load(handle)
        evidence = LiveAcceptance(
            APIClient(args.base_url), credentials, pins, timeout_s=args.timeout
        ).run()
    except Exception:
        pass
    encoded = json.dumps(evidence, ensure_ascii=False, indent=2) + "\n"
    if args.evidence:
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            dir=args.evidence.parent,
            prefix=".acceptance-",
            mode="w",
            encoding="utf-8",
            delete=False,
        ) as handle:
            temporary = handle.name
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, args.evidence)
        print(json.dumps({"status": evidence["status"], "evidence": str(args.evidence)}))  # noqa: T201
    else:
        print(encoded, end="")  # noqa: T201
    return 0 if evidence.get("status") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
