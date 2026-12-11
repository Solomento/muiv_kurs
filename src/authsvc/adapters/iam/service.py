"""Keycloak desired state setup/readback and a real code+PKCE readiness probe."""

from __future__ import annotations

from urllib.parse import quote, urlencode

from authsvc.adapters.deployment.naming import http_port, management_port
from authsvc.adapters.iam.admin_client import AdminClient, HTTPTransport, token_request
from authsvc.adapters.iam.diff import desired_configuration, managed_diff, managed_projection
from authsvc.adapters.iam.oidc_probe import probe_authorization_code
from authsvc.adapters.iam.readiness import ReadinessReport, management_health, require_ready
from authsvc.core.errors import AuthSvcError, ConfigError, OwnershipError
from authsvc.secrets.port import SecretRef

_MANAGER_ROLES = (
    "manage-realm",
    "view-realm",
    "manage-users",
    "view-users",
    "query-users",
    "manage-clients",
    "view-clients",
)


class IAMAdapter:
    def __init__(self, *, secret_backend, deployment=None, transport=None, timeout_s=10):
        self.secret_backend = secret_backend
        self.deployment = deployment
        self.transport = transport or HTTPTransport(timeout_s)

    def _secret(self, args, name):
        refs = args.get("secret_refs", [])
        if isinstance(refs, dict):
            refs = [dict(v, name=k) for k, v in refs.items() if isinstance(v, dict)]
        values = [r for r in refs if r.get("name") == name]
        if len(values) != 1 or type(values[0].get("version")) is not int:
            raise ConfigError("Required IAM secret reference/version is missing.")
        slot = values[0]
        value = self.secret_backend.get(SecretRef(slot["ref"]), slot["version"])
        if value is None:
            raise AuthSvcError("Required IAM secret is unavailable.")
        return value.reveal()

    def _require_owned_process(self, environment):
        if self.deployment is None:
            return
        state = self.deployment.probe_state(environment)
        if not state.get("consistent") or state.get("state") == "unknown":
            raise OwnershipError("Managed IAM endpoint ownership could not be verified.")
        if not state.get("process") or not state.get("db"):
            error = AuthSvcError("Managed IAM process or database is not ready.")
            error.diagnostics = tuple(
                code
                for key, code in (("process", "PROCESS_NOT_READY"), ("db", "DB_NOT_READY"))
                if not state.get(key)
            )
            raise error

    def _base(self, environment):
        return f"http://127.0.0.1:{http_port(environment)}"

    def _client(self, environment, args, *, bootstrap=False, cancel=None):
        base = self._base(environment)
        if bootstrap:
            if args.get("bootstrap") is not True:
                raise ConfigError(
                    "Bootstrap credential use requires an explicit initial-setup plan."
                )
            token = token_request(
                self.transport,
                base,
                "master",
                {
                    "grant_type": "password",
                    "client_id": "admin-cli",
                    "username": "bootstrap-admin",
                    "password": self._secret(args, "iam_admin_bootstrap"),
                },
            )
        else:
            desired = desired_configuration(args)
            token = token_request(
                self.transport,
                base,
                desired["realm"]["realm"],
                {
                    "grant_type": "client_credentials",
                    "client_id": "authsvc-manager",
                    "client_secret": self._secret(args, "iam_service_client_secret"),
                },
            )
        return AdminClient(base, token, self.transport, cancel)

    def _find_client(self, client, path, client_id):
        found = client.request(
            "GET", path + "/clients?" + urlencode({"clientId": client_id, "search": "false"})
        )
        found = [x for x in found if x.get("clientId") == client_id]
        if len(found) > 1:
            raise ConfigError("IAM client identifier is ambiguous.")
        return found[0] if found else None

    def _find_user(self, client, path, username):
        found = client.request(
            "GET", path + "/users?" + urlencode({"username": username, "exact": "true"})
        )
        found = [x for x in found if x.get("username") == username]
        if len(found) > 1:
            raise ConfigError("IAM user identifier is ambiguous.")
        return found[0] if found else None

    def configure(self, environment, args, *, cancel=None):
        self._require_owned_process(environment)
        desired = desired_configuration(args)
        realm = desired["realm"]["realm"]
        import time

        deadline = time.monotonic() + 180
        while not management_health(self.transport, management_port(environment)):
            if cancel is not None:
                cancel.before_effect()
            if time.monotonic() >= deadline:
                raise AuthSvcError(
                    "IAM management readiness did not become available before setup."
                )
            time.sleep(1)
        path = "/admin/realms/" + quote(realm, safe="")
        bootstrap = args.get("bootstrap") is True
        # Initial setup is explicit and refuses an already configured manager.
        if bootstrap:
            try:
                self._client(environment, args)
            except AuthSvcError:
                pass
            else:
                raise ConfigError("Bootstrap setup refuses an existing routine service account.")
        client = self._client(environment, args, bootstrap=bootstrap, cancel=cancel)
        if bootstrap:
            raw = self.transport.request(
                "GET",
                self._base(environment) + path,
                headers={"Authorization": "Bearer " + client._token},
            )
            if raw.status == 404:
                client.request("POST", "/admin/realms", desired["realm"])
            elif raw.status != 200:
                raise AuthSvcError("IAM realm readback was refused.")
        actual_realm = client.request("GET", path)
        if managed_diff(desired["realm"], actual_realm):
            client.request("PUT", path, desired["realm"])
        for slot in ("client", "probe_client"):
            wanted = desired[slot]
            actual_client = self._find_client(client, path, wanted["clientId"])
            if actual_client is None:
                client.request("POST", path + "/clients", wanted)
            elif managed_diff(wanted, actual_client):
                merged = dict(wanted)
                merged["attributes"] = {
                    **actual_client.get("attributes", {}),
                    **wanted["attributes"],
                }
                client.request("PUT", path + "/clients/" + actual_client["id"], merged)
        for slot in ("user", "probe_user"):
            wanted = desired[slot]
            actual_user = self._find_user(client, path, wanted["username"])
            new_user = actual_user is None
            if new_user:
                client.request("POST", path + "/users", wanted)
            elif managed_diff(wanted, actual_user):
                client.request("PUT", path + "/users/" + actual_user["id"], wanted)
            # Probe credentials are isolated. Working-user credentials, when explicitly
            # provisioned, have a different active OS-backed reference.
            names = {r.get("name") for r in args.get("secret_refs", []) if isinstance(r, dict)}
            secret_name = "iam_probe_password" if slot == "probe_user" else "iam_user_password"
            if new_user and (slot == "probe_user" or secret_name in names):
                actual_user = self._find_user(client, path, wanted["username"])
                client.request(
                    "PUT",
                    path + "/users/" + actual_user["id"] + "/reset-password",
                    {
                        "type": "password",
                        "temporary": False,
                        "value": self._secret(args, secret_name),
                    },
                )
        if bootstrap:
            manager = {
                "clientId": "authsvc-manager",
                "enabled": True,
                "protocol": "openid-connect",
                "publicClient": False,
                "serviceAccountsEnabled": True,
                "standardFlowEnabled": False,
                "directAccessGrantsEnabled": False,
                "secret": self._secret(args, "iam_service_client_secret"),
            }
            found = self._find_client(client, path, "authsvc-manager")
            if found is not None:
                raise ConfigError("Initial setup refuses an existing manager client.")
            client.request("POST", path + "/clients", manager)
            found = self._find_client(client, path, "authsvc-manager")
            account = client.request(
                "GET", path + "/clients/" + found["id"] + "/service-account-user"
            )
            realm_management = self._find_client(client, path, "realm-management")
            roles = [
                client.request(
                    "GET", path + "/clients/" + realm_management["id"] + "/roles/" + name
                )
                for name in _MANAGER_ROLES
            ]
            client.request(
                "POST",
                path
                + "/users/"
                + account["id"]
                + "/role-mappings/clients/"
                + realm_management["id"],
                roles,
            )
            # Bootstrap access ends here; actual managed-field readback uses the routine account.
        result = self.read_actual(environment, args)
        if any(result["diff"].values()):
            raise AuthSvcError("IAM managed state differs after configuration.")
        return {"configured": True, "diff": result["diff"], "managed": result["managed"]}

    def read_actual(self, environment, args):
        self._require_owned_process(environment)
        desired = desired_configuration(args)
        client = self._client(environment, args)
        path = "/admin/realms/" + quote(desired["realm"]["realm"], safe="")
        actual = {
            "realm": client.request("GET", path),
            "client": self._find_client(client, path, desired["client"]["clientId"]) or {},
            "user": self._find_user(client, path, desired["user"]["username"]) or {},
            "probe_client": self._find_client(client, path, desired["probe_client"]["clientId"])
            or {},
            "probe_user": self._find_user(client, path, desired["probe_user"]["username"]) or {},
        }
        return {
            "managed": {k: managed_projection(v, actual[k]) for k, v in desired.items()},
            "diff": {k: managed_diff(v, actual[k]) for k, v in desired.items()},
        }

    def login_code_pkce(self, environment, args):
        desired = desired_configuration(args)
        return probe_authorization_code(
            self._base(environment),
            desired["realm"]["realm"],
            desired["probe_client"]["clientId"],
            desired["probe_client"]["redirectUris"][0],
            desired["probe_user"]["username"],
            self._secret(args, "iam_probe_password"),
            working_client_id=desired["client"]["clientId"],
        )

    def probe_state(self, environment, args=None):
        args = args or {}
        stand = self.deployment.probe_state(environment) if self.deployment else {}
        health = management_health(self.transport, management_port(environment))
        functional = False
        try:
            if health and stand.get("process") and stand.get("db"):
                functional = self.login_code_pkce(environment, args)["functional_login"]
        except AuthSvcError:
            pass
        return ReadinessReport(
            bool(stand.get("process")), bool(stand.get("db")), health, functional
        ).to_dict()

    def verify(self, environment, args, *, cancel=None):
        self._require_owned_process(environment)
        import time

        deadline = time.monotonic() + 180
        while not management_health(self.transport, management_port(environment)):
            if cancel is not None:
                cancel.before_effect()
            if time.monotonic() >= deadline:
                break
            time.sleep(1)
        if cancel is not None:
            cancel.before_effect()
        readiness = self.probe_state(environment, args)
        require_ready(readiness)
        actual = self.read_actual(environment, args)
        if any(actual["diff"].values()):
            error = AuthSvcError("IAM managed fields differ from the approved desired state.")
            error.diagnostics = ("IAM_MANAGED_STATE_DIFF",)
            raise error
        return {
            "verified": True,
            "managed": actual["managed"],
            "diff": actual["diff"],
            "readiness": readiness,
        }
