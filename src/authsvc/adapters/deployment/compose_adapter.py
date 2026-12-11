"""Rootless-only Docker adapter with per-effect daemon and ownership checks.

No caller shell is executed. Compose JSON is supplied on stdin. Secret contents
exist only in short-lived files in a private native runtime directory and are
never placed in Compose JSON, argv, returned results, SQL or diagnostic text.
"""

from __future__ import annotations

import json
import os
import pwd
import secrets
import socket
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

from authsvc.adapters.deployment.naming import (
    field,
    http_port,
    management_port,
    port_value,
    project_name,
)
from authsvc.adapters.deployment.ownership import read_manifest, verify_resources, write_manifest
from authsvc.adapters.deployment.template import (
    checked_pin,
    load_pins,
    render_compose,
    require_pg_connections,
)
from authsvc.adapters.deployment.tombstones import write_tombstone
from authsvc.core.errors import AuthSvcError, ConfigError, OwnershipError, QuarantinedEnv
from authsvc.model.paths import resolve_allowed_path
from authsvc.secrets.port import SecretRef

CONSTANT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_ALLOWED_ENV = frozenset({"PATH", "HOME", "XDG_RUNTIME_DIR", "DOCKER_CONTEXT"})


class ExternalEffectUncertainError(AuthSvcError):
    """The client ended without proving that the daemon stopped its work."""


class DockerClientNotStartedError(AuthSvcError):
    """The client process was never created, so the command changed nothing."""


def _subprocess_runner(argv, *, input=None, env, timeout=600, cancel=None):  # noqa: A002
    try:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env=env,
            start_new_session=True,
        )
    except OSError, ValueError:
        raise DockerClientNotStartedError("The Docker client could not be started.") from None
    supplied = input
    import time

    deadline = time.monotonic() + timeout
    try:
        while True:
            if cancel is not None and cancel.is_set():
                process.terminate()
                raise ExternalEffectUncertainError(
                    "Cancellation stopped the Docker client; readback is required."
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.terminate()
                raise ExternalEffectUncertainError(
                    "Docker client timeout; daemon effects require readback."
                )
            try:
                output, _ = process.communicate(input=supplied, timeout=min(0.25, remaining))
                if process.returncode:
                    raise AuthSvcError("Docker command failed; output is withheld.")
                if len(output) > 4 * 1024 * 1024:
                    raise AuthSvcError("Docker response exceeded the accepted limit.")
                return output
            except subprocess.TimeoutExpired:
                supplied = None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


class DeploymentAdapter:
    def __init__(
        self,
        *,
        context,
        stand_root,
        secret_backend,
        accepted_pins,
        runner=None,
        docker_binary="docker",
        constant_env=None,
        docker_config_dir=None,
    ):
        if (
            not isinstance(context, str)
            or not context
            or context in {"default", "desktop-linux"}
            or not all(c.isalnum() or c in "._-" for c in context)
        ):
            raise ConfigError("A dedicated named rootless Docker context is required.")
        self.context = context
        self.stand_root = Path(stand_root)
        self.stand_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.stand_root = resolve_allowed_path(self.stand_root, self.stand_root)
        self.secret_backend = secret_backend
        self.pins = load_pins(accepted_pins)
        self.runner = runner or _subprocess_runner
        # Docker commands that change the stand and whose client process was started.
        self.launched = 0
        self.docker_binary = docker_binary
        self.docker_config_dir = Path(docker_config_dir).resolve() if docker_config_dir else None
        if self.docker_config_dir is not None and not self.docker_config_dir.is_absolute():
            raise ConfigError("Dedicated Docker config directory must be absolute.")
        uid = os.getuid()
        baseline = {
            "PATH": CONSTANT_PATH,
            "HOME": pwd.getpwuid(uid).pw_dir,
            "XDG_RUNTIME_DIR": f"/run/user/{uid}",
            "DOCKER_CONTEXT": context,
        }
        if constant_env is not None:
            if set(constant_env) != _ALLOWED_ENV or constant_env.get("DOCKER_CONTEXT") != context:
                raise ConfigError("Docker subprocess environment differs from the fixed allowlist.")
            if constant_env.get("PATH") != CONSTANT_PATH:
                raise ConfigError("Docker executable search path must be application constant.")
            for key in ("HOME", "XDG_RUNTIME_DIR"):
                if not Path(constant_env[key]).is_absolute():
                    raise ConfigError("Docker runtime paths must be absolute.")
            baseline = dict(constant_env)
        self.subprocess_env = baseline

    def _run(self, args, *, payload=None, cancel=None, timeout=600, effect=False):
        # Only commands that act on the daemon carry ``cancel``. The daemon and
        # ownership probes and the file writes before such a command take time, so
        # cancellation and lease are checked again right before its client starts.
        self._authority(cancel)
        prefix = [self.docker_binary]
        if self.docker_config_dir is not None:
            prefix.extend(["--config", str(self.docker_config_dir)])
        launched = effect
        try:
            return self.runner(
                [*prefix, "--context", self.context, *args],
                input=payload,
                env=dict(self.subprocess_env),
                timeout=timeout,
                cancel=cancel,
            )
        except DockerClientNotStartedError:
            # No client process was created, so the command changed nothing.
            launched = False
            raise
        except ExternalEffectUncertainError:
            if effect or cancel is None:
                raise
            # A stopped command that cannot change the stand (a pull) leaves nothing
            # to read back: a fresh check reports the cancellation or the lost lease.
            self._authority(cancel)
            raise
        finally:
            if launched:
                # The client was started, so the command may have changed the stand,
                # however it ended.
                self.launched += 1
                started = getattr(cancel, "effect_started", None)
                if started is not None:
                    started()

    def _json(self, args):
        try:
            return json.loads(self._run(args, timeout=20))
        except TypeError, ValueError:
            raise AuthSvcError("Docker returned malformed structured data.") from None

    def daemon_identity(self):
        context = self._json(["context", "inspect", self.context])
        if (
            not isinstance(context, list)
            or len(context) != 1
            or context[0].get("Name") != self.context
        ):
            raise OwnershipError("The dedicated Docker context is unavailable.")
        endpoint = context[0].get("Endpoints", {}).get("docker", {}).get("Host", "")
        if not endpoint.startswith("unix:///") or endpoint in {
            "unix:///var/run/docker.sock",
            "unix:///run/docker.sock",
        }:
            raise OwnershipError(
                "Docker context does not identify an accepted local rootless socket."
            )
        info = self._json(["info", "--format", "{{json .}}"])
        options = info.get("SecurityOptions", [])
        rootless = any(isinstance(o, str) and "name=rootless" in o.split(",") for o in options)
        if not rootless or not info.get("ID") or not info.get("DockerRootDir"):
            raise OwnershipError("Docker daemon rootless identity could not be verified.")
        return {
            "daemon_id": info["ID"],
            "daemon_root_dir": info["DockerRootDir"],
            "docker_context": self.context,
            "daemon_rootless": True,
        }

    def _binding(self, environment):
        actual = self.daemon_identity()
        for name, value in actual.items():
            recorded = field(environment, name)
            if str(recorded) != str(value):
                raise OwnershipError("Docker daemon identity differs from the environment binding.")
        return actual

    def _directory(self, environment):
        directory = resolve_allowed_path(self.stand_root, Path(field(environment, "stand_dir")))
        if directory == self.stand_root:
            raise OwnershipError("A stand must have its own child runtime directory.")
        return directory

    def _resources(self, environment):
        project = project_name(environment)
        resources = {}
        for kind, args in (
            (
                "container",
                [
                    "ps",
                    "--all",
                    "--quiet",
                    "--filter",
                    "label=com.docker.compose.project=" + project,
                ],
            ),
            (
                "network",
                [
                    "network",
                    "ls",
                    "--quiet",
                    "--filter",
                    "label=com.docker.compose.project=" + project,
                ],
            ),
            (
                "volume",
                [
                    "volume",
                    "ls",
                    "--quiet",
                    "--filter",
                    "label=com.docker.compose.project=" + project,
                ],
            ),
        ):
            ids = self._run(args, timeout=20).split()
            # Names detect collisions even when a hostile resource omits Compose labels.
            if kind == "container":
                named = self._run(
                    ["ps", "--all", "--quiet", "--filter", "name=^/" + project + "[-_]"], timeout=20
                ).split()
                ids = sorted(set(ids + named))
            if kind in ("network", "volume"):
                suffix = "stand" if kind == "network" else "pgdata"
                named = self._run(
                    [kind, "ls", "--quiet", "--filter", "name=" + project + "_" + suffix],
                    timeout=20,
                ).split()
                ids = sorted(set(ids + named))
            if not ids:
                resources[kind] = []
                continue
            inspect_args = ["inspect"] if kind == "container" else [kind, "inspect"]
            items = self._json([*inspect_args, *ids])
            safe = []
            for item in items:
                labels = (
                    item.get("Config", {}).get("Labels", {})
                    if kind == "container"
                    else item.get("Labels", {})
                )
                name = item.get("Name", "").lstrip("/")
                ident = item.get("Id", item.get("ID", name))
                safe.append(
                    {
                        "id": ident,
                        "name": name,
                        "labels": labels or {},
                        "created": item.get("Created", item.get("CreatedAt", "")),
                        "running": bool(item.get("State", {}).get("Running", False)),
                        "health": item.get("State", {}).get("Health", {}).get("Status"),
                        "image_id": item.get("Image") if kind == "container" else None,
                    }
                )
            resources[kind] = sorted(safe, key=lambda r: r["id"])
        return resources

    def _assert_labels(self, manifest, actual):
        for resources in actual.values():
            for item in resources:
                for key, value in manifest["labels"].items():
                    if item["labels"].get(key) != value:
                        raise OwnershipError(
                            "Resource labels differ from the local origin manifest."
                        )

    def _owned(self, environment):
        manifest = read_manifest(self._directory(environment) / "ownership.json")
        if (
            manifest.get("environment_id") != str(field(environment, "id"))
            or manifest.get("installation_id") != str(field(environment, "installation_id"))
            or manifest.get("daemon") != self._binding(environment)
            or manifest.get("removed")
        ):
            raise OwnershipError("Local resource origin differs from the environment record.")
        actual = self._resources(environment)
        self._assert_labels(manifest, actual)
        verify_resources(manifest, actual)
        return manifest, actual

    @staticmethod
    def _authority(cancel):
        if cancel is None:
            return
        before = getattr(cancel, "before_effect", None)
        if before is not None:
            # A fresh check of cancellation and lease; a lost lease stays LeaseLost.
            before()
        elif cancel.is_set():
            raise AuthSvcError("Execution was cancelled before an external effect.")

    def _before(self, environment, cancel=None, *, creating=False):
        self._authority(cancel)
        if field(environment, "quarantined", False):
            raise QuarantinedEnv("Quarantined environment cannot change resources.")
        if field(environment, "state", "ready") != "ready":
            raise OwnershipError("Unknown environment cannot change resources.")
        self._binding(environment)
        if creating:
            if any(self._resources(environment).values()):
                raise OwnershipError("Existing resources collide with the new stand name.")
        else:
            self._owned(environment)

    def probe_state(self, environment):
        try:
            daemon = self._binding(environment)
            directory = self._directory(environment)
            actual = self._resources(environment)
            if not (directory / "ownership.json").exists():
                if any(actual.values()):
                    raise OwnershipError("Resources exist without a local ownership manifest.")
                return {
                    "state": "absent",
                    "consistent": True,
                    "daemon": daemon,
                    "resources": actual,
                    "process": False,
                    "db": False,
                    "exists": False,
                    "running": False,
                }
            manifest = read_manifest(directory / "ownership.json")
            if manifest.get("removed"):
                if manifest.get("daemon") != daemon:
                    raise OwnershipError("Removed stand daemon binding changed.")
                self._assert_labels(manifest, actual)
                verify_resources(manifest, actual)
                return {
                    "state": "removed",
                    "consistent": True,
                    "daemon": daemon,
                    "resources": actual,
                    "process": False,
                    "db": False,
                    "exists": False,
                    "running": False,
                    "origin": manifest["origin"],
                }
            manifest, actual = self._owned(environment)
            containers = actual["container"]
            pg = [
                x for x in containers if x["labels"].get("com.docker.compose.service") == "postgres"
            ]
            iam = [
                x for x in containers if x["labels"].get("com.docker.compose.service") == "keycloak"
            ]
            running = bool(iam and all(x["running"] for x in iam))
            return {
                "state": "running" if running else "stopped",
                "consistent": True,
                "daemon": daemon,
                "resources": actual,
                "process": running,
                "exists": True,
                "running": running,
                "db": bool(pg and all(x["running"] and x["health"] == "healthy" for x in pg)),
                "origin": manifest["origin"],
            }
        except AuthSvcError, OSError:
            return {
                "state": "unknown",
                "consistent": False,
                "diagnostic": "OWNERSHIP_OR_DAEMON_MISMATCH",
                "process": False,
                "db": False,
                "exists": None,
                "running": False,
            }

    def _read_secret(self, args, name):
        refs = args.get("secret_refs", [])
        if isinstance(refs, dict):
            refs = [dict(v, name=k) for k, v in refs.items() if isinstance(v, dict)]
        matches = [r for r in refs if r.get("name") == name]
        if len(matches) != 1 or type(matches[0].get("version")) is not int:
            raise ConfigError("Required secret reference and exact version are missing.")
        ref = matches[0]
        value = self.secret_backend.get(SecretRef(ref["ref"]), ref["version"])
        if value is None:
            raise AuthSvcError("Required secret is unavailable in the OS secret backend.")
        return value.reveal()

    @contextmanager
    def _compose_document(self, environment, args, labels, *, bootstrap=True):
        directory = self._directory(environment)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".secrets-", dir=directory) as temporary:
            os.chmod(temporary, 0o700)
            paths = {}
            for slot, ref_name in (
                ("pg_password", "pg_password"),
                ("bootstrap_password", "iam_admin_bootstrap"),
            ):
                value = (
                    self._read_secret(args, ref_name) if slot == "pg_password" or bootstrap else ""
                )
                path = Path(temporary) / slot
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(value)
                os.chmod(path, 0o444)
                paths[slot] = path
            document = render_compose(environment, self.pins, labels, paths)
            yield json.dumps(document, separators=(",", ":"))

    def _compose(self, environment, document, action, cancel=None):
        return self._run(
            [
                "compose",
                "--project-name",
                project_name(environment),
                "--project-directory",
                str(self._directory(environment)),
                "--file",
                "-",
                *action,
            ],
            payload=document,
            cancel=cancel,
            effect=True,
        )

    def _ports_available(self, environment):
        ports = field(environment, "ports", {})
        if port_value(ports, "keycloak_https") is not None:
            # Refused before any image is pulled; the template would refuse it too.
            raise ConfigError(
                "The stand publishes Keycloak over HTTP only; HTTPS is not supported."
            )
        require_pg_connections(environment)
        values = [http_port(environment), management_port(environment)]
        value = port_value(ports, "postgres")
        if value:
            values.append(value)
        if len(values) != len(set(values)):
            raise ConfigError("Stand ports collide.")
        sockets = []
        try:
            for port in values:
                sock = socket.socket()
                sockets.append(sock)
                sock.bind(("127.0.0.1", port))
        except OSError:
            raise ConfigError("A required loopback host port is already occupied.") from None
        finally:
            for sock in sockets:
                sock.close()

    def _pull_verify(self, environment, cancel):
        for kind in ("iam", "postgres"):
            image = checked_pin(environment, self.pins, kind)
            self._before(environment, cancel, creating=True)
            # A pull fills the image store; the stand itself does not change.
            self._run(["pull", "--platform", "linux/amd64", image], cancel=cancel)
            items = self._json(["image", "inspect", image])
            if not isinstance(items, list) or len(items) != 1:
                raise OwnershipError("Pinned image inspection failed.")
            item = items[0]
            expected = image.split("@", 1)[1]
            if (
                item.get("Os") != "linux"
                or item.get("Architecture") != "amd64"
                or not any(d.rsplit("@", 1)[-1] == expected for d in item.get("RepoDigests", []))
            ):
                raise OwnershipError(
                    "Pulled image does not prove the accepted index digest and platform."
                )

    def apply_step(self, action, environment, args, cancel=None):
        if not isinstance(args, dict) or set(args) & {
            "command",
            "entrypoint",
            "compose",
            "shell",
            "privileged",
        }:
            raise ConfigError("Deployment arguments contain a forbidden override.")
        if action == "stand.create":
            self._before(environment, cancel, creating=True)
            directory = self._directory(environment)
            if (directory / "ownership.json").exists():
                raise OwnershipError("Creation refuses an existing origin manifest.")
            self._ports_available(environment)
            self._pull_verify(environment, cancel)
            origin = secrets.token_hex(24)
            labels = {
                "authsvc.environment": str(field(environment, "id")),
                "authsvc.installation": str(field(environment, "installation_id")),
                "authsvc.origin": origin,
            }
            manifest = {
                "environment_id": str(field(environment, "id")),
                "installation_id": str(field(environment, "installation_id")),
                "origin": origin,
                "labels": labels,
                "daemon": self._binding(environment),
                "resources": {"container": [], "network": [], "volume": []},
                "removed": False,
            }
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            with self._compose_document(environment, args, labels) as document:
                self._before(environment, cancel, creating=True)
                write_manifest(directory / "ownership.json", manifest)
                launched = self.launched
                try:
                    self._compose(
                        environment,
                        document,
                        ["up", "--detach", "--no-build", "--pull", "never"],
                        cancel,
                    )
                finally:
                    if self.launched == launched:
                        # The compose client never started (cancellation, a lost
                        # lease or a process that could not be created), so this
                        # attempt created nothing. Its manifest is withdrawn without
                        # asking Docker, and the stand stays absent, as SQL records it.
                        (directory / "ownership.json").unlink(missing_ok=True)
                    else:
                        actual = self._resources(environment)
                        self._assert_labels(manifest, actual)
                        manifest["resources"] = actual
                        write_manifest(directory / "ownership.json", manifest)
            result = self.probe_state(environment)
            if result["state"] == "unknown":
                raise OwnershipError("Created stand failed ownership readback.")
            return {
                "action": action,
                "state": result["state"],
                "resource_ids": {k: [r["id"] for r in v] for k, v in result["resources"].items()},
            }
        if action == "stand.start":
            self._before(environment, cancel)
            manifest, actual = self._owned(environment)
            if actual["container"] and all(r["running"] for r in actual["container"]):
                return {"action": action, "state": "running", "already_running": True}
            with self._compose_document(
                environment, args, manifest["labels"], bootstrap=False
            ) as document:
                self._before(environment, cancel)
                launched = self.launched
                try:
                    self._compose(
                        environment,
                        document,
                        ["up", "--detach", "--no-build", "--pull", "never", "--force-recreate"],
                        cancel,
                    )
                finally:
                    # A compose client that never started (cancellation, a lost
                    # lease or a process that could not be created) changed
                    # nothing: the manifest stays as it is, Docker is not asked,
                    # and the original exception reaches the executor.
                    if self.launched != launched:
                        actual = self._resources(environment)
                        self._assert_labels(manifest, actual)
                        manifest["resources"] = actual
                        write_manifest(self._directory(environment) / "ownership.json", manifest)
            return {"action": action, "state": self.probe_state(environment)["state"]}
        if action == "stand.stop":
            return self.stop(environment, cancel=cancel)
        if action == "stand.destroy":
            return self.remove(environment, keep_volumes=True, cancel=cancel)
        raise ConfigError("Unknown deployment action.")

    def capture_ownership(self, environment):
        manifest, _ = self._owned(environment)
        return manifest

    def stop(self, environment, *, cancel=None):
        self._before(environment, cancel)
        manifest, actual = self._owned(environment)
        ids = [x["id"] for x in actual["container"]]
        if ids:
            self._before(environment, cancel)
            self._run(["stop", "--time", "30", *ids], cancel=cancel, effect=True)
        return {
            "action": "stand.stop",
            "state": self.probe_state(environment)["state"],
            "origin": manifest["origin"],
        }

    def remove(self, environment, keep_volumes=True, *, cancel=None):
        if keep_volumes is not True:
            raise ConfigError(
                "Automatic volume deletion is forbidden; only kept-volume removal is supported."
            )
        self.stop(environment, cancel=cancel)
        manifest, actual = self._owned(environment)
        from copy import deepcopy

        origin_manifest = deepcopy(manifest)
        for kind in ("container", "network"):
            ids = [r["id"] for r in actual[kind]]
            if not ids:
                continue
            self._before(environment, cancel)
            command = ["rm", *ids] if kind == "container" else ["network", "rm", *ids]
            self._run(command, cancel=cancel, effect=True)
            # Update IDs only after successful, actual removal; volume origin stays pinned.
            manifest["resources"][kind] = []
            write_manifest(self._directory(environment) / "ownership.json", manifest)
        kept = [r["id"] for r in actual["volume"]]
        write_tombstone(self._directory(environment) / "tombstone.json", origin_manifest, kept)
        manifest["removed"] = True
        write_manifest(self._directory(environment) / "ownership.json", manifest)
        return {"action": "stand.destroy", "state": "removed", "kept_volume_ids": kept}


# Compatibility name for callers that already imported the first public drop.
ExternalEffectUncertain = ExternalEffectUncertainError
