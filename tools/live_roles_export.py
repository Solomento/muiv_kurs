"""Actual three-role HTTP and Office-export smoke; private credentials use stdin."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import secrets
import sys
import zipfile
from pathlib import Path
from uuid import uuid4
from xml.etree import ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from authsvc.client.api_client import APIClient, ClientError

_NS = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def validate_office(raw, kind, markers, known):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        if archive.testzip() is not None:
            raise ValueError("ZIP_INTEGRITY")
        for name in archive.namelist():
            data = archive.read(name)
            if any(value and value.encode("utf-8") in data for value in known):
                raise ValueError("KNOWN_CREDENTIAL_LEAK")
        if kind == "docx":
            if "word/document.xml" not in archive.namelist():
                raise ValueError("DOCX_STRUCTURE")
            ET.fromstring(archive.read("word/document.xml"))
            return {"zip_valid": True, "office_structure": True, "known_credentials_absent": True}
        ET.fromstring(archive.read("xl/workbook.xml"))
        styles = ET.fromstring(archive.read("xl/styles.xml")).find("s:cellXfs", _NS)
        shared = []
        if "xl/sharedStrings.xml" in archive.namelist():
            shared = [
                "".join(si.itertext())
                for si in ET.fromstring(archive.read("xl/sharedStrings.xml")).findall("s:si", _NS)
            ]
        found = set()
        for name in archive.namelist():
            if not name.startswith("xl/worksheets/") or not name.endswith(".xml"):
                continue
            root = ET.fromstring(archive.read(name))
            if root.findall(".//s:f", _NS):
                raise ValueError("UNEXPECTED_FORMULA")
            for cell in root.findall(".//s:c", _NS):
                text = "".join(node.text or "" for node in cell.findall(".//s:t", _NS))
                if cell.get("t") == "s":
                    text = shared[int(cell.find("s:v", _NS).text)]
                for marker in markers:
                    if text == "'" + marker:
                        if cell.get("t") not in ("s", "inlineStr", "str"):
                            raise ValueError("CELL_NOT_LITERAL")
                        if styles[int(cell.get("s", "0"))].get("quotePrefix") != "1":
                            raise ValueError("QUOTE_PREFIX_MISSING")
                        found.add(marker)
        if set(markers) - found:
            raise ValueError("FORMULA_TEST_MARKER_MISSING")
        return {
            "zip_valid": True,
            "office_structure": True,
            "known_credentials_absent": True,
            "formula_nodes_absent": True,
            "literal_markers_verified": len(found),
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", default="http://127.0.0.1:8765")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    clients = []
    known = []
    evidence = {"status": "FAIL", "checks": [], "office": []}
    phase = "PRIVATE_INPUT"
    try:
        raw = sys.stdin.buffer.read(16385)
        if len(raw) > 16384:
            raise ValueError("INPUT_LIMIT")
        credentials = json.loads(raw.decode("utf-8"))
        project_id = credentials["project_id"]
        environment_id = credentials["environment_id"]
        known.append(credentials["password"])
        admin = APIClient(args.server)
        clients.append(admin)
        login = admin.login(credentials["username"], credentials["password"])
        known.append(login["token"])
        admin.request("GET", "/projects/" + project_id)
        admin.request("GET", "/environments/" + environment_id)
        evidence["checks"].append({"role": "administrator", "actual_target_reads": 200})
        for role in ("operator", "observer"):
            phase = "ROLE_" + role.upper()
            password = secrets.token_urlsafe(32)
            known.append(password)
            username = "accept-" + role + "-" + uuid4().hex[:10]
            user = admin.request(
                "POST", "/admin/users", {"username": username, "password": password}
            )
            admin.request(
                "POST",
                "/admin/assignments",
                {
                    "user_id": user["id"],
                    "role_code": role,
                    "scope_type": "project",
                    "project_id": project_id,
                },
            )
            client = APIClient(args.server)
            clients.append(client)
            login = client.login(username, password)
            known.append(login["token"])
            client.request("GET", "/projects/" + project_id)
            client.request("GET", "/environments/" + environment_id)
            try:
                client.request("GET", "/admin/users")
            except ClientError as error:
                if error.status != 403:
                    raise
            else:
                raise ValueError("ADMIN_ENDPOINT_WAS_NOT_DENIED")
            if role == "operator":
                denied = ("PATCH", "/projects/" + project_id, {"description": "must-be-denied"})
            else:
                denied = (
                    "POST",
                    "/environments/" + environment_id + "/plans",
                    {"operation": "verify"},
                )
            try:
                client.request(*denied)
            except ClientError as error:
                if error.status != 403:
                    raise
            else:
                raise ValueError("FORBIDDEN_MUTATION_WAS_NOT_DENIED")
            evidence["checks"].append(
                {
                    "role": role,
                    "actual_target_reads": 200,
                    "admin_users_denied": 403,
                    "forbidden_mutation_denied": 403,
                    "user_id": user["id"],
                }
            )
        phase = "EXPORT"
        nonce = uuid4().hex[:8]
        fixtures = [
            ('=1+1+0*LEN("' + nonce + '")', "+SUM(1,2)"),
            ('-1+0*LEN("' + nonce + '")', "@SUM(1,2)"),
        ]
        targets = [("target", project_id, environment_id, [])]
        for index, (name, description) in enumerate(fixtures):
            row = admin.request("POST", "/projects", {"name": name, "description": description})
            targets.append(("formula" + str(index + 1), row["id"], None, [name, description]))
        args.out.mkdir(parents=True, exist_ok=True)
        for label, pid, eid, markers in targets:
            for kind in ("docx", "xlsx"):
                body = {"format": kind, "project_id": pid}
                if eid:
                    body["environment_id"] = eid
                content = admin.request("POST", "/exports", body, binary=True)
                verified = validate_office(content, kind, markers, known)
                destination = args.out / (label + "." + kind)
                destination.write_bytes(content)
                evidence["office"].append(
                    {"file": str(destination), "format": kind, "bytes": len(content), **verified}
                )
        evidence.update(
            status="PASS",
            project_id=project_id,
            environment_id=environment_id,
            scope="actual API role checks and actual SQL-backed Office exports",
        )
    except ClientError as error:
        evidence.update(failed_phase=phase, diagnostic="HTTP_REFUSED", http_status=error.status)
    except Exception as error:
        evidence.update(
            failed_phase=phase, diagnostic="CHECK_FAILED", exception_type=type(error).__name__
        )
    finally:
        for client in clients:
            with contextlib.suppress(Exception):
                client.logout()
    encoded = json.dumps(evidence, ensure_ascii=False, indent=2)
    if any(value and value in encoded for value in known):
        evidence = {"status": "FAIL", "diagnostic": "EVIDENCE_LEAK_SCAN_REFUSED"}
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"status": evidence["status"], "evidence": str(args.evidence)}))  # noqa: T201
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
