"""Map stored DTO identity into form fields without changing server decisions."""


def plan_identity(payload):
    if "snapshot_sha256" in payload and "plan_id" in payload:
        return payload["plan_id"], "approved"
    return payload["id"], payload.get("state", "")
