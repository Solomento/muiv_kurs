import importlib.util
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit


def module():
    path = Path(__file__).parents[2] / "tools" / "live_acceptance.py"
    spec = importlib.util.spec_from_file_location("authsvc_live_acceptance", path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def test_preservation_requires_same_volume_and_actual_successful_verification():
    tool = module()
    before = {
        "consistent": True,
        "origin": "owned",
        "resources": {
            "volume": [{"id": "pg-volume", "created": "original"}],
            "container": [{"id": "old-container", "created": "before"}],
        },
    }
    after = {
        "consistent": True,
        "origin": "owned",
        "resources": {
            "volume": [{"id": "pg-volume", "created": "original"}],
            "container": [{"id": "new-container", "created": "after"}],
        },
    }
    verified = {"readiness": {"ready": True}, "managed": {"realm": {"realm": "authsvc"}}}
    assert tool.preservation_proof(before, after, verified, verified)[
        "named_volume_identity_preserved"
    ]
    after["resources"]["volume"][0]["created"] = "replaced"
    with pytest.raises(tool.AcceptanceFailureError):
        tool.preservation_proof(before, after, verified, verified)


def test_run_summary_uses_only_stored_run_and_step_fields():
    tool = module()
    row = tool.safe_run_summary(
        {
            "run": {
                "id": "run",
                "plan_id": "plan",
                "state": "finished",
                "outcome": "succeeded",
                "owner_host": "host",
                "unrelated": "not-exported",
            },
            "steps": [
                {
                    "seq": 1,
                    "adapter_action": "iam.verify",
                    "state": "SUCCEEDED",
                    "result": {"verified": True},
                }
            ],
        }
    )
    assert row["outcome"] == "succeeded"
    assert "unrelated" not in row
    assert row["steps"][0]["result"] == {"verified": True}
