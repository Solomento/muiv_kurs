import pytest

from authsvc.launcher.local_database import validate_private_root, write_config


def test_private_root_rejects_symlink(tmp_path):
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(ValueError, match="symbolic links"):
        validate_private_root(link)


def test_config_refuses_password_values(tmp_path):
    with pytest.raises(ValueError, match="Credential values"):
        write_config(tmp_path / "config.json", {"database": {"password": "do-not-store"}})


def test_config_private_and_roundtrip(tmp_path):
    import json

    path = tmp_path / "config.json"
    write_config(path, {"database": {"password_ref": "authsvc/db/runtime"}})
    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text())["database"]["password_ref"] == "authsvc/db/runtime"
