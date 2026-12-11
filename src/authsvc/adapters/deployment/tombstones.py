"""Removal history retains the origin of volumes kept after removal."""

from authsvc.adapters.deployment.ownership import write_manifest


def write_tombstone(path, manifest, kept_volumes):
    record = dict(manifest)
    record["removed"] = True
    record["kept_volumes"] = list(kept_volumes)
    write_manifest(path, record)
    return record
