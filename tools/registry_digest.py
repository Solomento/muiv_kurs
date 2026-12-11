"""Read-only OCI Registry metadata; a candidate is not live pull acceptance.

Primary protocols: https://distribution.github.io/distribution/spec/api/
The caller must still perform a bound rootless pull and image inspect.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request

ACCEPT = (
    "application/vnd.oci.image.index.v1+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json"
)
REPOSITORIES = {
    "iam": ("quay.io", "keycloak/keycloak", "quay.io/keycloak/keycloak"),
    "postgres": ("registry-1.docker.io", "library/postgres", "docker.io/library/postgres"),
}


def fetch_candidate(kind, version, timeout=20):
    host, repo, canonical = REPOSITORIES[kind]
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", version) is None:
        raise ValueError("Only explicit numerical version tags are supported.")
    url = f"https://{host}/v2/{repo}/manifests/{version}"
    headers = {"Accept": ACCEPT, "User-Agent": "authsvc-registry-metadata/1"}
    try:
        response = urllib.request.urlopen(
            urllib.request.Request(url, headers=headers), timeout=timeout
        )
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            raise
        challenge = exc.headers.get("WWW-Authenticate", "")
        fields = dict(re.findall(r'(realm|service|scope)="([^"]+)"', challenge))
        realm = urllib.parse.urlsplit(fields.get("realm", ""))
        if realm.scheme != "https" or realm.hostname not in {host, "auth.docker.io", "quay.io"}:
            raise ValueError("Registry authentication endpoint is not accepted.") from None
        query = urllib.parse.urlencode({k: v for k, v in fields.items() if k != "realm"})
        token_url = fields["realm"] + "?" + query
        with urllib.request.urlopen(token_url, timeout=timeout) as auth_response:
            token_doc = json.load(auth_response)
        token = token_doc.get("token", token_doc.get("access_token"))
        if not isinstance(token, str):
            raise ValueError("Registry authentication token missing.") from None
        headers["Authorization"] = "Bearer " + token
        response = urllib.request.urlopen(
            urllib.request.Request(url, headers=headers), timeout=timeout
        )
    with response:
        raw = response.read(4 * 1024 * 1024)
        digest = response.headers.get("Docker-Content-Digest", "")
    computed = "sha256:" + hashlib.sha256(raw).hexdigest()
    if digest != computed:
        raise ValueError("Registry index digest failed byte verification.")
    document = json.loads(raw)
    manifests = document.get("manifests")
    if not isinstance(manifests, list):
        raise ValueError("The tag is not a multi-platform index.")
    matches = [
        m["digest"]
        for m in manifests
        if m.get("platform", {}).get("os") == "linux"
        and m.get("platform", {}).get("architecture") == "amd64"
    ]
    if len(matches) != 1 or re.fullmatch(r"sha256:[0-9a-f]{64}", matches[0]) is None:
        raise ValueError("The index has no unique linux/amd64 manifest.")
    return {
        "repository": canonical,
        "version": version,
        "index_digest": digest,
        "linux_amd64_manifest_digest": matches[0],
        "source_url": url,
        "verification": "registry-index-bytes-only; rootless-pull-and-inspect-required",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", nargs="?", choices=REPOSITORIES)
    parser.add_argument("version", nargs="?")
    parser.add_argument("--ref", action="append", default=[])
    parser.add_argument("--evidence")
    args = parser.parse_args()
    requested = []
    if args.kind and args.version:
        requested.append((args.kind, args.version))
    for reference in args.ref:
        matches = [
            (kind, reference[len(repo[2]) + 1 :])
            for kind, repo in REPOSITORIES.items()
            if reference.startswith(repo[2] + ":")
        ]
        if len(matches) != 1:
            parser.error("Only the two fixed repositories and numerical tags are accepted.")
        requested.append(matches[0])
    if not requested:
        parser.error("Supply kind/version or --ref for an explicit pinned tag.")
    results = [fetch_candidate(kind, version) for kind, version in requested]
    payload = (
        results[0]
        if len(results) == 1
        else {"candidates": results, "status": "REGISTRY_METADATA_ONLY_ROOTLESS_PULL_REQUIRED"}
    )
    encoded = json.dumps(payload, indent=2) + "\n"
    if args.evidence:
        from pathlib import Path

        destination = Path(args.evidence)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(encoded, encoding="utf-8")
    else:
        print(encoded, end="")  # noqa: T201


if __name__ == "__main__":
    main()
