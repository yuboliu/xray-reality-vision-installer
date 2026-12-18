#!/usr/bin/env python3
"""Read-only Xray release and public advisory review. No config or tokens required."""
import json
import re
import subprocess
import urllib.request

from check_deployment import parse_xray_version, version_tuple
from reality_installer import XRAY_BINARY, XRAY_VERSION

API = "https://api.github.com/repos/XTLS/Xray-core/"
WEB = "https://github.com/XTLS/Xray-core/"


def fetch(endpoint: str):
    request = urllib.request.Request(API + endpoint, headers={
        "Accept": "application/vnd.github+json", "User-Agent": "xray-release-review",
    })
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.load(response)


def stable_version(data: dict) -> str:
    tag = data["tag_name"]
    if data["draft"] or data["prerelease"] or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("unexpected stable tag")
    return tag[1:]


def review(installed: str, latest: str, advisories: list) -> int:
    print(f"Installed {installed} | installer {XRAY_VERSION} | stable {latest}")
    print(WEB + "releases/tag/v" + latest)
    pending = installed != latest or XRAY_VERSION != latest
    if version_tuple(installed) < version_tuple(latest):
        print("Update available. Review both client and server changes before upgrading.")
        print(WEB + f"compare/v{installed}...v{latest}")
    elif installed != latest:
        print("Local build ahead of stable. Verify provenance. Do not downgrade automatically.")
    if len(advisories) >= 100:
        raise ValueError("advisory page may be incomplete")
    print(f"Public advisories: {len(advisories)} (repository scope only)")
    for item in advisories:
        if item.get("withdrawn_at"):
            continue
        ghsa = item["ghsa_id"]
        if not re.fullmatch(r"GHSA-[a-z0-9-]+", ghsa):
            raise ValueError("invalid advisory ID")
        fixes = [v.get("patched_versions") or "" for v in item["vulnerabilities"]]
        matches = [re.fullmatch(r"(?:>=\s*)?v?(\d+\.\d+\.\d+)", f) for f in fixes]
        reached = bool(matches) and all(
            m and version_tuple(installed) >= version_tuple(m[1]) for m in matches)
        print("patch threshold reached" if reached else "manual review required",
              WEB + "security/advisories/" + ghsa)
        pending |= not reached
    return int(pending)


def main() -> int:
    try:
        output = subprocess.run([XRAY_BINARY, "version"], capture_output=True,
                                text=True, check=True, timeout=8)
        installed = parse_xray_version(output.stdout)
        if not installed:
            raise ValueError("unknown installed version")
        latest = stable_version(fetch("releases/latest"))
        advisories = fetch("security-advisories?per_page=100")
        if not isinstance(advisories, list):
            raise ValueError("invalid advisory list")
        return review(installed, latest, advisories)
    except (OSError, ValueError, TypeError, KeyError, AttributeError,
            subprocess.SubprocessError) as exc:
        print(f"Check incomplete ({type(exc).__name__}). Verify local binary and GitHub API access.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
