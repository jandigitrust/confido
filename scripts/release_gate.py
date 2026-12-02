"""Gate PyPI publication on a Python package version change in a main push.

Run from the repository root after checkout with full history. GitHub event
metadata supplies the previous main revision. Invalid package metadata or an
unavailable previous revision fails before any publication output is written.
"""

import argparse
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path


def python_version(crate_version):
    """Map the project's SemVer release/alpha/beta/rc forms to canonical PEP 440."""
    number = r"(?:0|[1-9][0-9]*)"
    match = re.fullmatch(
        rf"({number}\.{number}\.{number})(?:-(alpha|beta|rc)\.({number}))?",
        crate_version,
    )
    if match is None:
        raise ValueError("Unsupported SDK version; use X.Y.Z or X.Y.Z-alpha.N/beta.N/rc.N")
    release, phase, sequence = match.groups()
    if phase is None:
        return release
    label = {"alpha": "a", "beta": "b", "rc": "rc"}[phase]
    return f"{release}{label}{sequence}"


def release_decision(root, event_name, ref, before):
    """Return (version, eligible), validating the Python package and history."""
    path = "sdk/python/pyproject.toml"
    name = "confido-client"
    package = tomllib.loads((root / path).read_text())["project"]
    version = package["version"]
    if package["name"] != name:
        raise ValueError("Unexpected release package name")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z.+-]+", version):
        raise ValueError("Invalid release version")
    crate = tomllib.loads((root / "sdk/python/Cargo.toml").read_text())["package"]
    if python_version(crate["version"]) != version:
        raise ValueError("Python and crate versions must identify the same release")
    prerelease = "-" in crate["version"]
    if event_name != "push" or ref != "refs/heads/main":
        return version, False
    if not re.fullmatch(r"[a-f0-9]{40}", before) or before == "0" * 40:
        raise ValueError("Publication requires a previous main revision")
    # Validate history separately: a missing commit is not a moved package path.
    subprocess.check_output(
        ["git", "cat-file", "-e", f"{before}^{{commit}}"], cwd=root, stderr=subprocess.PIPE,
    )
    legacy_path = "bindings/client-python/pyproject.toml"
    old_package = None
    for previous_path in (path, "bindings/python/pyproject.toml", legacy_path):
        try:
            previous = subprocess.check_output(
                ["git", "show", f"{before}:{previous_path}"], cwd=root,
                text=True, stderr=subprocess.PIPE,
            )
        except subprocess.CalledProcessError:
            continue
        candidate = tomllib.loads(previous)["project"]
        if candidate.get("name") == name:
            old_package = candidate
            break
    if old_package is None:
        raise ValueError("Previous release package identity is unavailable")
    changed = old_package["version"] != version
    # Prereleases target staging through CI artifacts, without public releases.
    if prerelease:
        return version, False
    return version, changed


def main():
    """Write a bounded GitHub job output after validating the release decision."""
    argparse.ArgumentParser(description=__doc__).parse_args()
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    version, publish = release_decision(
        Path.cwd(), os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_REF"],
        event.get("before", ""),
    )
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        output.write(f"publish={str(publish).lower()}\nversion={version}\n")
    print("Python publication eligible: " + str(publish).lower())


if __name__ == "__main__":
    main()
