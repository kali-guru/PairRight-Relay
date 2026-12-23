"""Test the release decisions without a registry, network, or Docker daemon."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def commands(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("GITHUB_REPOSITORY", "kali-guru/PairRight-Relay")
    monkeypatch.setenv("GITHUB_SHA", "current")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    (tmp_path / "VERSION").write_text("1.2.3\n")
    (tmp_path / "releases").mkdir()
    (tmp_path / "releases/v1.2.3.md").write_text("Test release")
    for filename in ("start.sh", "scripts/release-plan.sh"):
        shutil.copy(ROOT / filename, tmp_path)
    (tmp_path / "gh").write_text("""#!/bin/sh
case "$2" in
    */commits/main) echo "${HEAD_SHA:-current}" ;;
    */git/matching-refs/tags/v1.2.3) echo "$TAGS"; exit "${TAG_STATUS:-0}" ;;
    *) exit 1 ;;
esac
""")
    (tmp_path / "docker").write_text("""#!/bin/sh
echo "$@" >> calls
case "$1 $2" in
    'version --format') echo linux/amd64 ;;
    'compose up') echo ' --wait wait for health' ;;
    'container inspect') echo running/healthy ;;
esac
""")
    for name in ["gh", "docker"]:
        (tmp_path / name).chmod(0o755)
    return tmp_path


def test_version_is_published_once(commands, monkeypatch):
    monkeypatch.setenv("TAGS", "refs/tags/v1.2.30")
    subprocess.run(["bash", "release-plan.sh"], cwd=commands, check=True)
    output = commands / "output"
    assert output.read_text().splitlines() == [
        "publish=true",
        "release=v1.2.3",
        "version_image=ghcr.io/kali-guru/pairright-relay:v1.2.3",
    ]
    output.unlink()
    monkeypatch.setenv("TAGS", "refs/tags/v1.2.3")
    subprocess.run(["bash", "release-plan.sh"], cwd=commands, check=True)
    assert output.read_text() == "publish=true\n"


@pytest.mark.parametrize("reason", ["invalid", "stale", "missing_notes", "api_error"])
def test_no_release_for_unverified_version(commands, monkeypatch, reason):
    if reason == "stale":
        monkeypatch.setenv("HEAD_SHA", "newer")
    if reason == "invalid":
        (commands / "VERSION").write_text("1.2.3\nother=value")
    if reason == "api_error":
        monkeypatch.setenv("TAG_STATUS", "1")
    if reason == "missing_notes":
        (commands / "releases/v1.2.3.md").unlink()
    result = subprocess.run(["bash", "release-plan.sh"], cwd=commands, check=False)
    assert (result.returncode == 0) == (reason == "stale")
    output = commands / "output"
    assert not output.exists() or "release=" not in output.read_text()


@pytest.mark.parametrize("plain", ["0", "1"])
def test_offline_bundle_does_not_pull_or_build(commands, monkeypatch, plain):
    monkeypatch.setenv("PAIRRIGHT_NO_COMPOSE", plain)
    (commands / "PLATFORM").write_text("linux/amd64")
    (commands / "image.tar").touch()
    subprocess.run(["sh", "start.sh", "--bundle"], cwd=commands, check=True)
    calls = (commands / "calls").read_text().splitlines()
    assert "image load -i image.tar" in calls
    assert all(not line.startswith(("build ", "pull ")) for line in calls)
    if plain == "1":
        assert any(
            "pairright_identities:/data pairright-relay:v1.2.3" in line
            for line in calls
        )
    else:
        assert any("--no-build --pull never" in line for line in calls)


def test_wrong_architecture_stops_before_load(commands):
    (commands / "PLATFORM").write_text("linux/arm64")
    (commands / "image.tar").touch()
    assert subprocess.run(
        ["sh", "start.sh", "--bundle"], cwd=commands, check=False
    ).returncode
    assert "image load" not in (commands / "calls").read_text()


def test_release_manifest_detects_changed_downloads(tmp_path):
    command = [sys.executable, ROOT / "scripts/release_manifest.py"]
    image = "ghcr.io/kali-guru/pairright-relay@sha256:" + "a" * 64
    create = [*command, "create", tmp_path, "--image", image, "--commit", "b" * 40]
    assert subprocess.run(create, check=False).returncode
    for arch in ("amd64", "arm64"):
        (tmp_path / f"bundle-{arch}.tar.gz").write_bytes(arch.encode())
    subprocess.run(create, check=True)
    manifest = json.loads((tmp_path / "release-manifest.json").read_text())
    assert manifest["image"] == image and len(manifest["artifacts"]) == 2
    # People usually download only the archive for their own system.
    (tmp_path / "bundle-arm64.tar.gz").unlink()
    verify = [*command, "verify", tmp_path]
    result = subprocess.run(verify, capture_output=True, text=True, check=True)
    assert "OK bundle-amd64.tar.gz" in result.stdout
    assert "arm64" not in result.stdout
    (tmp_path / "bundle-amd64.tar.gz").write_bytes(b"amd65")
    assert subprocess.run(verify, check=False).returncode


def test_workflow_actions_are_pinned_to_commits():
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        for action in re.findall(r"uses: (\S+)", path.read_text()):
            assert action.startswith("./") or re.search(r"@[0-9a-f]{40}$", action), (
                action
            )
