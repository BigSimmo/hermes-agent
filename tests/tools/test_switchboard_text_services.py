"""The Switchboard hermes-text and hermes-tunnel s6 services stay off by default."""

import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]
SERVICES = ROOT / "docker" / "s6-rc.d"


def run(script, env):
    return subprocess.run(["sh", str(script)], env={"PATH": "/usr/bin:/bin", **env},
                          capture_output=True, text=True, timeout=10)


@pytest.mark.parametrize("service", ["hermes-text", "hermes-tunnel"])
def test_declared_in_user_bundle_and_longrun(service):
    assert (SERVICES / "user" / "contents.d" / service).exists()
    assert (SERVICES / service / "type").read_text().strip() == "longrun"
    assert os.access(SERVICES / service / "run", os.X_OK)
    assert os.access(SERVICES / service / "finish", os.X_OK)


@pytest.mark.parametrize("service", ["hermes-text", "hermes-tunnel"])
@pytest.mark.parametrize("value", ["", "0", "false", "no"])
def test_off_unless_switched_on(service, value):
    result = run(SERVICES / service / "run", {"HERMES_TEXT": value} if value else {})
    assert result.returncode == 0
    assert run(SERVICES / service / "finish", {"HERMES_TEXT": value}).returncode == 125


def test_text_stays_off_without_access_config():
    result = run(SERVICES / "hermes-text" / "run", {"HERMES_TEXT": "1", "ACCESS_TEAM_DOMAIN": "synthetic.example"})
    assert result.returncode == 0
    assert "unset, staying off" in result.stderr


def test_tunnel_stays_off_without_token():
    result = run(SERVICES / "hermes-tunnel" / "run", {"HERMES_TEXT": "1"})
    assert result.returncode == 0
    assert "staying off" in result.stderr


def test_endpoint_is_loopback_and_files_are_vendored_unchanged():
    endpoint = (ROOT / "docker" / "switchboard" / "hermes-text-endpoint.py").read_text()
    assert 'HOST = "127.0.0.1"' in endpoint
    assert 'ENABLED_FILE = Path("/etc/hermes-text/enabled")' in endpoint
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert "--chown=root:root --chmod=0644 docker/switchboard/" in dockerfile
    assert "TUNNEL_TOKEN" not in dockerfile
