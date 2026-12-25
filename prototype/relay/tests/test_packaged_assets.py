from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
RELAY = REPO_ROOT / "prototype" / "relay"
POA = REPO_ROOT / "prototype" / "poa"
PACKAGE = RELAY / "src" / "longband_relay"
PACKAGED_WEB = ("web/index.html", "web/tokens.css", "web/app.css", "web/app.js")
PACKAGED_DATA = ("data/agent.md", "data/longband.json")


def venv_executable(venv: Path, name: str) -> Path:
    """Find an interpreter or script in a venv on Windows (Scripts/*.exe) or POSIX (bin/*)."""
    for candidate in (venv / "Scripts" / f"{name}.exe", venv / "bin" / name):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"{name} not found under {venv}")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def installed_venv(tmp_path_factory):
    venv = tmp_path_factory.mktemp("packaged") / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    subprocess.run([str(venv_executable(venv, "pip")), "install", str(RELAY), str(POA)], check=True)
    return venv


def run_in_venv(venv: Path, code: str, cwd: Path) -> str:
    result = subprocess.run(
        [str(venv_executable(venv, "python")), "-c", code], cwd=cwd, text=True, capture_output=True, check=True
    )
    return result.stdout


def test_installed_relay_imports_with_packaged_runtime_assets(installed_venv, tmp_path):
    code = """
import json
from longband_relay.http import AGENT_RESOURCE, COVENANT_RESOURCE, DISCOVERY_RESOURCE
assert "privacy" in COVENANT_RESOURCE.read_text(encoding="utf-8").lower()
assert AGENT_RESOURCE.read_text(encoding="utf-8").strip()
assert json.loads(DISCOVERY_RESOURCE.read_text(encoding="utf-8"))
print("PACKAGED_ASSETS_OK")
"""
    assert "PACKAGED_ASSETS_OK" in run_in_venv(installed_venv, code, tmp_path)


def test_installed_distribution_ships_web_and_data_assets(installed_venv, tmp_path):
    code = (
        "import json\n"
        "from importlib.metadata import files\n"
        "print(json.dumps([str(path) for path in files('longband-opaque-relay')]))\n"
    )
    shipped = {path.replace("\\", "/") for path in json.loads(run_in_venv(installed_venv, code, tmp_path))}
    for asset in PACKAGED_WEB + PACKAGED_DATA:
        assert f"longband_relay/{asset}" in shipped, asset


def test_installed_web_and_data_bytes_match_the_source_tree(installed_venv, tmp_path):
    names = list(PACKAGED_WEB + PACKAGED_DATA)
    code = (
        "import hashlib, json\n"
        "from importlib.resources import files\n"
        f"names = {names!r}\n"
        "print(json.dumps({n: hashlib.sha256(files('longband_relay').joinpath(n).read_bytes()).hexdigest() for n in names}))\n"
    )
    installed = json.loads(run_in_venv(installed_venv, code, tmp_path))
    assert installed == {name: sha256(PACKAGE / name) for name in names}


@pytest.mark.parametrize(
    "source, packaged",
    [("agent.md", "data/agent.md"), ("discovery/longband.json", "data/longband.json")],
)
def test_packaged_documents_match_repository_source_byte_for_byte(source, packaged):
    assert (REPO_ROOT / source).read_bytes() == (PACKAGE / packaged).read_bytes()
