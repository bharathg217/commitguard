"""The MCP Registry entry, the package and the image must describe the same server and version."""

import json
import tomllib
from pathlib import Path

import commitguard

ROOT = Path(__file__).resolve().parents[1]
SERVER = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_versions_agree():
    version = PYPROJECT["project"]["version"]
    assert commitguard.__version__ == version
    assert SERVER["version"] == version
    assert all(p["version"] == version for p in SERVER["packages"])


def test_registry_package_is_this_package():
    (pkg,) = SERVER["packages"]
    assert pkg["registryType"] == "pypi"
    assert pkg["identifier"] == PYPROJECT["project"]["name"]


def test_description_fits_the_registry_limit():
    assert len(SERVER["description"]) <= 100


def test_readme_and_image_carry_the_server_name():
    name = SERVER["name"]
    assert f"mcp-name: {name}" in (ROOT / "README.md").read_text(encoding="utf-8")
    assert f'io.modelcontextprotocol.server.name="{name}"' in (ROOT / "Dockerfile").read_text(encoding="utf-8")
