import re
from pathlib import Path

from printscan import __version__

ROOT = Path(__file__).resolve().parent.parent


def test_version_has_changelog_entry():
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)
    assert f"## {__version__}\n" in (ROOT / "CHANGELOG.md").read_text()


def test_version_in_footer_and_healthz(client):
    assert f"v{__version__}" in client.get("/login").text
    assert client.get("/healthz").json()["version"] == __version__
