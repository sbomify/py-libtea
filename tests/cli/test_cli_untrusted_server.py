"""CLI commands against a server the user did not choose: one that a TEI names."""

import hashlib
import os

import pytest
import responses

pytest.importorskip("click", reason="click not installed (install libtea[cli])")

from click.testing import CliRunner

from libtea.cli import _deduplicate_filename, app
from tests.spec_data import V1_ARTIFACT, V1_COLLECTION

UUID = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
TEI = f"tei://vendor.example.com/uuid/{UUID}"
SERVER = "https://tea.vendor.example.com"

runner = CliRunner()


def add_server(*files: str, domain: str = "vendor.example.com", endpoint: str = SERVER) -> None:
    """A TEA server found through ``domain``, with one release that has an artifact for each name in ``files``."""
    responses.get(
        f"https://{domain}/.well-known/tea",
        json={"schemaVersion": 1, "endpoints": [{"url": endpoint, "versions": ["1.0.0"]}]},
    )
    responses.head(f"{endpoint}/v1.0.0")
    responses.get(
        f"{endpoint}/v1.0.0/discovery",
        json=[{"productReleaseUuid": UUID, "servers": [{"rootUrl": endpoint, "versions": ["1.0.0"]}]}],
    )
    artifacts = []
    for name in files:
        body = f"new {name}".encode()
        responses.get(f"{endpoint}/{name}", body=body)
        checksum = {"algType": "SHA-256", "algValue": hashlib.sha256(body).hexdigest()}
        fmt = {"mediaType": "application/json", "url": f"{endpoint}/{name}", "checksums": [checksum]}
        artifacts.append({**V1_ARTIFACT, "formats": [fmt]})
    responses.get(
        f"{endpoint}/v1.0.0/productRelease/{UUID}/collection/latest", json={**V1_COLLECTION, "artifacts": artifacts}
    )


class TestDownloadKeepsExistingFiles:
    """The server picks the file names, so they must not replace a file unless --force says so."""

    @responses.activate
    def test_existing_file_is_skipped(self, tmp_path):
        add_server("conftest.py", "sbom.json")
        (tmp_path / "conftest.py").write_text("mine")
        result = runner.invoke(app, ["download", TEI, str(tmp_path)])
        assert result.exit_code == 1
        assert "Skipped conftest.py: already exists (use --force to overwrite)" in result.stderr
        assert (tmp_path / "conftest.py").read_text() == "mine"
        assert (tmp_path / "sbom.json").read_text() == "new sbom.json"

    @responses.activate
    def test_nothing_downloaded(self, tmp_path):
        add_server("sbom.json")
        (tmp_path / "sbom.json").write_text("mine")
        result = runner.invoke(app, ["download", TEI, str(tmp_path), "--quiet"])
        assert result.exit_code == 1
        assert "Skipped sbom.json" in result.stderr
        assert not any(call.request.url.endswith("sbom.json") for call in responses.calls)

    @responses.activate
    def test_dry_run_says_so(self, tmp_path):
        add_server("a.json", "b.json")
        (tmp_path / "a.json").write_text("mine")
        result = runner.invoke(app, ["download", TEI, str(tmp_path), "--dry-run"])
        assert "Skipped a.json" in result.stderr
        assert "Would download: b.json" in result.stderr

    @responses.activate
    def test_force_overwrites(self, tmp_path):
        add_server("sbom.json")
        (tmp_path / "sbom.json").write_text("mine")
        result = runner.invoke(app, ["download", TEI, str(tmp_path), "--force"])
        assert result.exit_code == 0, result.stderr
        assert (tmp_path / "sbom.json").read_text() == "new sbom.json"

    @pytest.mark.parametrize("force", [[], ["--force"]])
    @pytest.mark.parametrize("target", ["outside.txt", "missing.txt"])
    @responses.activate
    def test_symlink_is_never_followed(self, tmp_path, force, target):
        """Following it would write outside the target folder."""
        add_server("link.json")
        (tmp_path / "outside.txt").write_text("mine")
        dest = tmp_path / "dest"
        dest.mkdir()
        (dest / "link.json").symlink_to(tmp_path / target)
        result = runner.invoke(app, ["download", TEI, str(dest), *force])
        assert result.exit_code == 1
        assert "Skipped link.json" in result.stderr
        assert (tmp_path / "outside.txt").read_text() == "mine"
        assert sorted(os.listdir(tmp_path)) == ["dest", "outside.txt"]

    @responses.activate
    def test_prompt_mentions_overwriting(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, ["download", TEI, "--force"], input="n\n")
        assert "overwriting files that have the same name" in result.output
        assert len(responses.calls) == 0

    @responses.activate
    def test_unverified_artifact_is_reported(self, tmp_path):
        """TEA 0.4.0 lets a server leave the checksums out."""
        base = "https://tea.vendor.example.com/v0.4.0"
        fmt = {"url": f"{SERVER}/sbom.json", "checksums": []}
        artifact = {"uuid": UUID, "name": "SBOM", "type": "BOM", "formats": [fmt]}
        servers = [{"rootUrl": SERVER, "versions": ["0.4.0"]}]
        responses.get(f"{base}/discovery", json=[{"productReleaseUuid": UUID, "servers": servers}])
        responses.get(
            f"{base}/productRelease/{UUID}/collection/latest",
            json={"uuid": UUID, "version": 1, "artifacts": [artifact]},
        )
        responses.get(f"{SERVER}/sbom.json", body=b"new")
        result = runner.invoke(app, ["download", TEI, str(tmp_path), "--base-url", base])
        assert "Downloaded sbom.json (not verified: the server lists no checksum)" in result.stderr

    def test_names_that_differ_only_in_case(self):
        """They are the same file on macOS and Windows."""
        seen: set[str] = set()
        assert [_deduplicate_filename(n, seen) for n in ("SBOM.json", "sbom.json", "Sbom.JSON")] == [
            "SBOM.json",
            "sbom-1.json",
            "Sbom-2.JSON",
        ]

    @responses.activate
    def test_url_mode_still_overwrites(self, tmp_path):
        """There the user named the file."""
        responses.get("https://cdn.example.com/x", body=b"new")
        dest = tmp_path / "sbom.json"
        dest.write_text("old")
        result = runner.invoke(app, ["download", "https://cdn.example.com/x", str(dest), "--base-url", SERVER])
        assert result.exit_code == 0, result.stderr
        assert dest.read_text() == "new"
