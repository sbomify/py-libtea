"""CLI commands against a server the user did not choose: one that a TEI names."""

import hashlib
import os
import re
import sys
from unittest.mock import patch

import pytest
import responses

pytest.importorskip("click", reason="click not installed (install libtea[cli])")

from click.testing import CliRunner
from rich.console import Console

from libtea._cli_fmt import fmt_inspect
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


class TestEnvironmentCredentials:
    """TEA_TOKEN and TEA_AUTH are set for all commands, so a TEI must not decide which server gets them."""

    DISCOVER = ["discover", TEI]

    @pytest.fixture(autouse=True)
    def _server(self, monkeypatch):
        monkeypatch.setenv("TEA_TOKEN", "env-token")
        with responses.mock:
            add_server("sbom.json")
            yield

    @staticmethod
    def sent() -> set[str | None]:
        """The Authorization headers of all API requests."""
        return {c.request.headers.get("Authorization") for c in responses.calls if "/v1.0.0" in c.request.url}

    @pytest.mark.parametrize(
        "command",
        [
            ["discover", TEI],
            ["inspect", TEI],
            ["download", TEI, "."],
            ["get-collection", UUID, "--tei", TEI],
            ["--tei", TEI, "get-collection", UUID],
        ],
    )
    def test_withheld_from_a_server_only_the_tei_names(self, tmp_path, monkeypatch, command):
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, command)
        assert self.sent() == {None}
        assert "Warning: TEA_TOKEN is not sent to vendor.example.com" in result.stderr
        assert "--domain vendor.example.com" in result.stderr
        assert "env-token" not in result.output

    def test_basic_auth_is_withheld_too(self, monkeypatch):
        monkeypatch.delenv("TEA_TOKEN")
        monkeypatch.setenv("TEA_AUTH", "key:secret")
        result = runner.invoke(app, self.DISCOVER)
        assert result.exit_code == 0, result.stderr
        assert "Warning: TEA_AUTH is not sent to vendor.example.com" in result.stderr
        assert self.sent() == {None}

    @pytest.mark.parametrize("server", [["--domain", "vendor.example.com"], ["--base-url", f"{SERVER}/v1.0.0"]])
    def test_sent_to_a_server_the_user_names(self, server):
        result = runner.invoke(app, [*self.DISCOVER, *server])
        assert result.exit_code == 0, result.stderr
        assert self.sent() == {"Bearer env-token"}
        assert "Warning" not in result.stderr

    def test_sent_to_the_base_url_from_the_environment(self, monkeypatch):
        monkeypatch.setenv("TEA_BASE_URL", f"{SERVER}/v1.0.0")
        runner.invoke(app, self.DISCOVER)
        assert self.sent() == {"Bearer env-token"}

    def test_command_line_token_is_sent(self):
        result = runner.invoke(app, [*self.DISCOVER, "--token", "typed"])
        assert self.sent() == {"Bearer typed"}
        assert "Warning" not in result.stderr

    def test_domain_list_covers_a_tei(self, monkeypatch):
        monkeypatch.setenv("TEA_TOKEN_DOMAIN", "own.example.com, Vendor.example.com")
        result = runner.invoke(app, self.DISCOVER)
        assert self.sent() == {"Bearer env-token"}
        assert "Warning" not in result.stderr

    @pytest.mark.parametrize(
        "server, host",
        [
            ([], "vendor.example.com"),
            (["--domain", "vendor.example.com"], "vendor.example.com"),
            (["--base-url", f"{SERVER}/v1.0.0"], "tea.vendor.example.com"),
        ],
    )
    def test_domain_list_excludes_every_other_server(self, monkeypatch, server, host):
        monkeypatch.setenv("TEA_TOKEN_DOMAIN", "own.example.com")
        result = runner.invoke(app, [*self.DISCOVER, *server])
        assert self.sent() == {None}
        assert f"Warning: TEA_TOKEN is not sent to {host}: it is not in TEA_TOKEN_DOMAIN" in result.stderr

    @pytest.mark.parametrize("listed, expected", [("tea.vendor.example.com", "env-token"), ("own.example.com", None)])
    def test_conformance(self, monkeypatch, listed, expected):
        monkeypatch.setenv("TEA_TOKEN_DOMAIN", listed)
        with patch("libtea.conformance.run_conformance", side_effect=ValueError("stop")) as run:
            result = runner.invoke(app, ["conformance", "--base-url", f"{SERVER}/v1.0.0"])
        assert run.call_args.kwargs["token"] == expected
        assert ("Warning" in result.stderr) == (expected is None)


class TestServerTextOnTheTerminal:
    """Server text must not act on the terminal, or pass for a line that tea-cli prints itself."""

    # Clear the line, the same in its one-character form, and a right-to-left override.
    HOSTILE = "\x1b[2K\x9b2K\u202e\rDownloaded"
    SEARCH = ["search-products", "--id-type", "PURL", "--id-value", "pkg:a/b", "--base-url", f"{SERVER}/v1.0.0"]

    @staticmethod
    def assert_plain(text: str) -> None:
        assert all(ch.isprintable() or ch in "\n\t" for ch in text), repr(text)

    @responses.activate
    def test_table(self):
        product = {"uuid": UUID, "name": f"Name\u00a0{self.HOSTILE}", "identifiers": []}
        page = {"hasNext": True, "nextPageToken": self.HOSTILE, "results": [product]}
        responses.get(f"{SERVER}/v1.0.0/products", json=page)
        result = runner.invoke(app, self.SEARCH)
        assert result.exit_code == 0, result.output
        assert "Name  [2K" in result.stdout
        self.assert_plain(result.stdout)

    @pytest.mark.parametrize(
        "token, shown",
        [("a b'c", "--page-token 'a b'\"'\"'c'"), ("abc\nDownloaded sbom.json", "(not printable, see --json)")],
    )
    @responses.activate
    def test_page_token(self, token, shown):
        page = {"hasNext": True, "nextPageToken": token, "results": []}
        responses.get(f"{SERVER}/v1.0.0/products", json=page)
        result = runner.invoke(app, self.SEARCH)
        assert f"More results: {shown}\n" in result.stdout
        assert "Downloaded" not in result.stdout

    def test_table_title(self, capsys):
        """A title has no border around it."""
        release = {
            "componentName": "x)\nDownloaded sbom.json (checksum OK",
            "distributions": [{"distributionId": "d" * 40}],
        }
        artifact = {"uuid": UUID, "name": "SBOM", "type": "BOM"}
        component = {"release": release, "latestCollection": {"artifacts": [artifact]}}
        fmt_inspect(
            [{"productRelease": {"uuid": UUID, "version": "1"}, "components": [component]}], console=Console(width=120)
        )
        lines = [line.strip() for line in capsys.readouterr().out.splitlines()]
        assert "Distributions (x) Downloaded sbom.json (checksum OK)" in lines
        assert "Artifacts (x) Downloaded sbom.json (checksum OK)" in lines

    @responses.activate
    def test_conformance_log(self, caplog):
        responses.get(re.compile(f"{SERVER}/.*"), status=400, body="\x1b[2K\nResults: 28 passed")
        runner.invoke(app, ["conformance", "-v", "--base-url", f"{SERVER}/v1.0.0", "--product-uuid", UUID])
        assert "\n  Results: 28 passed" in caplog.text
        assert "\nResults: 28 passed" not in caplog.text
        self.assert_plain(caplog.text)

    @responses.activate
    def test_conformance_report_without_rich(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "libtea._cli_fmt", None)
        responses.get(re.compile(f"{SERVER}/.*"), status=400, body="bad\n  PASS  forged")
        result = runner.invoke(app, ["conformance", "--base-url", f"{SERVER}/v1.0.0", "--product-uuid", UUID])
        assert "PASS  forged" in result.stdout
        assert not any(line.startswith("  PASS  forged") for line in result.stdout.splitlines())

    @responses.activate
    def test_error_and_log(self, caplog):
        responses.get(f"{SERVER}/v1.0.0/products", status=400, body="\x1b[2K\x9b2K\r\nDownloaded sbom.json")
        result = runner.invoke(app, [*self.SEARCH, "--verbose"])
        assert "HTTP 400" in result.stderr
        self.assert_plain(result.stderr)
        assert not any(line.startswith("Downloaded") for line in result.stderr.splitlines())

        add_server(endpoint=f"{SERVER}/\x9b2K")
        runner.invoke(app, ["discover", TEI])
        assert "/ 2K/v1.0.0" in caplog.text
        self.assert_plain(caplog.text)

    @responses.activate
    def test_checksum_and_file_name(self, tmp_path):
        add_server("sbom")
        checksum = {"algType": "SHA-256", "algValue": f"{self.HOSTILE}\nDownloaded sbom.json (checksum OK)"}
        bad = {"mediaType": "application/json", "url": f"{SERVER}/sbom", "checksums": [checksum]}
        good = {**checksum, "algValue": hashlib.sha256(b"new sbom").hexdigest()}
        artifact = {
            **V1_ARTIFACT,
            "name": f"SBOM\u3000{self.HOSTILE}",
            "formats": [bad, {**bad, "mediaType": "a/b", "checksums": [good]}],
        }
        responses.replace(
            responses.GET,
            f"{SERVER}/v1.0.0/productRelease/{UUID}/collection/latest",
            json={**V1_COLLECTION, "artifacts": [artifact]},
        )
        result = runner.invoke(app, ["download", TEI, str(tmp_path)])
        self.assert_plain(result.stderr)
        own_lines = [line for line in result.stderr.splitlines() if not line.startswith("  ")]
        assert [line.split()[0] for line in own_lines] == ["Checksum", "Downloaded"]
        assert os.listdir(tmp_path) == ["SBOM [2K 2K Downloaded"]

    @responses.activate
    def test_quiet_prints_only_uuids(self):
        """Its output goes into other commands."""
        found = {"productReleaseUuid": f"{UUID}\nother", "servers": [{"rootUrl": SERVER, "versions": ["1.0.0"]}]}
        responses.get(f"{SERVER}/v1.0.0/discovery", json=[found])
        result = runner.invoke(app, ["discover", "-q", TEI, "--base-url", f"{SERVER}/v1.0.0"])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert "Must be a valid UUID" in result.stderr


@responses.activate
def test_malformed_artifact_url_does_not_stop_the_download(tmp_path):
    add_server("sbom.json")
    checksum = {"algType": "SHA-256", "algValue": hashlib.sha256(b"new sbom.json").hexdigest()}
    urls = {"application/json": "https://[cdn/a.json", "application/xml": f"{SERVER}/sbom.json"}
    formats = [{"mediaType": media_type, "url": url, "checksums": [checksum]} for media_type, url in urls.items()]
    responses.replace(
        responses.GET,
        f"{SERVER}/v1.0.0/productRelease/{UUID}/collection/latest",
        json={**V1_COLLECTION, "artifacts": [{**V1_ARTIFACT, "name": "Bad", "formats": formats}]},
    )
    result = runner.invoke(app, ["download", TEI, str(tmp_path)])
    assert isinstance(result.exception, SystemExit)
    assert "Warning: failed to download Bad.json: Invalid URL" in result.stderr
    assert os.listdir(tmp_path) == ["sbom.json"]


@pytest.mark.parametrize(
    "listed, saved",
    [(["SHA-256", "BLAKE3"], True), (["BLAKE3"], False), (["wrong SHA-256", "BLAKE3"], False)],
)
@responses.activate
def test_blake3_beside_a_checksum_that_can_be_verified(tmp_path, listed, saved):
    add_server("sbom.json")
    digest = hashlib.sha256(b"new sbom.json").hexdigest()
    checksums = [
        {"algType": name.removeprefix("wrong "), "algValue": digest if name == "SHA-256" else "00"} for name in listed
    ]
    fmt = {"mediaType": "application/json", "url": f"{SERVER}/sbom.json", "checksums": checksums}
    responses.replace(
        responses.GET,
        f"{SERVER}/v1.0.0/productRelease/{UUID}/collection/latest",
        json={**V1_COLLECTION, "artifacts": [{**V1_ARTIFACT, "formats": [fmt]}]},
    )
    result = runner.invoke(app, ["download", TEI, str(tmp_path)])
    assert ("Downloaded sbom.json (checksum OK)" in result.stderr) == saved
    assert ("Checksum FAILED" in result.stderr) != saved
    assert os.listdir(tmp_path) == (["sbom.json"] if saved else [])
