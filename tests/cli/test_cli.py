"""Tests for the tea-cli CLI."""

import json
import re
import threading
import time

import pytest
import requests
import responses
from responses import matchers

click = pytest.importorskip("click", reason="click not installed (install libtea[cli])")

from click.testing import CliRunner  # noqa: E402

from libtea.cli import app  # noqa: E402
from tests.spec_data import (  # noqa: E402
    ARTIFACT,
    COMPONENT,
    COMPONENT_RELEASE,
    LEGACY,
    PRODUCT_RELEASE,
    V1_ARTIFACT,
    V1_BASE_URL,
    V1_COLLECTION,
    V1_PRODUCT_RELEASE,
    V1_RELEASE,
)

runner = CliRunner()


def _all_output(result):
    """Combine stdout and stderr for assertions, covering all Click versions."""
    out = result.output or ""
    if hasattr(result, "stderr") and result.stderr:
        out += result.stderr
    return out


BASE_URL = "https://api.example.com/tea/v0.4.0"

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


class TestCliEntryPoint:
    """P0-1: Entry point wrapper handles missing CLI extras gracefully."""

    def test_entry_point_importable(self):
        from libtea._cli_entry import main

        assert callable(main)

    def test_entry_point_registered_in_pyproject(self):
        """Verify pyproject.toml points to the wrapper, not directly to cli:app."""
        from pathlib import Path

        pyproject = Path(__file__).parent.parent.parent / "pyproject.toml"
        content = pyproject.read_text()
        assert 'tea-cli = "libtea._cli_entry:main"' in content


class TestCLINoServer:
    def test_no_base_url_or_domain_errors(self):
        result = runner.invoke(app, ["get-product", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"])
        assert result.exit_code == 1

    def test_both_base_url_and_domain_errors(self):
        result = runner.invoke(
            app,
            ["get-product", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1", "--base-url", BASE_URL, "--domain", "example.com"],
        )
        assert result.exit_code == 1

    def test_version_flag(self):
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert "tea-cli" in result.output

    def test_help(self):
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "discover" in result.output
        assert "inspect" in result.output


class TestCLICommands:
    @responses.activate
    def test_get_product(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["--json", "get-product", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["name"] == "Test Product"

    @responses.activate
    def test_discover(self):
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        result = runner.invoke(app, ["--json", "discover", tei, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data) == 1

    @responses.activate
    def test_get_artifact(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/artifact/{uuid}",
            json={"uuid": uuid, "name": "SBOM", "type": "BOM", "formats": []},
        )
        result = runner.invoke(app, ["--json", "get-artifact", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["name"] == "SBOM"

    @responses.activate
    def test_search_products(self):
        responses.get(
            f"{BASE_URL}/products",
            json={
                "timestamp": "2024-01-01T00:00:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 0,
                "results": [],
            },
        )
        result = runner.invoke(
            app, ["search-products", "--id-type", "PURL", "--id-value", "pkg:pypi/test", "--base-url", BASE_URL]
        )
        assert result.exit_code == 0

    @responses.activate
    def test_search_releases(self):
        responses.get(
            f"{BASE_URL}/productReleases",
            json={
                "timestamp": "2024-01-01T00:00:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 0,
                "results": [],
            },
        )
        result = runner.invoke(
            app, ["search-releases", "--id-type", "PURL", "--id-value", "pkg:pypi/test", "--base-url", BASE_URL]
        )
        assert result.exit_code == 0

    @responses.activate
    def test_search_components(self):
        responses.get(
            f"{BASE_URL}/components",
            json={
                "timestamp": "2024-01-01T00:00:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 0,
                "results": [],
            },
        )
        result = runner.invoke(
            app, ["search-components", "--id-type", "PURL", "--id-value", "pkg:pypi/test", "--base-url", BASE_URL]
        )
        assert result.exit_code == 0

    @responses.activate
    def test_search_components_json(self):
        responses.get(
            f"{BASE_URL}/components",
            json={
                "timestamp": "2024-01-01T00:00:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 1,
                "results": [
                    {
                        "uuid": "c3d4e5f6-a7b8-9012-cdef-123456789012",
                        "name": "Test Component",
                        "identifiers": [{"idType": "PURL", "idValue": "pkg:pypi/test"}],
                    }
                ],
            },
        )
        result = runner.invoke(
            app,
            ["--json", "search-components", "--id-type", "PURL", "--id-value", "pkg:pypi/test", "--base-url", BASE_URL],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["totalResults"] == 1

    @responses.activate
    def test_search_component_releases(self):
        responses.get(
            f"{BASE_URL}/componentReleases",
            json={
                "timestamp": "2024-01-01T00:00:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 0,
                "results": [],
            },
        )
        result = runner.invoke(
            app,
            [
                "search-component-releases",
                "--id-type",
                "PURL",
                "--id-value",
                "pkg:pypi/test",
                "--base-url",
                BASE_URL,
            ],
        )
        assert result.exit_code == 0

    @responses.activate
    def test_get_artifact_version(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{V1_BASE_URL}/artifact/{uuid}/2",
            json={
                "uuid": uuid,
                "name": "SBOM",
                "type": "BOM",
                "version": 2,
                "createdDate": "2024-12-13T00:00:00Z",
                "formats": [{"mediaType": "application/json"}],
            },
        )
        result = runner.invoke(app, ["--json", "get-artifact-version", uuid, "2", "--base-url", V1_BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["name"] == "SBOM"

    @responses.activate
    def test_get_artifact_version_needs_tea_1x(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        result = runner.invoke(app, ["get-artifact-version", uuid, "2", "--base-url", BASE_URL])
        assert result.exit_code != 0
        assert "TEA 1.x" in result.output
        assert len(responses.calls) == 0

    @responses.activate
    def test_get_release_product(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}",
            json={
                "uuid": uuid,
                "version": "1.0.0",
                "createdDate": "2024-01-01T00:00:00Z",
                "components": [],
            },
        )
        result = runner.invoke(app, ["get-release", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0

    @responses.activate
    def test_get_release_component(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/componentRelease/{uuid}",
            json={
                "release": {
                    "uuid": uuid,
                    "version": "1.0.0",
                    "createdDate": "2024-01-01T00:00:00Z",
                },
                "latestCollection": {
                    "uuid": uuid,
                    "version": 1,
                    "artifacts": [],
                },
            },
        )
        result = runner.invoke(app, ["get-release", uuid, "--component", "--base-url", BASE_URL])
        assert result.exit_code == 0

    @responses.activate
    def test_get_collection_latest(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}/collection/latest",
            json={"uuid": uuid, "version": 1, "artifacts": []},
        )
        result = runner.invoke(app, ["get-collection", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0

    @responses.activate
    def test_get_collection_by_version(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}/collection/2",
            json={"uuid": uuid, "version": 2, "artifacts": []},
        )
        result = runner.invoke(app, ["get-collection", uuid, "--version", "2", "--base-url", BASE_URL])
        assert result.exit_code == 0

    @responses.activate
    def test_get_collection_component(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/componentRelease/{uuid}/collection/latest",
            json={"uuid": uuid, "version": 1, "artifacts": []},
        )
        result = runner.invoke(app, ["get-collection", uuid, "--component", "--base-url", BASE_URL])
        assert result.exit_code == 0

    @responses.activate
    def test_get_collection_component_with_version(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/componentRelease/{uuid}/collection/3",
            json={"uuid": uuid, "version": 3, "artifacts": []},
        )
        result = runner.invoke(app, ["get-collection", uuid, "--component", "--version", "3", "--base-url", BASE_URL])
        assert result.exit_code == 0

    @responses.activate
    def test_download(self, tmp_path):
        artifact_url = "https://cdn.example.com/sbom.json"
        responses.get(artifact_url, body=b'{"bomFormat": "CycloneDX"}')
        dest = tmp_path / "sbom.json"
        result = runner.invoke(app, ["download", artifact_url, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert dest.exists()

    @responses.activate
    def test_download_with_checksum(self, tmp_path):
        import hashlib

        content = b'{"bomFormat": "CycloneDX"}'
        artifact_url = "https://cdn.example.com/sbom.json"
        responses.get(artifact_url, body=content)
        sha256 = hashlib.sha256(content).hexdigest()
        dest = tmp_path / "sbom.json"
        result = runner.invoke(
            app,
            ["download", artifact_url, str(dest), "--checksum", f"SHA-256:{sha256}", "--base-url", BASE_URL],
        )
        assert result.exit_code == 0
        assert dest.exists()

    @responses.activate
    def test_download_with_md5_checksum(self, tmp_path):
        """A user-supplied MD5 is accepted (it is not server data) and still warns as a weak hash."""
        artifact_url = "https://cdn.example.com/sbom.json"
        responses.get(artifact_url, body=b"{}")
        dest = tmp_path / "sbom.json"
        with pytest.warns(UserWarning, match="weak hash"):
            result = runner.invoke(
                app,
                [
                    "download",
                    artifact_url,
                    str(dest),
                    "--checksum",
                    "MD5:99914b932bd37a50b983c5e7c90ae93b",
                    "--base-url",
                    BASE_URL,
                ],
            )
        assert result.exit_code == 0
        assert dest.read_bytes() == b"{}"

    def test_download_invalid_checksum_format(self, tmp_path):
        dest = tmp_path / "sbom.json"
        result = runner.invoke(
            app, ["download", "https://cdn.example.com/f", str(dest), "--checksum", "badhash", "--base-url", BASE_URL]
        )
        assert result.exit_code == 1

    def test_download_unknown_algorithm(self, tmp_path):
        dest = tmp_path / "sbom.json"
        result = runner.invoke(
            app,
            ["download", "https://cdn.example.com/f", str(dest), "--checksum", "BOGUS:abc123", "--base-url", BASE_URL],
        )
        assert result.exit_code == 1

    @responses.activate
    def test_download_checksum_underscore_normalization(self, tmp_path):
        """Underscore form (SHA_256) is normalized to hyphen form (SHA-256)."""
        artifact_url = "https://cdn.example.com/sbom.json"
        content = b'{"bomFormat": "CycloneDX"}'
        import hashlib

        sha256 = hashlib.sha256(content).hexdigest()
        responses.get(artifact_url, body=content)
        dest = tmp_path / "sbom.json"
        result = runner.invoke(
            app,
            ["download", artifact_url, str(dest), "--checksum", f"SHA_256:{sha256}", "--base-url", BASE_URL],
        )
        assert result.exit_code == 0
        assert dest.exists()

    @responses.activate
    def test_download_with_max_download_bytes(self, tmp_path):
        artifact_url = "https://cdn.example.com/sbom.json"
        responses.get(artifact_url, body=b'{"bomFormat": "CycloneDX"}')
        dest = tmp_path / "sbom.json"
        result = runner.invoke(
            app,
            ["download", artifact_url, str(dest), "--max-download-bytes", "10000", "--base-url", BASE_URL],
        )
        assert result.exit_code == 0
        assert dest.exists()

    @responses.activate
    def test_inspect(self):
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        comp_uuid = "c3d4e5f6-a7b8-9012-cdef-123456789012"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": uuid,
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}",
            json={
                "uuid": uuid,
                "version": "1.0.0",
                "createdDate": "2024-01-01T00:00:00Z",
                "components": [{"uuid": comp_uuid, "release": comp_uuid}],
            },
        )
        responses.get(
            f"{BASE_URL}/componentRelease/{comp_uuid}",
            json={
                "release": {"uuid": comp_uuid, "version": "1.0.0", "createdDate": "2024-01-01T00:00:00Z"},
                "latestCollection": {"uuid": comp_uuid, "version": 1, "artifacts": []},
            },
        )
        result = runner.invoke(app, ["--json", "inspect", tei, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data) == 1
        assert data[0]["productRelease"]["uuid"] == uuid
        assert len(data[0]["components"]) == 1
        assert "discovery" in data[0]
        assert data[0]["discovery"]["productReleaseUuid"] == uuid

    def test_error_output_goes_to_stderr(self):
        result = runner.invoke(app, ["get-product", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"])
        assert result.exit_code == 1
        assert "Error:" in _all_output(result)


class TestCLIErrorPaths:
    @responses.activate
    def test_get_product_server_error(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(f"{BASE_URL}/product/{uuid}", status=500)
        result = runner.invoke(app, ["get-product", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 1

    @responses.activate
    def test_discover_not_found(self):
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        responses.get(f"{BASE_URL}/discovery", status=404, json={"error": "OBJECT_UNKNOWN"})
        result = runner.invoke(app, ["discover", tei, "--base-url", BASE_URL])
        assert result.exit_code == 1


class TestCLIDiscoverPurl:
    @responses.activate
    def test_discover_purl(self):
        purl = "pkg:x/y"
        responses.get(
            f"{V1_BASE_URL}/discovery",
            match=[matchers.query_param_matcher({"purl": purl})],
            json=[
                {
                    "productReleaseUuid": PRODUCT_RELEASE,
                    "servers": [{"rootUrl": "https://api.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        result = runner.invoke(app, ["--json", "discover", "--purl", purl, "--base-url", V1_BASE_URL])
        assert result.exit_code == 0
        assert json.loads(result.output)[0]["productReleaseUuid"] == PRODUCT_RELEASE

    @responses.activate
    def test_purl_requires_base_url(self):
        result = runner.invoke(app, ["discover", "--purl", "pkg:x/y", "--domain", "example.com"])
        assert result.exit_code == 1
        assert "--purl requires --base-url" in _all_output(result)
        assert len(responses.calls) == 0

    @responses.activate
    @pytest.mark.parametrize("args", [[], ["tei://example.com/uuid/x", "--purl", "pkg:x/y"]])
    def test_exactly_one_of_tei_or_purl(self, args):
        result = runner.invoke(app, ["discover", *args, "--base-url", V1_BASE_URL])
        assert result.exit_code == 2
        assert "exactly one of TEI or --purl" in _all_output(result)
        assert len(responses.calls) == 0


class TestCLIDiscoveryPath:
    """P2-3: Tests for --domain discovery path."""

    @responses.activate
    def test_domain_discovery(self):
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "https://api.example.com", "versions": ["0.4.0"]}],
            },
        )
        responses.head("https://api.example.com/v0.4.0", status=200)
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            "https://api.example.com/v0.4.0/product/" + uuid,
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["--json", "get-product", uuid, "--domain", "example.com"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["name"] == "Test Product"

    @responses.activate
    def test_domain_discovery_with_http(self):
        responses.get(
            "http://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "http://api.example.com", "versions": ["0.4.0"]}],
            },
        )
        responses.head("http://api.example.com/v0.4.0", status=200)
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            "http://api.example.com/v0.4.0/product/" + uuid,
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["get-product", uuid, "--domain", "example.com", "--use-http"])
        assert result.exit_code == 0


class TestCLIAuthOptions:
    """P1-4: Tests for --auth CLI options."""

    @responses.activate
    def test_basic_auth_option(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["get-product", uuid, "--base-url", BASE_URL, "--auth", "user:pass"])
        assert result.exit_code == 0
        assert responses.calls[0].request.headers["Authorization"].startswith("Basic ")

    def test_invalid_auth_format(self):
        result = runner.invoke(
            app, ["get-product", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1", "--base-url", BASE_URL, "--auth", "nopassword"]
        )
        assert result.exit_code == 1

    def test_auth_empty_username_rejected(self):
        result = runner.invoke(
            app, ["get-product", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1", "--base-url", BASE_URL, "--auth", ":password"]
        )
        assert result.exit_code == 1
        assert "username must not be empty" in result.stderr

    def test_token_over_http_shows_clean_error(self):
        result = runner.invoke(
            app,
            [
                "get-product",
                "d4d9f54a-abcf-11ee-ac79-1a52914d44b1",
                "--base-url",
                "http://example.com/v0.4.0",
                "--token",
                "t",
            ],
        )
        assert result.exit_code == 1
        assert "plaintext HTTP" in _strip_ansi(_all_output(result))


class TestCLIInspectOptions:
    """P3-7: Tests for inspect --max-components."""

    @responses.activate
    def test_inspect_max_components_truncates(self):
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        comp_uuids = [
            "c0000000-0000-0000-0000-000000000000",
            "c0000000-0000-0000-0000-000000000001",
            "c0000000-0000-0000-0000-000000000002",
            "c0000000-0000-0000-0000-000000000003",
            "c0000000-0000-0000-0000-000000000004",
        ]
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": uuid,
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}",
            json={
                "uuid": uuid,
                "version": "1.0.0",
                "createdDate": "2024-01-01T00:00:00Z",
                "components": [{"uuid": c, "release": c} for c in comp_uuids],
            },
        )
        for c in comp_uuids[:2]:
            responses.get(
                f"{BASE_URL}/componentRelease/{c}",
                json={
                    "release": {"uuid": c, "version": "1.0.0", "createdDate": "2024-01-01T00:00:00Z"},
                    "latestCollection": {"uuid": c, "version": 1, "artifacts": []},
                },
            )
        result = runner.invoke(app, ["--json", "inspect", tei, "--max-components", "2", "--base-url", BASE_URL])
        assert result.exit_code == 0
        output = result.output
        # CliRunner mixes stdout/stderr; extract JSON array from the output
        json_start = output.index("[")
        json_end = output.rindex("]") + 1
        data = json.loads(output[json_start:json_end])
        assert len(data[0]["components"]) == 2
        assert data[0]["truncated"] is True
        assert data[0]["totalComponents"] == 5
        assert "Warning: truncated" in output


class TestCLIMoreErrorPaths:
    """Additional CLI error path coverage."""

    @responses.activate
    def test_search_products_error(self):
        responses.get(f"{BASE_URL}/products", status=500)
        result = runner.invoke(
            app, ["search-products", "--id-type", "PURL", "--id-value", "pkg:pypi/test", "--base-url", BASE_URL]
        )
        assert result.exit_code == 1

    @responses.activate
    def test_search_releases_error(self):
        responses.get(f"{BASE_URL}/productReleases", status=500)
        result = runner.invoke(
            app, ["search-releases", "--id-type", "PURL", "--id-value", "pkg:pypi/test", "--base-url", BASE_URL]
        )
        assert result.exit_code == 1

    @responses.activate
    def test_get_release_error(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(f"{BASE_URL}/productRelease/{uuid}", status=500)
        result = runner.invoke(app, ["get-release", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 1

    @responses.activate
    def test_get_collection_error(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(f"{BASE_URL}/productRelease/{uuid}/collection/latest", status=500)
        result = runner.invoke(app, ["get-collection", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 1

    @responses.activate
    def test_get_artifact_error(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(f"{BASE_URL}/artifact/{uuid}", status=500)
        result = runner.invoke(app, ["get-artifact", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 1

    @responses.activate
    def test_download_server_error(self, tmp_path):
        artifact_url = "https://cdn.example.com/sbom.json"
        responses.get(artifact_url, status=500)
        dest = tmp_path / "sbom.json"
        result = runner.invoke(app, ["download", artifact_url, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 1

    @responses.activate
    def test_inspect_error(self):
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        responses.get(f"{BASE_URL}/discovery", status=500)
        result = runner.invoke(app, ["inspect", tei, "--base-url", BASE_URL])
        assert result.exit_code == 1


class TestCLIInspectGetComponentFallback:
    """Test the inspect command's get_component fallback for ComponentRef without release."""

    @responses.activate
    def test_inspect_component_ref_without_release_no_releases(self):
        """Unpinned component with no releases — shows basic component data only."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        comp_uuid = "c3d4e5f6-a7b8-9012-cdef-123456789099"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": uuid,
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}",
            json={
                "uuid": uuid,
                "version": "1.0.0",
                "createdDate": "2024-01-01T00:00:00Z",
                "components": [{"uuid": comp_uuid}],
            },
        )
        responses.get(
            f"{BASE_URL}/component/{comp_uuid}",
            json={"uuid": comp_uuid, "name": "Component Without Release", "identifiers": []},
        )
        responses.get(f"{BASE_URL}/component/{comp_uuid}/releases", json=[])
        result = runner.invoke(app, ["--json", "inspect", tei, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data[0]["components"]) == 1
        assert data[0]["components"][0]["name"] == "Component Without Release"
        assert "resolvedRelease" not in data[0]["components"][0]

    @responses.activate
    def test_inspect_component_ref_resolves_latest_release(self):
        """Unpinned component with releases — resolves latest and includes artifacts."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        comp_uuid = "c3d4e5f6-a7b8-9012-cdef-123456789099"
        rel_uuid = "d4e5f6a7-b8c9-0123-defa-456789012345"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": uuid,
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}",
            json={
                "uuid": uuid,
                "version": "1.0.0",
                "createdDate": "2024-01-01T00:00:00Z",
                "components": [{"uuid": comp_uuid}],
            },
        )
        responses.get(
            f"{BASE_URL}/component/{comp_uuid}",
            json={"uuid": comp_uuid, "name": "App Component", "identifiers": []},
        )
        responses.get(
            f"{BASE_URL}/component/{comp_uuid}/releases",
            json=[{"uuid": rel_uuid, "version": "2.0.0", "createdDate": "2024-06-01T00:00:00Z"}],
        )
        responses.get(
            f"{BASE_URL}/componentRelease/{rel_uuid}",
            json={
                "release": {"uuid": rel_uuid, "version": "2.0.0", "createdDate": "2024-06-01T00:00:00Z"},
                "latestCollection": {
                    "uuid": uuid,
                    "version": 1,
                    "artifacts": [
                        {
                            "uuid": rel_uuid,
                            "name": "SBOM",
                            "type": "BOM",
                            "formats": [{"mediaType": "application/json", "url": "https://cdn/sbom.json"}],
                        }
                    ],
                },
            },
        )
        result = runner.invoke(app, ["--json", "inspect", tei, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        comp = data[0]["components"][0]
        assert comp["name"] == "App Component"
        assert comp["resolvedNote"] == "latest release (not pinned)"
        assert comp["resolvedRelease"]["release"]["version"] == "2.0.0"
        assert comp["resolvedRelease"]["latestCollection"]["artifacts"][0]["name"] == "SBOM"

    @responses.activate
    def test_inspect_component_ref_release_resolution_error(self):
        """Unpinned component where release resolution fails — falls back to basic data."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        comp_uuid = "c3d4e5f6-a7b8-9012-cdef-123456789099"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": uuid,
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}",
            json={
                "uuid": uuid,
                "version": "1.0.0",
                "createdDate": "2024-01-01T00:00:00Z",
                "components": [{"uuid": comp_uuid}],
            },
        )
        responses.get(
            f"{BASE_URL}/component/{comp_uuid}",
            json={"uuid": comp_uuid, "name": "Broken Component", "identifiers": []},
        )
        responses.get(f"{BASE_URL}/component/{comp_uuid}/releases", status=500)
        result = runner.invoke(app, ["--json", "inspect", tei, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.stdout)
        comp = data[0]["components"][0]
        assert comp["name"] == "Broken Component"
        assert "resolvedRelease" not in comp
        assert "Warning: could not resolve releases for component" in result.stderr


class TestCLIInspectV1:
    """``inspect`` against a TEA 1.0.0 server."""

    TEI = "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"

    def _discovery_and_release(self, components: list[dict]) -> None:
        responses.get(
            f"{V1_BASE_URL}/discovery",
            json=[
                {"productReleaseUuid": PRODUCT_RELEASE, "servers": [{"rootUrl": V1_BASE_URL, "versions": ["1.0.0"]}]}
            ],
        )
        collection = {**V1_COLLECTION, "uuid": PRODUCT_RELEASE, "belongsTo": "PRODUCT_RELEASE", "artifacts": []}
        responses.get(
            f"{V1_BASE_URL}/productRelease/{PRODUCT_RELEASE}",
            json={**V1_PRODUCT_RELEASE, "components": components, "latestCollection": collection},
        )

    @responses.activate
    def test_rich_output_with_unnamed_artifact_and_server_hosted_format(self):
        """1.0.0 artifacts may omit ``name`` and formats may omit ``url`` (server-hosted)."""
        self._discovery_and_release([{"uuid": COMPONENT, "release": COMPONENT_RELEASE}])
        artifact = {**V1_ARTIFACT, "formats": [{"mediaType": "application/vnd.cyclonedx+json"}]}
        responses.get(
            f"{V1_BASE_URL}/componentRelease/{COMPONENT_RELEASE}",
            json={**V1_RELEASE, "latestCollection": {**V1_COLLECTION, "artifacts": [artifact]}},
        )
        result = runner.invoke(app, ["inspect", self.TEI, "--base-url", V1_BASE_URL])
        assert result.exit_code == 0, _all_output(result)
        assert ARTIFACT in _strip_ansi(result.output)

    @pytest.mark.parametrize("created", ["2025-01-10T10:51:00Z", "2025-01-10T10:51:00"])
    @responses.activate
    def test_unpinned_component_resolves_newest_release(self, created):
        """1.0.0 sorts component releases by ``createdDate`` ascending, so the last one is the newest."""
        newer = "e5f6a7b8-c9d0-1234-efab-567890123456"
        self._discovery_and_release([{"uuid": COMPONENT}])
        responses.get(f"{V1_BASE_URL}/component/{COMPONENT}", json={"uuid": COMPONENT, "name": "C", "identifiers": []})
        newer_release = {**V1_RELEASE, "uuid": newer, "version": "2.25.0", "createdDate": created}
        responses.get(
            f"{V1_BASE_URL}/component/{COMPONENT}/releases",
            json={"hasNext": False, "results": [V1_RELEASE, newer_release]},
        )
        for release in (V1_RELEASE, newer_release):
            responses.get(
                f"{V1_BASE_URL}/componentRelease/{release['uuid']}",
                json={**release, "latestCollection": {**V1_COLLECTION, "uuid": release["uuid"]}},
            )
        result = runner.invoke(app, ["--json", "inspect", self.TEI, "--base-url", V1_BASE_URL])
        assert result.exit_code == 0, _all_output(result)
        resolved = json.loads(result.stdout)[0]["components"][0]["resolvedRelease"]
        assert resolved["release"]["version"] == "2.25.0"

    @responses.activate
    def test_components_are_fetched_in_parallel(self):
        """The first answer waits for the second request, and the output keeps the order of the release."""
        uuids = [COMPONENT_RELEASE, "e5f6a7b8-c9d0-1234-efab-567890123456"]
        self._discovery_and_release([{"uuid": COMPONENT, "release": uuid} for uuid in uuids])
        requested = threading.Barrier(2)

        def answer(request):
            requested.wait(timeout=5)
            uuid = request.url.rpartition("/")[2]
            time.sleep(0.1 if uuid == uuids[0] else 0)
            release = {**V1_RELEASE, "uuid": uuid, "latestCollection": {**V1_COLLECTION, "uuid": uuid}}
            return 200, {}, json.dumps(release)

        for uuid in uuids:
            responses.add_callback(responses.GET, f"{V1_BASE_URL}/componentRelease/{uuid}", callback=answer)
        result = runner.invoke(app, ["--json", "inspect", self.TEI, "--base-url", V1_BASE_URL])
        assert result.exit_code == 0, _all_output(result)
        assert [c["release"]["uuid"] for c in json.loads(result.stdout)[0]["components"]] == uuids


class TestCLITeiAutoDiscovery:
    """Test TEI auto-discovery: when neither --base-url nor --domain is given."""

    @responses.activate
    def test_discover_auto_extracts_domain_from_tei(self):
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "https://api.example.com", "versions": ["0.4.0"]}],
            },
        )
        responses.head("https://api.example.com/v0.4.0", status=200)
        responses.get(
            "https://api.example.com/v0.4.0/discovery",
            json=[
                {
                    "productReleaseUuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        result = runner.invoke(app, ["--json", "discover", tei])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data) == 1

    @responses.activate
    def test_urn_tei_uses_legacy_endpoint(self):
        # Only TEA 0.4.0 defines the URN form, so the 1.0.0 endpoint the server also offers is not used.
        tei = "urn:tei:uuid:example.com:d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "https://api.example.com", "versions": ["1.0.0", "0.4.0"]}],
            },
        )
        responses.head("https://api.example.com/v0.4.0", status=200)
        responses.get(
            "https://api.example.com/v0.4.0/discovery",
            json=[
                {
                    "productReleaseUuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                    "servers": [{"rootUrl": "https://api.example.com", "versions": ["0.4.0"]}],
                }
            ],
        )
        result = runner.invoke(app, ["--json", "discover", tei])
        assert result.exit_code == 0, _all_output(result)
        assert all("/v1.0.0" not in c.request.url for c in responses.calls)

    @responses.activate
    def test_discover_auto_extracts_domain_from_tei_uri(self):
        """A 0.4.0 endpoint only understands the URN form, so the tei:// TEI reaches it as one."""
        tei = "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "https://api.example.com", "versions": ["0.4.0"]}],
            },
        )
        responses.get(
            "https://api.example.com/v0.4.0/discovery",
            match=[
                matchers.query_param_matcher({"tei": "urn:tei:uuid:example.com:d4d9f54a-abcf-11ee-ac79-1a52914d44b1"})
            ],
            json=[
                {
                    "productReleaseUuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        result = runner.invoke(app, ["--json", "discover", tei])
        assert result.exit_code == 0
        assert len(json.loads(result.output)) == 1

    TEI = "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
    RELEASE = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"

    def two_endpoints(self):
        endpoints = [
            {"url": "https://primary.example.com", "versions": ["1.0.0"], "priority": 1.0},
            {"url": "https://fallback.example.com", "versions": ["1.0.0"], "priority": 0.5},
        ]
        responses.get("https://example.com/.well-known/tea", json={"schemaVersion": 1, "endpoints": endpoints})
        servers = [{"rootUrl": "https://fallback.example.com", "versions": ["1.0.0"]}]
        responses.get(
            "https://fallback.example.com/v1.0.0/discovery",
            json=[{"productReleaseUuid": self.RELEASE, "servers": servers}],
        )

    @responses.activate
    def test_discover_fails_over_to_next_endpoint(self):
        self.two_endpoints()
        responses.get("https://primary.example.com/v1.0.0/discovery", status=503)
        result = runner.invoke(app, ["discover", self.TEI, "--quiet"])
        assert result.exit_code == 0, _all_output(result)
        assert result.output.strip() == self.RELEASE
        assert all(c.request.method == "GET" for c in responses.calls)

    @responses.activate
    def test_discover_reports_tea_error_404_without_failover(self):
        self.two_endpoints()
        responses.get("https://primary.example.com/v1.0.0/discovery", status=404, json={"error": "OBJECT_UNKNOWN"})
        result = runner.invoke(app, ["discover", self.TEI])
        assert result.exit_code == 1
        assert "OBJECT_UNKNOWN" in _all_output(result)
        assert not any("fallback" in c.request.url for c in responses.calls)

    @responses.activate
    def test_inspect_error_after_discovery(self):
        self.two_endpoints()
        responses.get("https://primary.example.com/v1.0.0/discovery", status=503)
        responses.get(f"https://fallback.example.com/v1.0.0/productRelease/{self.RELEASE}", status=404)
        result = runner.invoke(app, ["inspect", self.TEI])
        assert result.exit_code == 1
        assert "Not found" in _all_output(result)


class TestCLIEntryPointErrors:
    """Test _cli_entry.py error handling."""

    def test_cli_entry_import_error(self):
        """Test that _cli_entry handles missing CLI extras gracefully."""
        from libtea._cli_entry import main

        assert callable(main)

    def test_cli_entry_main_invokes_app(self):
        """Test that main() calls app() when click is available."""
        from unittest.mock import patch

        with patch("libtea.cli.app") as mock_app:
            from libtea._cli_entry import main

            main()
            mock_app.assert_called_once()


class TestCLIJsonFlag:
    """Tests for the --json flag and default rich output."""

    @responses.activate
    def test_json_flag_produces_valid_json(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["--json", "get-product", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["uuid"] == uuid
        assert data["name"] == "Test Product"

    @responses.activate
    def test_default_output_is_rich_not_json(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["get-product", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        # Rich output should NOT be valid JSON
        with pytest.raises(json.JSONDecodeError):
            json.loads(result.output)
        # But should contain key data
        assert "Test Product" in result.output
        assert uuid in result.output


class TestCLIDebugFlag:
    """Tests for the --debug / -d flag."""

    @responses.activate
    def test_debug_flag_produces_debug_output(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["--debug", "--json", "get-product", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        # Debug output goes to stderr; click CliRunner captures both in output
        combined = result.output + (result.stderr if hasattr(result, "stderr") else "")
        # Should still produce valid JSON on stdout
        assert "Test Product" in combined

    @responses.activate
    def test_debug_short_flag(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["-d", "--json", "get-product", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0

    def test_debug_flag_shown_in_help(self):
        result = runner.invoke(app, ["get-product", "--help"])
        plain = _strip_ansi(result.output)
        assert "--debug" in plain
        assert "-d" in plain


class TestCLIVerboseFlag:
    """Tests for the --verbose / -v flag."""

    @responses.activate
    def test_verbose_flag_configures_logging_correctly(self):
        """--verbose should set libtea to DEBUG and suppress urllib3/requests."""
        import logging

        # Save original logger levels to restore after test
        loggers = {name: logging.getLogger(name) for name in ("libtea", "urllib3", "requests")}
        original_levels = {name: lg.level for name, lg in loggers.items()}

        try:
            uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
            responses.get(
                f"{BASE_URL}/product/{uuid}",
                json={"uuid": uuid, "name": "Test Product", "identifiers": []},
            )
            result = runner.invoke(app, ["-v", "--json", "get-product", uuid, "--base-url", BASE_URL])
            assert result.exit_code == 0
            # Verify JSON output is valid
            data = json.loads(result.output)
            assert data["name"] == "Test Product"
            # Verify logging levels were configured correctly
            assert logging.getLogger("libtea").level == logging.DEBUG
            assert logging.getLogger("urllib3").level == logging.WARNING
            assert logging.getLogger("requests").level == logging.WARNING
        finally:
            for name, level in original_levels.items():
                logging.getLogger(name).setLevel(level)

    @responses.activate
    def test_verbose_short_flag(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["--verbose", "--json", "get-product", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0

    @responses.activate
    def test_debug_overrides_verbose_suppression(self):
        """When both -v and -d are used, -d should enable full firehose (urllib3 at DEBUG, not WARNING)."""
        import logging

        loggers = {name: logging.getLogger(name) for name in ("libtea", "urllib3", "requests")}
        original_levels = {name: lg.level for name, lg in loggers.items()}

        try:
            uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
            responses.get(
                f"{BASE_URL}/product/{uuid}",
                json={"uuid": uuid, "name": "Test Product", "identifiers": []},
            )
            result = runner.invoke(app, ["-v", "-d", "--json", "get-product", uuid, "--base-url", BASE_URL])
            assert result.exit_code == 0
            # -d should override -v's suppression: urllib3/requests at DEBUG, not WARNING
            assert logging.getLogger("urllib3").level == logging.DEBUG
            assert logging.getLogger("requests").level == logging.DEBUG
        finally:
            for name, level in original_levels.items():
                logging.getLogger(name).setLevel(level)

    @responses.activate
    def test_group_level_debug_not_overridden_by_subcommand(self):
        """Group-level -d should not be undone by subcommand shared_options."""
        import logging

        loggers = {name: logging.getLogger(name) for name in ("libtea", "urllib3", "requests")}
        original_levels = {name: lg.level for name, lg in loggers.items()}

        try:
            uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
            responses.get(
                f"{BASE_URL}/product/{uuid}",
                json={"uuid": uuid, "name": "Test Product", "identifiers": []},
            )
            # -d before subcommand (group-level), no flags on subcommand
            result = runner.invoke(app, ["-d", "--json", "get-product", uuid, "--base-url", BASE_URL])
            assert result.exit_code == 0
            assert logging.getLogger("libtea").level == logging.DEBUG
            assert logging.getLogger("urllib3").level == logging.DEBUG
        finally:
            for name, level in original_levels.items():
                logging.getLogger(name).setLevel(level)

    @responses.activate
    def test_group_level_verbose_not_overridden_by_subcommand(self):
        """Group-level -v should not be undone by subcommand shared_options."""
        import logging

        loggers = {name: logging.getLogger(name) for name in ("libtea", "urllib3", "requests")}
        original_levels = {name: lg.level for name, lg in loggers.items()}

        try:
            uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
            responses.get(
                f"{BASE_URL}/product/{uuid}",
                json={"uuid": uuid, "name": "Test Product", "identifiers": []},
            )
            # -v before subcommand (group-level), no flags on subcommand
            result = runner.invoke(app, ["-v", "--json", "get-product", uuid, "--base-url", BASE_URL])
            assert result.exit_code == 0
            assert logging.getLogger("libtea").level == logging.DEBUG
            # -v suppresses urllib3/requests
            assert logging.getLogger("urllib3").level == logging.WARNING
        finally:
            for name, level in original_levels.items():
                logging.getLogger(name).setLevel(level)

    def test_verbose_flag_shown_in_help(self):
        result = runner.invoke(app, ["get-product", "--help"])
        plain = _strip_ansi(result.output)
        assert "--verbose" in plain
        assert "-v" in plain


class TestCLIAllowPrivateIps:
    """Tests for the --allow-private-ips flag position flexibility."""

    @responses.activate
    def test_allow_private_ips_before_subcommand(self):
        """--allow-private-ips works when placed before the subcommand name."""
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["--allow-private-ips", "--json", "get-product", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["name"] == "Test Product"

    @responses.activate
    def test_allow_private_ips_after_subcommand(self):
        """--allow-private-ips works when placed after the subcommand name."""
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        result = runner.invoke(app, ["--json", "get-product", uuid, "--allow-private-ips", "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["name"] == "Test Product"


class TestCLIDiscoverQuiet:
    """Tests for the discover --quiet / -q flag."""

    @responses.activate
    def test_quiet_outputs_uuid_only(self):
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": uuid,
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        result = runner.invoke(app, ["discover", "--quiet", tei, "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert result.output.strip() == uuid

    @responses.activate
    def test_quiet_short_flag(self):
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": uuid,
                    "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        result = runner.invoke(app, ["discover", "-q", tei, "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert result.output.strip() == uuid

    @responses.activate
    def test_quiet_multiple_results(self):
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        uuid1 = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        uuid2 = "b2c3d4e5-f6a7-8901-bcde-f12345678901"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": uuid1,
                    "servers": [{"rootUrl": "https://tea1.example.com", "versions": ["1.0.0"]}],
                },
                {
                    "productReleaseUuid": uuid2,
                    "servers": [{"rootUrl": "https://tea2.example.com", "versions": ["1.0.0"]}],
                },
            ],
        )
        result = runner.invoke(app, ["discover", "-q", tei, "--base-url", BASE_URL])
        assert result.exit_code == 0
        lines = result.output.strip().split("\n")
        assert lines == [uuid1, uuid2]

    def test_quiet_flag_shown_in_help(self):
        result = runner.invoke(app, ["discover", "--help"])
        plain = _strip_ansi(result.output)
        assert "--quiet" in plain
        assert "-q" in plain


class TestNewCommands:
    """Tests for newly added CLI commands: get-product-releases, get-component,
    get-component-releases, list-collections, get-cle."""

    @responses.activate
    def test_get_product_releases(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}/releases",
            json={
                "timestamp": "2024-01-01T00:00:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 1,
                "results": [
                    {
                        "uuid": uuid,
                        "version": "1.0.0",
                        "createdDate": "2024-01-01T00:00:00Z",
                        "components": [],
                    }
                ],
            },
        )
        result = runner.invoke(app, ["--json", "get-product-releases", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["totalResults"] == 1
        assert data["results"][0]["version"] == "1.0.0"

    @responses.activate
    def test_get_product_releases_with_pagination(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}/releases",
            json={
                "timestamp": "2024-01-01T00:00:00Z",
                "pageStartIndex": 10,
                "pageSize": 5,
                "totalResults": 20,
                "results": [],
            },
        )
        result = runner.invoke(
            app,
            ["--json", "get-product-releases", uuid, "--page-token", "10", "--page-size", "5", "--base-url", BASE_URL],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["pageStartIndex"] == 10

    @responses.activate
    def test_get_component(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/component/{uuid}",
            json={"uuid": uuid, "name": "My Component", "identifiers": []},
        )
        result = runner.invoke(app, ["--json", "get-component", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["name"] == "My Component"

    @responses.activate
    def test_get_component_rich_output(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/component/{uuid}",
            json={"uuid": uuid, "name": "My Component", "identifiers": []},
        )
        result = runner.invoke(app, ["get-component", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert "My Component" in result.output

    @responses.activate
    def test_get_component_releases(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        rel_uuid = "e5e0a65b-bddf-22ff-bd8a-2b63a25e55c2"
        responses.get(
            f"{BASE_URL}/component/{uuid}/releases",
            json=[
                {"uuid": rel_uuid, "version": "1.0.0", "createdDate": "2024-01-01T00:00:00Z"},
                {"uuid": uuid, "version": "2.0.0", "createdDate": "2024-06-01T00:00:00Z"},
            ],
        )
        result = runner.invoke(app, ["--json", "get-component-releases", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data) == 2
        assert data[0]["version"] == "1.0.0"

    @responses.activate
    def test_get_component_releases_rich_output(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/component/{uuid}/releases",
            json=[
                {
                    "uuid": uuid,
                    "version": "1.0.0",
                    "componentName": "App",
                    "createdDate": "2024-01-01T00:00:00Z",
                },
            ],
        )
        result = runner.invoke(app, ["get-component-releases", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert "Component Releases" in result.output

    @responses.activate
    def test_list_collections_product_release(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}/collections",
            json=[
                {"uuid": uuid, "version": 1, "artifacts": []},
                {"uuid": uuid, "version": 2, "artifacts": []},
            ],
        )
        result = runner.invoke(app, ["--json", "list-collections", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data) == 2

    @responses.activate
    def test_list_collections_component_release(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/componentRelease/{uuid}/collections",
            json=[{"uuid": uuid, "version": 1, "artifacts": []}],
        )
        result = runner.invoke(app, ["--json", "list-collections", uuid, "--component", "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data) == 1

    @responses.activate
    def test_list_collections_rich_output(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}/collections",
            json=[
                {"uuid": uuid, "version": 1, "date": "2024-01-01T00:00:00Z", "artifacts": []},
                {"uuid": uuid, "version": 2, "date": "2024-06-01T00:00:00Z", "artifacts": []},
            ],
        )
        result = runner.invoke(app, ["list-collections", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert "Collections" in result.output

    @responses.activate
    def test_get_cle_product_release(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}/cle",
            json={
                "events": [
                    {
                        "id": 1,
                        "type": "released",
                        "effective": "2024-01-15T00:00:00Z",
                        "published": "2024-01-15T00:00:00Z",
                        "version": "1.0.0",
                    }
                ]
            },
        )
        result = runner.invoke(app, ["--json", "get-cle", uuid, "--entity", "product-release", "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data["events"]) == 1
        assert data["events"][0]["type"] == "released"

    @responses.activate
    def test_get_cle_product(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}/cle",
            json={
                "events": [
                    {
                        "id": 1,
                        "type": "endOfLife",
                        "effective": "2025-12-31T00:00:00Z",
                        "published": "2025-01-01T00:00:00Z",
                    }
                ]
            },
        )
        result = runner.invoke(app, ["--json", "get-cle", uuid, "--entity", "product", "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["events"][0]["type"] == "endOfLife"

    @responses.activate
    def test_get_cle_component(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/component/{uuid}/cle",
            json={
                "events": [
                    {
                        "id": 1,
                        "type": "released",
                        "effective": "2024-01-15T00:00:00Z",
                        "published": "2024-01-15T00:00:00Z",
                        "version": "1.0.0",
                    }
                ]
            },
        )
        result = runner.invoke(app, ["--json", "get-cle", uuid, "--entity", "component", "--base-url", BASE_URL])
        assert result.exit_code == 0

    @responses.activate
    def test_get_cle_component_release(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/componentRelease/{uuid}/cle",
            json={
                "events": [
                    {
                        "id": 1,
                        "type": "released",
                        "effective": "2024-01-15T00:00:00Z",
                        "published": "2024-01-15T00:00:00Z",
                        "version": "1.0.0",
                    }
                ]
            },
        )
        result = runner.invoke(
            app, ["--json", "get-cle", uuid, "--entity", "component-release", "--base-url", BASE_URL]
        )
        assert result.exit_code == 0

    def test_get_cle_invalid_entity(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        result = runner.invoke(app, ["get-cle", uuid, "--entity", "invalid", "--base-url", BASE_URL])
        assert result.exit_code == 2
        assert "Invalid value for '--entity'" in _all_output(result)

    @responses.activate
    def test_get_cle_default_entity_is_product_release(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}/cle",
            json={
                "events": [
                    {
                        "id": 1,
                        "type": "released",
                        "effective": "2024-01-15T00:00:00Z",
                        "published": "2024-01-15T00:00:00Z",
                        "version": "1.0.0",
                    }
                ]
            },
        )
        result = runner.invoke(app, ["--json", "get-cle", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data["events"]) == 1

    @responses.activate
    def test_get_cle_rich_output(self):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/productRelease/{uuid}/cle",
            json={
                "events": [
                    {
                        "id": 1,
                        "type": "released",
                        "effective": "2024-01-15T00:00:00Z",
                        "published": "2024-01-15T00:00:00Z",
                        "version": "1.0.0",
                    }
                ]
            },
        )
        result = runner.invoke(app, ["get-cle", uuid, "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert "Lifecycle Events" in result.output

    def test_new_commands_in_help(self):
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "get-product-releases" in result.output
        assert "get-component" in result.output
        assert "get-component-releases" in result.output
        assert "list-collections" in result.output
        assert "get-cle" in result.output


class TestCLIErrorHandlingCoverage:
    """Coverage for error paths on commands not yet tested for errors."""

    @responses.activate
    def test_get_product_releases_error(self):
        responses.get(
            f"{BASE_URL}/product/d4d9f54a-abcf-11ee-ac79-1a52914d44b1/releases",
            status=404,
            json={"error": "OBJECT_UNKNOWN"},
        )
        result = runner.invoke(
            app, ["get-product-releases", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1", "--base-url", BASE_URL]
        )
        assert result.exit_code == 1

    @responses.activate
    def test_get_component_error(self):
        responses.get(
            f"{BASE_URL}/component/d4d9f54a-abcf-11ee-ac79-1a52914d44b1", status=404, json={"error": "OBJECT_UNKNOWN"}
        )
        result = runner.invoke(app, ["get-component", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1", "--base-url", BASE_URL])
        assert result.exit_code == 1

    @responses.activate
    def test_get_component_releases_error(self):
        responses.get(
            f"{BASE_URL}/component/d4d9f54a-abcf-11ee-ac79-1a52914d44b1/releases",
            status=404,
            json={"error": "OBJECT_UNKNOWN"},
        )
        result = runner.invoke(
            app, ["get-component-releases", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1", "--base-url", BASE_URL]
        )
        assert result.exit_code == 1

    @responses.activate
    def test_list_collections_error(self):
        responses.get(
            f"{BASE_URL}/productRelease/d4d9f54a-abcf-11ee-ac79-1a52914d44b1/collections",
            status=404,
            json={"error": "OBJECT_UNKNOWN"},
        )
        result = runner.invoke(
            app, ["list-collections", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1", "--base-url", BASE_URL]
        )
        assert result.exit_code == 1

    @responses.activate
    def test_get_cle_error(self):
        responses.get(
            f"{BASE_URL}/productRelease/d4d9f54a-abcf-11ee-ac79-1a52914d44b1/cle",
            status=404,
            json={"error": "OBJECT_UNKNOWN"},
        )
        result = runner.invoke(app, ["get-cle", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1", "--base-url", BASE_URL])
        assert result.exit_code == 1


class TestDomainFromTeiCoverage:
    """Coverage for _domain_from_tei exception path."""

    def test_invalid_tei_falls_back_to_error(self):
        result = runner.invoke(app, ["discover", "not-a-valid-tei"])
        assert result.exit_code == 1


class TestJsonListOutput:
    """Coverage for _output JSON list branch."""

    @responses.activate
    def test_component_releases_json_list(self):
        responses.get(
            f"{BASE_URL}/component/d4d9f54a-abcf-11ee-ac79-1a52914d44b1/releases",
            json=[
                {
                    "uuid": "e5e0a65b-bcdf-22ff-bd80-2b63a25e55c2",
                    "version": "1.0.0",
                    "createdDate": "2024-01-01T00:00:00Z",
                }
            ],
        )
        result = runner.invoke(
            app, ["--json", "get-component-releases", "d4d9f54a-abcf-11ee-ac79-1a52914d44b1", "--base-url", BASE_URL]
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data, list)
        assert data[0]["uuid"] == "e5e0a65b-bcdf-22ff-bd80-2b63a25e55c2"


class TestCliEntryImportError:
    """Coverage for _cli_entry.py ImportError branch."""

    def test_missing_click_prints_install_hint(self):
        import subprocess
        import sys

        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; sys.modules['click'] = None; from libtea._cli_entry import main; main()",
            ],
            capture_output=True,
            text=True,
        )
        # The import error handling results in SystemExit(1)
        assert result.returncode == 1


class TestConformanceCommand:
    @responses.activate
    def test_conformance_json_output(self):
        paginated_empty = {
            "timestamp": "2024-01-01T00:00:00Z",
            "pageStartIndex": 0,
            "pageSize": 10,
            "totalResults": 0,
            "results": [],
        }
        responses.get("https://tea.example.com/v0.4.0/products", json=paginated_empty)
        responses.get("https://tea.example.com/v0.4.0/productReleases", json=paginated_empty)
        responses.get(
            "https://tea.example.com/v0.4.0/product/00000000-0000-0000-0000-000000000000",
            status=404,
            json={"error": "OBJECT_UNKNOWN"},
        )
        responses.get(
            "https://tea.example.com/v0.4.0/discovery",
            status=404,
            json={"error": "OBJECT_UNKNOWN"},
        )
        result = runner.invoke(app, ["conformance", "--base-url", "https://tea.example.com/v0.4.0", "--json"])
        assert result.exit_code in (0, 1)
        combined = _all_output(result)
        assert "base_url" in combined or "checks" in combined


class TestDownloadTeiMode:
    """Tests for the TEI URN discover-and-download mode of the download command."""

    @responses.activate
    def test_tei_mode_downloads_artifacts(self, tmp_path):
        """TEI source triggers discover → collection → download flow."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        artifact_url = "https://cdn.example.com/sbom.cdx.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": pr_uuid,
                    "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}],
                }
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "name": "SBOM",
                        "type": "BOM",
                        "formats": [
                            {
                                "mediaType": "application/vnd.cyclonedx+json",
                                "url": artifact_url,
                                "checksums": [],
                            }
                        ],
                    }
                ],
            },
        )
        responses.get(artifact_url, body=b'{"bomFormat": "CycloneDX"}')
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert (dest / "sbom.cdx.json").exists()
        assert "Downloaded sbom.cdx.json" in _all_output(result)

    @responses.activate
    def test_tei_mode_no_discovery_results(self):
        """TEI with no discovery results exits with error."""
        tei = "urn:tei:purl:example.com:pkg:pypi/nonexistent@1.0"
        responses.get(f"{BASE_URL}/discovery", json=[])
        result = runner.invoke(app, ["download", tei, "-y", "--base-url", BASE_URL])
        assert result.exit_code == 1
        assert "No results found" in _all_output(result)

    @responses.activate
    def test_tei_mode_artifact_download_failure_warns(self, tmp_path):
        """Failed artifact download warns but doesn't abort."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        good_url = "https://cdn.example.com/good.json"
        bad_url = "https://cdn.example.com/bad.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": pr_uuid,
                    "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}],
                }
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "BadArt",
                        "formats": [{"url": bad_url, "checksums": []}],
                    },
                    {
                        "uuid": "art-uuid-2",
                        "type": "BOM",
                        "name": "GoodArt",
                        "formats": [{"url": good_url, "checksums": []}],
                    },
                ],
            },
        )
        responses.get(bad_url, status=500)
        responses.get(good_url, body=b"OK")
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 1  # partial failure → non-zero exit
        assert "Warning: failed to download bad.json" in _all_output(result)
        assert (dest / "good.json").exists()

    @responses.activate
    def test_tei_mode_all_downloads_fail(self, tmp_path):
        """If all artifact downloads fail, exit with error."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        artifact_url = "https://cdn.example.com/sbom.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": pr_uuid,
                    "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}],
                }
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "SBOM",
                        "formats": [{"url": artifact_url, "checksums": []}],
                    }
                ],
            },
        )
        responses.get(artifact_url, status=500)
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 1
        assert "All 1 artifact download(s) failed" in _all_output(result)

    @responses.activate
    def test_tei_mode_empty_checksum_value_fails_closed(self, tmp_path):
        """A checksum with an empty value must fail verification, not be skipped."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        artifact_url = "https://cdn.example.com/sbom.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[{"productReleaseUuid": pr_uuid, "servers": [{"rootUrl": BASE_URL, "versions": ["0.4.0"]}]}],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "SBOM",
                        "formats": [{"url": artifact_url, "checksums": [{"algType": "SHA-256", "algValue": ""}]}],
                    }
                ],
            },
        )
        responses.get(artifact_url, body=b'{"bomFormat": "CycloneDX"}')
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 1
        assert "Checksum FAILED for sbom.json" in _all_output(result)
        assert "Downloaded sbom.json" not in _all_output(result)
        assert not (dest / "sbom.json").exists()

    @responses.activate
    def test_url_mode_still_works(self, tmp_path):
        """Direct URL mode is unchanged."""
        artifact_url = "https://cdn.example.com/sbom.json"
        responses.get(artifact_url, body=b'{"bomFormat": "CycloneDX"}')
        dest = tmp_path / "sbom.json"
        result = runner.invoke(app, ["download", artifact_url, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert dest.exists()

    @responses.activate
    def test_tei_mode_prompts_when_dest_omitted(self):
        """Omitting DEST in TEI mode prompts for confirmation."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        responses.get(f"{BASE_URL}/discovery", json=[])
        # Answer 'y' to the prompt
        result = runner.invoke(app, ["download", tei, "--base-url", BASE_URL], input="y\n")
        assert result.exit_code == 1
        assert "Download artifacts into current directory" in _all_output(result)
        assert "No results found" in _all_output(result)

    @responses.activate
    def test_tei_mode_prompt_abort(self):
        """Answering 'n' to the prompt aborts the download."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        responses.get(f"{BASE_URL}/discovery", json=[])
        result = runner.invoke(app, ["download", tei, "--base-url", BASE_URL], input="n\n")
        assert result.exit_code == 1
        assert "Aborted" in _all_output(result)

    @responses.activate
    def test_tei_mode_yes_flag_skips_prompt(self):
        """The -y flag skips the confirmation prompt."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        responses.get(f"{BASE_URL}/discovery", json=[])
        result = runner.invoke(app, ["download", tei, "-y", "--base-url", BASE_URL])
        assert result.exit_code == 1
        assert "Download artifacts into current directory" not in _all_output(result)
        assert "No results found" in _all_output(result)

    def test_url_mode_requires_dest(self):
        """URL mode without DEST shows an error."""
        result = runner.invoke(app, ["download", "https://cdn.example.com/sbom.json", "--base-url", BASE_URL])
        assert result.exit_code == 2
        assert "DESTINATION is required" in _all_output(result)

    @responses.activate
    def test_tei_mode_skips_formats_without_url(self, tmp_path):
        """Formats with no URL are silently skipped."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        good_url = "https://cdn.example.com/sbom.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {
                    "productReleaseUuid": pr_uuid,
                    "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}],
                }
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "SBOM",
                        "formats": [
                            {"mediaType": "application/xml", "checksums": []},
                            {"url": good_url, "checksums": []},
                        ],
                    }
                ],
            },
        )
        responses.get(good_url, body=b"OK")
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert (dest / "sbom.json").exists()

    @responses.activate
    def test_tei_mode_v1_downloads_server_hosted_format(self, tmp_path):
        """On TEA 1.x a format without url is fetched from the artifact download endpoint."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        media = "application/vnd.cyclonedx+json"
        empty_json_sha256 = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        fmt = {"mediaType": media, "checksums": [{"algType": "SHA-256", "algValue": empty_json_sha256}]}
        collection = {**V1_COLLECTION, "artifacts": [{**V1_ARTIFACT, "name": "SBOM", "formats": [fmt]}]}
        responses.get(
            f"{V1_BASE_URL}/discovery",
            json=[
                {"productReleaseUuid": PRODUCT_RELEASE, "servers": [{"rootUrl": V1_BASE_URL, "versions": ["1.0.0"]}]}
            ],
        )
        responses.get(f"{V1_BASE_URL}/productRelease/{PRODUCT_RELEASE}/collection/latest", json=collection)
        responses.get(
            f"{V1_BASE_URL}/artifact/{ARTIFACT}/2/download",
            match=[matchers.query_param_matcher({"mediaType": media})],
            body=b"{}",
        )
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", V1_BASE_URL])
        assert result.exit_code == 0, _all_output(result)
        assert (dest / "SBOM.cdx.json").read_bytes() == b"{}"
        assert "Downloaded SBOM.cdx.json (checksum OK)" in _all_output(result)

    def test_tei_mode_rejects_checksum_flag(self, tmp_path):
        """--checksum is rejected in TEI mode."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        dest = tmp_path / "out"
        result = runner.invoke(app, ["download", tei, str(dest), "--checksum", "SHA-256:abc", "--base-url", BASE_URL])
        assert result.exit_code == 2
        assert "--checksum is not supported in TEI mode" in _all_output(result)

    @responses.activate
    def test_tei_mode_checksum_verification(self, tmp_path):
        """Checksums from server metadata are verified in TEI mode."""
        import hashlib

        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        content = b'{"bomFormat": "CycloneDX"}'
        sha256 = hashlib.sha256(content).hexdigest()
        artifact_url = "https://cdn.example.com/sbom.cdx.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[{"productReleaseUuid": pr_uuid, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]}],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "SBOM",
                        "formats": [
                            {
                                "url": artifact_url,
                                "checksums": [{"algType": "SHA-256", "algValue": sha256}],
                            }
                        ],
                    }
                ],
            },
        )
        responses.get(artifact_url, body=content)
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert "(checksum OK)" in _all_output(result)

    @responses.activate
    def test_tei_mode_checksum_failure_shown_without_error_prefix(self, tmp_path):
        """Checksum mismatch uses 'Checksum FAILED' prefix (no misleading 'Error:' prefix)."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        artifact_url = "https://cdn.example.com/sbom.cdx.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[{"productReleaseUuid": pr_uuid, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]}],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "SBOM",
                        "formats": [
                            {
                                "url": artifact_url,
                                "checksums": [{"algType": "SHA-256", "algValue": "0000bad"}],
                            }
                        ],
                    }
                ],
            },
        )
        responses.get(artifact_url, body=b"content")
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 1
        combined = _all_output(result)
        assert "Checksum FAILED" in combined
        assert "Error: checksum" not in combined

    @responses.activate
    def test_tei_mode_empty_artifacts_in_collection(self, tmp_path):
        """Collection with empty artifacts list shows 'no downloadable URLs' error."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[{"productReleaseUuid": pr_uuid, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]}],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={"uuid": pr_uuid, "version": 1, "artifacts": []},
        )
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 1
        assert "No downloadable artifact URLs found" in _all_output(result)

    @responses.activate
    def test_tei_mode_multiple_discoveries(self, tmp_path):
        """TEI resolving to multiple product releases downloads from all."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr1 = "a1b2c3d4-0000-0000-0000-000000000001"
        pr2 = "a1b2c3d4-0000-0000-0000-000000000002"
        url1 = "https://cdn.example.com/sbom1.json"
        url2 = "https://cdn.example.com/sbom2.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[
                {"productReleaseUuid": pr1, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]},
                {"productReleaseUuid": pr2, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]},
            ],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr1}/collection/latest",
            json={
                "uuid": pr1,
                "version": 1,
                "artifacts": [
                    {"uuid": "art-uuid-1", "type": "BOM", "name": "A", "formats": [{"url": url1, "checksums": []}]}
                ],
            },
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr2}/collection/latest",
            json={
                "uuid": pr2,
                "version": 1,
                "artifacts": [
                    {"uuid": "art-uuid-2", "type": "BOM", "name": "B", "formats": [{"url": url2, "checksums": []}]}
                ],
            },
        )
        responses.get(url1, body=b"one")
        responses.get(url2, body=b"two")
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert (dest / "sbom1.json").exists()
        assert (dest / "sbom2.json").exists()

    @responses.activate
    def test_tei_mode_filename_collision_deduplicates(self, tmp_path):
        """Duplicate filenames get a numeric suffix to avoid overwriting."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        url1 = "https://cdn1.example.com/sbom.json"
        url2 = "https://cdn2.example.com/sbom.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[{"productReleaseUuid": pr_uuid, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]}],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {"uuid": "art-uuid-1", "type": "BOM", "name": "A", "formats": [{"url": url1, "checksums": []}]},
                    {"uuid": "art-uuid-2", "type": "BOM", "name": "B", "formats": [{"url": url2, "checksums": []}]},
                ],
            },
        )
        responses.get(url1, body=b"first")
        responses.get(url2, body=b"second")
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert (dest / "sbom.json").exists()
        assert (dest / "sbom-1.json").exists()
        assert (dest / "sbom.json").read_bytes() == b"first"
        assert (dest / "sbom-1.json").read_bytes() == b"second"


def _legacy_format(**fields):
    from libtea.models import ArtifactFormat

    return ArtifactFormat.model_validate(fields, context=LEGACY)


def _legacy_artifact(**fields):
    from libtea.models import Artifact

    return Artifact.model_validate({"uuid": "art-uuid-1", "type": "BOM", "formats": [], **fields}, context=LEGACY)


class TestArtifactFilename:
    """Tests for _artifact_filename derivation logic."""

    def test_filename_from_url(self):
        from libtea.cli import _artifact_filename

        fmt = _legacy_format(url="https://cdn.example.com/path/to/sbom.cdx.json")
        art = _legacy_artifact(name="SBOM")
        assert _artifact_filename(fmt, art, 0) == "sbom.cdx.json"

    def test_filename_fallback_to_artifact_name(self):
        from libtea.cli import _artifact_filename

        fmt = _legacy_format(media_type="application/json")
        art = _legacy_artifact(name="my-sbom")
        assert _artifact_filename(fmt, art, 0) == "my-sbom.json"

    def test_filename_fallback_no_name(self):
        from libtea.cli import _artifact_filename

        fmt = _legacy_format(media_type="application/vnd.cyclonedx+json")
        art = _legacy_artifact()
        assert _artifact_filename(fmt, art, 3) == "artifact-3.cdx.json"

    def test_filename_url_without_extension_falls_back(self):
        """URLs ending in generic segments like /download use artifact name instead."""
        from libtea.cli import _artifact_filename

        fmt = _legacy_format(url="https://cdn.example.com/artifacts/uuid/download", media_type="application/json")
        art = _legacy_artifact(name="my-sbom")
        assert _artifact_filename(fmt, art, 0) == "my-sbom.json"

    def test_filename_unknown_media_type(self):
        from libtea.cli import _artifact_filename

        fmt = _legacy_format(media_type="application/octet-stream")
        art = _legacy_artifact(name="blob")
        assert _artifact_filename(fmt, art, 0) == "blob"

    def test_filename_path_traversal_sanitized(self):
        """Malicious artifact names with path traversal are sanitized."""
        from libtea.cli import _artifact_filename

        fmt = _legacy_format(media_type="application/json")
        art = _legacy_artifact(name="../../etc/passwd")
        assert _artifact_filename(fmt, art, 0) == "passwd.json"

    def test_filename_absolute_path_sanitized(self):
        """Absolute path in artifact name is sanitized to basename."""
        from libtea.cli import _artifact_filename

        fmt = _legacy_format(media_type="application/json")
        art = _legacy_artifact(name="/etc/cron.d/malicious")
        assert _artifact_filename(fmt, art, 0) == "malicious.json"

    def test_ext_from_media_type(self):
        from libtea.cli import _ext_from_media_type

        assert _ext_from_media_type("application/json") == ".json"
        assert _ext_from_media_type("application/xml") == ".xml"
        assert _ext_from_media_type("text/xml") == ".xml"
        assert _ext_from_media_type("application/spdx+json") == ".spdx.json"
        assert _ext_from_media_type("application/vnd.cyclonedx+json") == ".cdx.json"
        assert _ext_from_media_type("application/vnd.cyclonedx+xml") == ".cdx.xml"
        assert _ext_from_media_type("application/octet-stream") == ""
        assert _ext_from_media_type(None) == ""

    def test_deduplicate_filename(self):
        from libtea.cli import _deduplicate_filename

        seen: set[str] = set()
        assert _deduplicate_filename("sbom.json", seen) == "sbom.json"
        assert _deduplicate_filename("sbom.json", seen) == "sbom-1.json"
        assert _deduplicate_filename("sbom.json", seen) == "sbom-2.json"
        assert _deduplicate_filename("other.xml", seen) == "other.xml"

    def test_sanitize_filename(self):
        from libtea.cli import _sanitize_filename

        assert _sanitize_filename("normal.json") == "normal.json"
        assert _sanitize_filename("../../etc/passwd") == "passwd"
        assert _sanitize_filename("/etc/shadow") == "shadow"
        assert _sanitize_filename("..") == ""
        assert _sanitize_filename(".") == ""

    def test_sanitize_windows_reserved_names(self):
        from libtea.cli import _sanitize_filename

        assert _sanitize_filename("CON") == "_CON"
        assert _sanitize_filename("NUL.txt") == "_NUL.txt"
        assert _sanitize_filename("com1.json") == "_com1.json"
        assert _sanitize_filename("LPT3") == "_LPT3"
        # Non-reserved stems are not prefixed
        assert _sanitize_filename("CONSOLE.json") == "CONSOLE.json"

    def test_sanitize_windows_invalid_chars(self):
        from libtea.cli import _sanitize_filename

        assert _sanitize_filename("file<name>.json") == "file_name_.json"
        assert _sanitize_filename('a:b|c"d') == "a_b_c_d"
        assert _sanitize_filename("q?mark*star") == "q_mark_star"

    def test_sanitize_backslash(self):
        from libtea.cli import _sanitize_filename

        assert _sanitize_filename("foo\\bar.json") == "foo_bar.json"

    def test_sanitize_control_characters(self):
        from libtea.cli import _sanitize_filename

        assert _sanitize_filename("file\x00name.json") == "filename.json"
        assert _sanitize_filename("\x01\x02\x03test") == "test"
        # Unicode (>=128) should be preserved
        assert _sanitize_filename("rapport\u00e9.json") == "rapport\u00e9.json"

    def test_sanitize_trailing_dots_and_spaces(self):
        from libtea.cli import _sanitize_filename

        assert _sanitize_filename("file.json...") == "file.json"
        assert _sanitize_filename("file   ") == "file"
        assert _sanitize_filename("...") == ""

    def test_deduplicate_compound_extension(self):
        from libtea.cli import _deduplicate_filename

        seen: set[str] = set()
        assert _deduplicate_filename("sbom.cdx.json", seen) == "sbom.cdx.json"
        assert _deduplicate_filename("sbom.cdx.json", seen) == "sbom-1.cdx.json"
        assert _deduplicate_filename("report.spdx.json", seen) == "report.spdx.json"
        assert _deduplicate_filename("report.spdx.json", seen) == "report-1.spdx.json"

    def test_deduplicate_no_extension(self):
        from libtea.cli import _deduplicate_filename

        seen: set[str] = set()
        assert _deduplicate_filename("blob", seen) == "blob"
        assert _deduplicate_filename("blob", seen) == "blob-1"


class TestCLIUXImprovements:
    """Tests for CLI UX improvements (examples, flags, help text)."""

    def test_top_level_help_shows_quick_start(self):
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "Quick start:" in result.output
        assert "TEA_BASE_URL" in result.output
        assert "TEA_TOKEN" in result.output
        assert "Exit codes:" in result.output

    def test_command_help_shows_examples(self):
        for cmd in [
            "discover",
            "download",
            "inspect",
            "get-product",
            "get-release",
            "get-collection",
            "get-product-releases",
            "get-component",
            "get-component-releases",
            "list-collections",
            "get-cle",
            "get-artifact",
            "search-products",
            "search-releases",
            "conformance",
        ]:
            result = runner.invoke(app, [cmd, "--help"])
            assert result.exit_code == 0, f"{cmd} --help exited with {result.exit_code}"
            assert "Examples:" in result.output, f"{cmd} --help missing Examples section"

    @responses.activate
    def test_no_input_flag_skips_download_prompt(self, tmp_path):
        """--no-input suppresses the confirmation prompt like --yes."""
        # Stub discovery to return a connection error deterministically
        responses.get(f"{BASE_URL}/discovery", body=requests.ConnectionError("stubbed"))
        result = runner.invoke(
            app,
            ["download", "urn:tei:purl:example.com:pkg:pypi/test@1.0", "--no-input", "--base-url", BASE_URL],
        )
        # Will fail with connection error, but should NOT prompt
        assert result.exit_code == 1
        assert "Download artifacts into current directory" not in _all_output(result)

    @responses.activate
    def test_dry_run_shows_would_download(self, tmp_path):
        """--dry-run lists artifacts without actually downloading."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        artifact_url = "https://cdn.example.com/sbom.cdx.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[{"productReleaseUuid": pr_uuid, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]}],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "SBOM",
                        "formats": [{"url": artifact_url, "checksums": []}],
                    },
                ],
            },
        )
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--dry-run", "--base-url", BASE_URL])
        assert result.exit_code == 0
        combined = _all_output(result)
        assert "Would download:" in combined
        assert "sbom.cdx.json" in combined
        assert not dest.exists()

    @responses.activate
    def test_tei_uri_dry_run_enters_tei_mode(self, tmp_path):
        """A tei:// source is TEI mode: --dry-run lists artifacts instead of being rejected as URL mode."""
        tei = "tei://example.com/uuid/a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        responses.get(
            f"{BASE_URL}/discovery",
            match=[matchers.query_param_matcher({"tei": tei})],
            json=[{"productReleaseUuid": pr_uuid, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]}],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "SBOM",
                        "formats": [{"url": "https://cdn.example.com/sbom.cdx.json", "checksums": []}],
                    },
                ],
            },
        )
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--dry-run", "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert "Would download:" in _all_output(result)
        assert not dest.exists()

    @responses.activate
    def test_tei_uri_download_reaches_discovery(self, tmp_path):
        """Without --base-url, a tei:// source auto-discovers via its domain's .well-known/tea and downloads."""
        tei = "tei://example.com/uuid/a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        artifact_url = "https://cdn.example.com/sbom.cdx.json"
        responses.get(
            "https://example.com/.well-known/tea",
            json={"schemaVersion": 1, "endpoints": [{"url": "https://api.example.com", "versions": ["0.4.0"]}]},
        )
        responses.get(
            "https://api.example.com/v0.4.0/discovery",
            match=[matchers.query_param_matcher({"tei": f"urn:tei:uuid:example.com:{pr_uuid}"})],  # 0.4.0 form
            json=[{"productReleaseUuid": pr_uuid, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]}],
        )
        responses.get(
            f"https://api.example.com/v0.4.0/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "SBOM",
                        "formats": [{"url": artifact_url, "checksums": []}],
                    },
                ],
            },
        )
        responses.get(artifact_url, body=b'{"bomFormat": "CycloneDX"}')
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest)])
        assert result.exit_code == 0, _all_output(result)
        assert (dest / "sbom.cdx.json").exists()

    def test_dry_run_rejected_in_url_mode(self):
        """--dry-run is only valid in TEI mode."""
        result = runner.invoke(
            app,
            ["download", "https://example.com/sbom.json", "out.json", "--dry-run", "--base-url", BASE_URL],
        )
        assert result.exit_code == 2
        assert "--dry-run is only supported in TEI mode" in _all_output(result)

    @responses.activate
    def test_quiet_suppresses_download_progress(self, tmp_path):
        """--quiet suppresses 'Downloaded ...' messages but still succeeds."""
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        pr_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        artifact_url = "https://cdn.example.com/sbom.json"
        responses.get(
            f"{BASE_URL}/discovery",
            json=[{"productReleaseUuid": pr_uuid, "servers": [{"rootUrl": BASE_URL, "versions": ["1.0.0"]}]}],
        )
        responses.get(
            f"{BASE_URL}/productRelease/{pr_uuid}/collection/latest",
            json={
                "uuid": pr_uuid,
                "version": 1,
                "artifacts": [
                    {
                        "uuid": "art-uuid-1",
                        "type": "BOM",
                        "name": "SBOM",
                        "formats": [{"url": artifact_url, "checksums": []}],
                    },
                ],
            },
        )
        responses.get(artifact_url, body=b"content")
        dest = tmp_path / "output"
        result = runner.invoke(app, ["download", tei, str(dest), "--quiet", "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert "Downloaded" not in _all_output(result)

    @responses.activate
    def test_no_color_flag(self, tmp_path):
        """--no-color writes output without ANSI escape codes to file."""
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        # Write Rich output to file with --no-color to verify ANSI stripping
        out_file = tmp_path / "no_color.txt"
        result = runner.invoke(
            app, ["get-product", uuid, "--base-url", BASE_URL, "--no-color", "--output", str(out_file)]
        )
        assert result.exit_code == 0
        content = out_file.read_text()
        assert "Test Product" in content
        assert "\x1b[" not in content

    @responses.activate
    def test_output_flag_writes_to_file(self, tmp_path):
        """--output writes JSON to a file."""
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        out_file = tmp_path / "result.json"
        result = runner.invoke(app, ["--json", "get-product", uuid, "--base-url", BASE_URL, "--output", str(out_file)])
        assert result.exit_code == 0
        data = json.loads(out_file.read_text())
        assert data["name"] == "Test Product"

    @responses.activate
    def test_output_flag_writes_rich_to_file(self, tmp_path):
        """--output without --json writes Rich output to file."""
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(
            f"{BASE_URL}/product/{uuid}",
            json={"uuid": uuid, "name": "Test Product", "identifiers": []},
        )
        out_file = tmp_path / "result.txt"
        result = runner.invoke(app, ["get-product", uuid, "--base-url", BASE_URL, "--output", str(out_file)])
        assert result.exit_code == 0
        content = out_file.read_text()
        assert "Test Product" in content
        assert "\x1b[" not in content

    def test_tei_option_absent_on_positional_tei_commands(self):
        """Commands with positional TEI should NOT show --tei in help."""
        for cmd in ["discover", "inspect"]:
            result = runner.invoke(app, [cmd, "--help"])
            assert result.exit_code == 0
            plain = _strip_ansi(result.output)
            assert "--tei" not in plain, f"{cmd} should not have --tei option"

    def test_tei_option_present_on_non_positional_commands(self):
        """Commands without positional TEI should show --tei in help."""
        for cmd in ["get-product", "get-release", "get-collection", "get-artifact", "download"]:
            result = runner.invoke(app, [cmd, "--help"])
            assert result.exit_code == 0
            plain = _strip_ansi(result.output)
            assert "--tei" in plain, f"{cmd} should have --tei option"

    def test_download_rejects_output_flag(self, tmp_path):
        """--output is rejected for download command."""
        dest = tmp_path / "sbom.json"
        result = runner.invoke(
            app,
            [
                "download",
                "https://cdn.example.com/f",
                str(dest),
                "--output",
                str(tmp_path / "out.json"),
                "--base-url",
                BASE_URL,
            ],
        )
        assert result.exit_code == 2
        assert "--output is not supported" in _all_output(result)

    def test_tei_mode_rejects_file_as_destination(self, tmp_path):
        """TEI mode rejects a file as DESTINATION (must be a directory)."""
        existing_file = tmp_path / "existing.txt"
        existing_file.write_text("x")
        tei = "urn:tei:purl:example.com:pkg:pypi/test@1.0"
        result = runner.invoke(app, ["download", tei, str(existing_file), "--base-url", BASE_URL])
        assert result.exit_code == 2
        assert "must be a directory" in _all_output(result)

    def test_url_mode_rejects_directory_as_destination(self, tmp_path):
        """URL mode rejects a directory as DESTINATION (must be a file)."""
        result = runner.invoke(
            app, ["download", "https://cdn.example.com/sbom.json", str(tmp_path), "--base-url", BASE_URL]
        )
        assert result.exit_code == 2
        assert "must be a file path" in _all_output(result)

    @responses.activate
    def test_quiet_suppresses_url_mode_download_message(self, tmp_path):
        """--quiet suppresses 'Downloaded to ...' in URL mode."""
        url = f"{BASE_URL}/artifacts/abc/download"
        responses.get(url, body=b"content")
        dest = tmp_path / "out.json"
        result = runner.invoke(app, ["download", url, str(dest), "--quiet", "--base-url", BASE_URL])
        assert result.exit_code == 0
        assert "Downloaded to" not in _all_output(result)
        assert dest.read_bytes() == b"content"
