import pytest
import requests
import responses

from libtea._http import probe_endpoint
from libtea.client import TeaClient
from libtea.exceptions import TeaConnectionError, TeaDiscoveryError, TeaServerError, TeaValidationError
from libtea.models import (
    CLE,
    Artifact,
    Checksum,
    ChecksumAlgorithm,
    Collection,
    Component,
    ComponentReleaseWithCollection,
    PaginatedComponentReleaseResponse,
    PaginatedComponentResponse,
    PaginatedProductReleaseResponse,
    PaginatedProductResponse,
    Product,
    ProductRelease,
    Release,
)
from tests.spec_data import LEGACY


class TestSearchProducts:
    @responses.activate
    def test_search_products_by_purl(self, client, base_url):
        responses.get(
            f"{base_url}/products",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 1,
                "results": [
                    {
                        "uuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                        "name": "Test Product",
                        "identifiers": [{"idType": "PURL", "idValue": "pkg:pypi/foo"}],
                    },
                ],
            },
        )
        resp = client.search_products("PURL", "pkg:pypi/foo")
        assert isinstance(resp, PaginatedProductResponse)
        assert resp.total_results == 1
        assert resp.results[0].name == "Test Product"
        request = responses.calls[0].request
        assert "idType=PURL" in str(request.url)
        assert "idValue=pkg" in str(request.url)

    @responses.activate
    def test_search_products_pagination(self, client, base_url):
        responses.get(
            f"{base_url}/products",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 10,
                "pageSize": 25,
                "totalResults": 50,
                "results": [],
            },
        )
        resp = client.search_products("CPE", "cpe:2.3:a:vendor:product", page_token="10", page_size=25)
        request = responses.calls[0].request
        assert "pageOffset=10" in str(request.url)
        assert "pageSize=25" in str(request.url)
        assert resp.page_start_index == 10

    @responses.activate
    def test_search_products_empty(self, client, base_url):
        responses.get(
            f"{base_url}/products",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 0,
                "results": [],
            },
        )
        resp = client.search_products("PURL", "pkg:pypi/nonexistent")
        assert resp.total_results == 0
        assert resp.results == ()


class TestListProducts:
    @responses.activate
    def test_list_products_no_filters(self, client, base_url):
        responses.get(
            f"{base_url}/products",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 2,
                "results": [
                    {
                        "uuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                        "name": "Product A",
                        "identifiers": [],
                    },
                    {
                        "uuid": "b2c3d4e5-f6a7-8901-bcde-f12345678901",
                        "name": "Product B",
                        "identifiers": [],
                    },
                ],
            },
        )
        resp = client.list_products()
        assert isinstance(resp, PaginatedProductResponse)
        assert resp.total_results == 2
        assert len(resp.results) == 2
        request = responses.calls[0].request
        assert "idType" not in str(request.url)
        assert "idValue" not in str(request.url)

    @responses.activate
    def test_list_products_with_pagination(self, client, base_url):
        responses.get(
            f"{base_url}/products",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 10,
                "pageSize": 25,
                "totalResults": 50,
                "results": [],
            },
        )
        resp = client.list_products(page_token="10", page_size=25)
        request = responses.calls[0].request
        assert "pageOffset=10" in str(request.url)
        assert "pageSize=25" in str(request.url)
        assert resp.page_start_index == 10

    def test_list_products_rejects_invalid_page_size(self, client):
        with pytest.raises(TeaValidationError):
            client.list_products(page_size=0)

    def test_list_products_rejects_negative_offset(self, client):
        with pytest.raises(TeaValidationError):
            client.list_products(page_token="-1")


class TestSearchProductReleases:
    @responses.activate
    def test_search_product_releases_by_purl(self, client, base_url):
        responses.get(
            f"{base_url}/productReleases",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 1,
                "results": [
                    {
                        "uuid": "b2c3d4e5-f6a7-8901-bcde-f12345678901",
                        "version": "1.0.0",
                        "createdDate": "2024-01-01T00:00:00Z",
                        "components": [{"uuid": "c3d4e5f6-a7b8-9012-cdef-123456789012"}],
                    }
                ],
            },
        )
        resp = client.search_product_releases("PURL", "pkg:pypi/foo@1.0.0")
        assert isinstance(resp, PaginatedProductReleaseResponse)
        assert resp.total_results == 1
        assert resp.results[0].version == "1.0.0"
        request = responses.calls[0].request
        assert "idType=PURL" in str(request.url)


class TestListProductReleases:
    @responses.activate
    def test_list_product_releases_no_filters(self, client, base_url):
        responses.get(
            f"{base_url}/productReleases",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 1,
                "results": [
                    {
                        "uuid": "b2c3d4e5-f6a7-8901-bcde-f12345678901",
                        "version": "1.0.0",
                        "createdDate": "2024-01-01T00:00:00Z",
                        "components": [{"uuid": "c3d4e5f6-a7b8-9012-cdef-123456789012"}],
                    }
                ],
            },
        )
        resp = client.list_product_releases()
        assert isinstance(resp, PaginatedProductReleaseResponse)
        assert resp.total_results == 1
        request = responses.calls[0].request
        assert "idType" not in str(request.url)
        assert "idValue" not in str(request.url)

    @responses.activate
    def test_list_product_releases_with_pagination(self, client, base_url):
        responses.get(
            f"{base_url}/productReleases",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 5,
                "pageSize": 50,
                "totalResults": 100,
                "results": [],
            },
        )
        client.list_product_releases(page_token="5", page_size=50)
        request = responses.calls[0].request
        assert "pageOffset=5" in str(request.url)
        assert "pageSize=50" in str(request.url)

    def test_list_product_releases_invalid_page_size(self, client):
        with pytest.raises(TeaValidationError):
            client.list_product_releases(page_size=0)

    def test_list_product_releases_invalid_page_offset(self, client):
        with pytest.raises(TeaValidationError):
            client.list_product_releases(page_token="-1")


class TestSearchComponents:
    @responses.activate
    def test_search_components_by_purl(self, client, base_url):
        responses.get(
            f"{base_url}/components",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 1,
                "results": [
                    {
                        "uuid": "c3d4e5f6-a7b8-9012-cdef-123456789012",
                        "name": "Test Component",
                        "identifiers": [{"idType": "PURL", "idValue": "pkg:pypi/foo"}],
                    },
                ],
            },
        )
        resp = client.search_components("PURL", "pkg:pypi/foo")
        assert isinstance(resp, PaginatedComponentResponse)
        assert resp.total_results == 1
        assert resp.results[0].name == "Test Component"
        request = responses.calls[0].request
        assert "idType=PURL" in str(request.url)
        assert "idValue=pkg" in str(request.url)

    @responses.activate
    def test_search_components_pagination(self, client, base_url):
        responses.get(
            f"{base_url}/components",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 10,
                "pageSize": 25,
                "totalResults": 50,
                "results": [],
            },
        )
        resp = client.search_components("CPE", "cpe:2.3:a:vendor:product", page_token="10", page_size=25)
        request = responses.calls[0].request
        assert "pageOffset=10" in str(request.url)
        assert "pageSize=25" in str(request.url)
        assert resp.page_start_index == 10

    @responses.activate
    def test_search_components_empty(self, client, base_url):
        responses.get(
            f"{base_url}/components",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 0,
                "results": [],
            },
        )
        resp = client.search_components("PURL", "pkg:pypi/nonexistent")
        assert resp.total_results == 0
        assert resp.results == ()


class TestListComponents:
    @responses.activate
    def test_list_components_no_filters(self, client, base_url):
        responses.get(
            f"{base_url}/components",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 2,
                "results": [
                    {
                        "uuid": "c3d4e5f6-a7b8-9012-cdef-123456789012",
                        "name": "Component A",
                        "identifiers": [],
                    },
                    {
                        "uuid": "d4e5f6a7-b8c9-0123-defa-234567890123",
                        "name": "Component B",
                        "identifiers": [],
                    },
                ],
            },
        )
        resp = client.list_components()
        assert isinstance(resp, PaginatedComponentResponse)
        assert resp.total_results == 2
        assert len(resp.results) == 2
        request = responses.calls[0].request
        assert "idType" not in str(request.url)
        assert "idValue" not in str(request.url)

    @responses.activate
    def test_list_components_with_pagination(self, client, base_url):
        responses.get(
            f"{base_url}/components",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 10,
                "pageSize": 25,
                "totalResults": 50,
                "results": [],
            },
        )
        resp = client.list_components(page_token="10", page_size=25)
        request = responses.calls[0].request
        assert "pageOffset=10" in str(request.url)
        assert "pageSize=25" in str(request.url)
        assert resp.page_start_index == 10

    def test_list_components_rejects_invalid_page_size(self, client):
        with pytest.raises(TeaValidationError):
            client.list_components(page_size=0)

    def test_list_components_rejects_negative_offset(self, client):
        with pytest.raises(TeaValidationError):
            client.list_components(page_token="-1")


class TestSearchComponentReleases:
    @responses.activate
    def test_search_component_releases_by_purl(self, client, base_url):
        responses.get(
            f"{base_url}/componentReleases",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 1,
                "results": [
                    {
                        "uuid": "d4e5f6a7-b8c9-0123-defa-234567890123",
                        "version": "1.0.0",
                        "createdDate": "2024-01-01T00:00:00Z",
                    }
                ],
            },
        )
        resp = client.search_component_releases("PURL", "pkg:pypi/foo@1.0.0")
        assert isinstance(resp, PaginatedComponentReleaseResponse)
        assert resp.total_results == 1
        assert resp.results[0].version == "1.0.0"
        request = responses.calls[0].request
        assert "idType=PURL" in str(request.url)

    @responses.activate
    def test_search_component_releases_empty(self, client, base_url):
        responses.get(
            f"{base_url}/componentReleases",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 0,
                "results": [],
            },
        )
        resp = client.search_component_releases("PURL", "pkg:pypi/nonexistent")
        assert resp.total_results == 0
        assert resp.results == ()


class TestListComponentReleases:
    @responses.activate
    def test_list_component_releases_no_filters(self, client, base_url):
        responses.get(
            f"{base_url}/componentReleases",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 1,
                "results": [
                    {
                        "uuid": "d4e5f6a7-b8c9-0123-defa-234567890123",
                        "version": "1.0.0",
                        "createdDate": "2024-01-01T00:00:00Z",
                    }
                ],
            },
        )
        resp = client.list_component_releases()
        assert isinstance(resp, PaginatedComponentReleaseResponse)
        assert resp.total_results == 1
        request = responses.calls[0].request
        assert "idType" not in str(request.url)
        assert "idValue" not in str(request.url)

    def test_list_component_releases_invalid_page_size(self, client):
        with pytest.raises(TeaValidationError):
            client.list_component_releases(page_size=0)

    def test_list_component_releases_invalid_offset(self, client):
        with pytest.raises(TeaValidationError):
            client.list_component_releases(page_token="-1")


class TestProduct:
    @responses.activate
    def test_get_product(self, client, base_url):
        responses.get(
            f"{base_url}/product/a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            json={
                "uuid": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "name": "Test Product",
                "identifiers": [{"idType": "PURL", "idValue": "pkg:npm/test"}],
            },
        )
        product = client.get_product("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
        assert isinstance(product, Product)
        assert product.name == "Test Product"

    @responses.activate
    def test_get_product_releases(self, client, base_url):
        responses.get(
            f"{base_url}/product/a1b2c3d4-e5f6-7890-abcd-ef1234567890/releases",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 0,
                "pageSize": 100,
                "totalResults": 1,
                "results": [
                    {
                        "uuid": "b2c3d4e5-f6a7-8901-bcde-f12345678901",
                        "version": "1.0.0",
                        "createdDate": "2024-01-01T00:00:00Z",
                        "components": [{"uuid": "c3d4e5f6-a7b8-9012-cdef-123456789012"}],
                    }
                ],
            },
        )
        resp = client.get_product_releases("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
        assert isinstance(resp, PaginatedProductReleaseResponse)
        assert resp.total_results == 1


class TestProductRelease:
    @responses.activate
    def test_get_product_release(self, client, base_url):
        responses.get(
            f"{base_url}/productRelease/b2c3d4e5-f6a7-8901-bcde-f12345678901",
            json={
                "uuid": "b2c3d4e5-f6a7-8901-bcde-f12345678901",
                "version": "1.0.0",
                "createdDate": "2024-01-01T00:00:00Z",
                "components": [{"uuid": "c3d4e5f6-a7b8-9012-cdef-123456789012"}],
            },
        )
        release = client.get_product_release("b2c3d4e5-f6a7-8901-bcde-f12345678901")
        assert isinstance(release, ProductRelease)
        assert release.version == "1.0.0"

    @responses.activate
    def test_get_product_release_collection_latest(self, client, base_url):
        responses.get(
            f"{base_url}/productRelease/b2c3d4e5-f6a7-8901-bcde-f12345678901/collection/latest",
            json={
                "uuid": "b2c3d4e5-f6a7-8901-bcde-f12345678901",
                "version": 1,
                "artifacts": [],
            },
        )
        collection = client.get_product_release_collection_latest("b2c3d4e5-f6a7-8901-bcde-f12345678901")
        assert isinstance(collection, Collection)


class TestComponent:
    @responses.activate
    def test_get_component(self, client, base_url):
        responses.get(
            f"{base_url}/component/c3d4e5f6-a7b8-9012-cdef-123456789012",
            json={
                "uuid": "c3d4e5f6-a7b8-9012-cdef-123456789012",
                "name": "Test Component",
                "identifiers": [],
            },
        )
        component = client.get_component("c3d4e5f6-a7b8-9012-cdef-123456789012")
        assert isinstance(component, Component)
        assert component.name == "Test Component"

    @responses.activate
    def test_get_component_releases(self, client, base_url):
        responses.get(
            f"{base_url}/component/c3d4e5f6-a7b8-9012-cdef-123456789012/releases",
            json=[
                {
                    "uuid": "d4e5f6a7-b8c9-0123-defa-234567890123",
                    "version": "1.0.0",
                    "createdDate": "2024-01-01T00:00:00Z",
                },
            ],
        )
        releases = client.get_component_releases("c3d4e5f6-a7b8-9012-cdef-123456789012")
        assert len(releases) == 1
        assert isinstance(releases[0], Release)


class TestComponentRelease:
    @responses.activate
    def test_get_component_release(self, client, base_url):
        responses.get(
            f"{base_url}/componentRelease/d4e5f6a7-b8c9-0123-defa-234567890123",
            json={
                "release": {
                    "uuid": "d4e5f6a7-b8c9-0123-defa-234567890123",
                    "version": "1.0.0",
                    "createdDate": "2024-01-01T00:00:00Z",
                },
                "latestCollection": {"uuid": "d4e5f6a7-b8c9-0123-defa-234567890123", "version": 1, "artifacts": []},
            },
        )
        result = client.get_component_release("d4e5f6a7-b8c9-0123-defa-234567890123")
        assert isinstance(result, ComponentReleaseWithCollection)
        assert result.release.version == "1.0.0"
        assert result.latest_collection is not None

    @responses.activate
    def test_get_component_release_missing_collection_raises(self, client, base_url):
        """Per TEA spec, latestCollection is required — missing it should raise."""
        responses.get(
            f"{base_url}/componentRelease/d4e5f6a7-b8c9-0123-defa-234567890124",
            json={
                "release": {
                    "uuid": "d4e5f6a7-b8c9-0123-defa-234567890124",
                    "version": "2.0.0",
                    "createdDate": "2024-01-01T00:00:00Z",
                },
            },
        )
        with pytest.raises(TeaValidationError, match="Invalid ComponentReleaseWithCollection"):
            client.get_component_release("d4e5f6a7-b8c9-0123-defa-234567890124")

    @responses.activate
    def test_get_component_release_collection_latest(self, client, base_url):
        responses.get(
            f"{base_url}/componentRelease/d4e5f6a7-b8c9-0123-defa-234567890123/collection/latest",
            json={"uuid": "d4e5f6a7-b8c9-0123-defa-234567890123", "version": 2, "artifacts": []},
        )
        collection = client.get_component_release_collection_latest("d4e5f6a7-b8c9-0123-defa-234567890123")
        assert isinstance(collection, Collection)
        assert collection.version == 2

    @responses.activate
    def test_get_component_release_collections(self, client, base_url):
        responses.get(
            f"{base_url}/componentRelease/d4e5f6a7-b8c9-0123-defa-234567890123/collections",
            json=[
                {"uuid": "d4e5f6a7-b8c9-0123-defa-234567890123", "version": 1, "artifacts": []},
                {"uuid": "d4e5f6a7-b8c9-0123-defa-234567890123", "version": 2, "artifacts": []},
            ],
        )
        collections = client.get_component_release_collections("d4e5f6a7-b8c9-0123-defa-234567890123")
        assert len(collections) == 2

    @responses.activate
    def test_get_component_release_collection_by_version(self, client, base_url):
        responses.get(
            f"{base_url}/componentRelease/d4e5f6a7-b8c9-0123-defa-234567890123/collection/3",
            json={"uuid": "d4e5f6a7-b8c9-0123-defa-234567890123", "version": 3, "artifacts": []},
        )
        collection = client.get_component_release_collection("d4e5f6a7-b8c9-0123-defa-234567890123", 3)
        assert collection.version == 3


class TestArtifact:
    @responses.activate
    def test_get_artifact(self, client, base_url):
        # TEA 0.4.0 has no /latest suffix: artifact metadata lives at /artifact/{uuid}
        responses.get(
            f"{base_url}/artifact/e5f6a7b8-c9d0-1234-efab-345678901234",
            json={
                "uuid": "e5f6a7b8-c9d0-1234-efab-345678901234",
                "name": "SBOM",
                "type": "BOM",
                "formats": [
                    {
                        "mediaType": "application/json",
                        "url": "https://example.com/sbom.json",
                        "checksums": [],
                    }
                ],
            },
        )
        artifact = client.get_artifact("e5f6a7b8-c9d0-1234-efab-345678901234")
        assert isinstance(artifact, Artifact)
        assert artifact.name == "SBOM"

    @responses.activate
    def test_get_artifact_version_requires_tea_1x(self, client):
        with pytest.raises(TeaValidationError, match="TEA 1.x"):
            client.get_artifact_version("e5f6a7b8-c9d0-1234-efab-345678901234", 2)
        assert len(responses.calls) == 0

    def test_get_artifact_version_rejects_zero(self, client):
        with pytest.raises(TeaValidationError, match="Artifact version must be >= 1"):
            client.get_artifact_version("e5f6a7b8-c9d0-1234-efab-345678901234", 0)

    def test_get_artifact_version_rejects_negative(self, client):
        with pytest.raises(TeaValidationError, match="Artifact version must be >= 1"):
            client.get_artifact_version("e5f6a7b8-c9d0-1234-efab-345678901234", -1)


class TestSpecV040Fields:
    """Tests for fields added in TEA spec v0.4.0."""

    _ART_UUID = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
    _DIST_UUID = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
    _DIST_UUID2 = "e5e0a65b-bcdf-22ff-bd80-2b63a25e55c2"

    def test_artifact_distribution_ids(self):
        art = Artifact.model_validate(
            {
                "uuid": self._ART_UUID,
                "type": "BOM",
                "distributionIds": [self._DIST_UUID, self._DIST_UUID2],
                "formats": [],
            },
            context=LEGACY,
        )
        assert art.distribution_ids == (self._DIST_UUID, self._DIST_UUID2)

    def test_artifact_distribution_ids_absent(self):
        art = Artifact.model_validate({"uuid": self._ART_UUID, "type": "BOM", "formats": []}, context=LEGACY)
        assert art.distribution_ids is None

    def test_release_distribution_id(self):
        from libtea.models import ReleaseDistribution

        dist = ReleaseDistribution.model_validate({"distributionId": self._DIST_UUID, "description": "core binary"})
        assert dist.distribution_id == self._DIST_UUID

    def test_artifact_distribution_ids_empty_array(self):
        """Empty distributionIds array should parse to empty tuple, not None."""
        art = Artifact.model_validate(
            {"uuid": self._ART_UUID, "type": "BOM", "distributionIds": [], "formats": []}, context=LEGACY
        )
        assert art.distribution_ids == ()


class TestDiscovery:
    @responses.activate
    def test_discover(self, client, base_url):
        tei = "urn:tei:uuid:example.com:d4d9f54a-abcf-11ee-ac79-1a52914d44b"
        responses.get(
            f"{base_url}/discovery",
            json=[
                {
                    "productReleaseUuid": "d4d9f54a-abcf-11ee-ac79-1a52914d44b",
                    "servers": [{"rootUrl": "https://api.example.com", "versions": ["1.0.0"]}],
                }
            ],
        )
        results = client.discover(tei)
        assert len(results) == 1
        assert results[0].product_release_uuid == "d4d9f54a-abcf-11ee-ac79-1a52914d44b"
        # Verify TEI is NOT double-encoded (requests auto-encodes params)
        request = responses.calls[0].request
        assert "tei=" in str(request.url)

    @responses.activate
    def test_discover_empty_result(self, client, base_url):
        responses.get(f"{base_url}/discovery", json=[])
        results = client.discover("urn:tei:uuid:example.com:d4d9f54a")
        assert results == []


class TestFromWellKnown:
    @responses.activate
    def test_from_well_known_creates_client(self):
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "https://api.example.com", "versions": ["0.4.0"]}],
            },
        )
        responses.head("https://api.example.com/v0.4.0", status=200)
        client = TeaClient.from_well_known("example.com")
        assert client is not None
        client.close()

    @responses.activate
    def test_from_well_known_no_compatible_version_raises(self):
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "https://api.example.com", "versions": ["99.0.0"]}],
            },
        )
        with pytest.raises(TeaDiscoveryError, match="No compatible endpoint"):
            TeaClient.from_well_known("example.com")

    @responses.activate
    def test_from_well_known_with_scheme_and_port(self):
        responses.get(
            "http://example.com:9080/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "http://api.example.com", "versions": ["0.4.0"]}],
            },
        )
        responses.head("http://api.example.com/v0.4.0", status=200)
        import warnings

        from libtea.exceptions import TeaInsecureTransportWarning

        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            client = TeaClient.from_well_known("example.com", scheme="http", port=9080)
        assert client is not None
        insecure_warnings = [x for x in w if issubclass(x.category, TeaInsecureTransportWarning)]
        assert len(insecure_warnings) >= 1
        client.close()

    @responses.activate
    def test_from_well_known_passes_token(self, base_url):
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "https://api.example.com", "versions": ["0.4.0"]}],
            },
        )
        responses.head("https://api.example.com/v0.4.0", status=200)
        responses.get(
            "https://api.example.com/v0.4.0/product/f6a7b8c9-d0e1-2345-fabc-456789012345",
            json={"uuid": "f6a7b8c9-d0e1-2345-fabc-456789012345", "name": "P", "identifiers": []},
        )
        client = TeaClient.from_well_known("example.com", token="secret")
        client.get_product("f6a7b8c9-d0e1-2345-fabc-456789012345")
        assert responses.calls[2].request.headers["authorization"] == "Bearer secret"
        client.close()


class TestProbeEndpoint:
    @responses.activate
    def test_probe_success(self):
        responses.head("https://api.example.com/v0.4.0", status=200)
        probe_endpoint("https://api.example.com/v0.4.0")  # should not raise

    @responses.activate
    def test_probe_404_triggers_failover(self):
        """404 means wrong path/version — probe should fail to trigger failover."""
        responses.head("https://api.example.com/v0.4.0", status=404)
        responses.head("https://api.example.com/v0.4.0/discovery", status=404)
        with pytest.raises(TeaConnectionError, match="HTTP 404"):
            probe_endpoint("https://api.example.com/v0.4.0")

    @responses.activate
    def test_probe_410_triggers_failover(self):
        """410 Gone means endpoint removed — probe should fail to trigger failover."""
        responses.head("https://api.example.com/v0.4.0", status=410)
        responses.head("https://api.example.com/v0.4.0/discovery", status=410)
        with pytest.raises(TeaConnectionError, match="HTTP 410"):
            probe_endpoint("https://api.example.com/v0.4.0")

    @pytest.mark.parametrize("status", [200, 400, 401, 405, 422])
    @responses.activate
    def test_probe_404_of_the_bare_base_is_ok(self, status):
        """TEA defines no resource there, so a server may route only the resources below it."""
        responses.head("https://api.example.com/v0.4.0", status=404)
        responses.head("https://api.example.com/v0.4.0/discovery", status=status)
        probe_endpoint("https://api.example.com/v0.4.0")  # should not raise

    @responses.activate
    def test_probe_401_is_ok(self):
        """401 means auth required but server is reachable — probe should succeed."""
        responses.head("https://api.example.com/v0.4.0", status=401)
        probe_endpoint("https://api.example.com/v0.4.0")  # should not raise

    @responses.activate
    def test_probe_405_is_ok(self):
        """405 means HEAD not allowed but server is reachable — probe should succeed."""
        responses.head("https://api.example.com/v0.4.0", status=405)
        probe_endpoint("https://api.example.com/v0.4.0")  # should not raise

    @responses.activate
    def test_probe_trailing_slash_redirect_is_ok(self):
        """Trailing-slash redirect (e.g. Django APPEND_SLASH) should not fail the probe."""
        responses.head("https://api.example.com/v0.4.0", status=301, headers={"Location": "/v0.4.0/"})
        probe_endpoint("https://api.example.com/v0.4.0")  # should not raise

    @responses.activate
    def test_probe_trailing_slash_redirect_absolute_url(self):
        """Trailing-slash redirect with absolute Location header."""
        responses.head(
            "https://api.example.com/v0.4.0",
            status=301,
            headers={"Location": "https://api.example.com/v0.4.0/"},
        )
        probe_endpoint("https://api.example.com/v0.4.0")  # should not raise

    @responses.activate
    def test_probe_cross_path_redirect_raises_connection_error(self):
        """Redirect to a different path should fail."""
        responses.head("https://api.example.com/v0.4.0", status=302, headers={"Location": "/elsewhere"})
        with pytest.raises(TeaConnectionError, match="redirect"):
            probe_endpoint("https://api.example.com/v0.4.0")

    @responses.activate
    def test_probe_cross_origin_redirect_raises_connection_error(self):
        """Redirect to a different host should fail."""
        responses.head(
            "https://api.example.com/v0.4.0",
            status=301,
            headers={"Location": "https://evil.example.com/v0.4.0/"},
        )
        with pytest.raises(TeaConnectionError, match="redirect"):
            probe_endpoint("https://api.example.com/v0.4.0")

    @responses.activate
    def test_probe_500_raises_server_error(self):
        responses.head("https://api.example.com/v0.4.0", status=500)
        with pytest.raises(TeaServerError):
            probe_endpoint("https://api.example.com/v0.4.0")

    @responses.activate
    def test_probe_connection_error_raises(self):
        responses.head("https://api.example.com/v0.4.0", body=requests.ConnectionError("refused"))
        with pytest.raises(TeaConnectionError):
            probe_endpoint("https://api.example.com/v0.4.0")

    @responses.activate
    def test_probe_timeout_raises(self):
        responses.head("https://api.example.com/v0.4.0", body=requests.Timeout("timed out"))
        with pytest.raises(TeaConnectionError):
            probe_endpoint("https://api.example.com/v0.4.0")

    @responses.activate
    def test_probe_request_exception_raises(self):
        """Generic RequestException (not ConnectionError/Timeout) also raises TeaConnectionError."""
        responses.head("https://api.example.com/v0.4.0", body=requests.exceptions.TooManyRedirects("too many"))
        with pytest.raises(TeaConnectionError):
            probe_endpoint("https://api.example.com/v0.4.0")


class TestVersionNegotiation:
    """Version negotiation in from_well_known."""

    @responses.activate
    def test_from_well_known_negotiates_to_lower_version(self):
        """Server advertises 0.2.0-beta.2, client requests 0.4.0 — should succeed."""
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "https://api.example.com", "versions": ["0.2.0-beta.2"]}],
            },
        )
        responses.head("https://api.example.com/v0.2.0-beta.2", status=200)
        client = TeaClient.from_well_known("example.com")
        assert client is not None
        client.close()
        # Verify the URL uses the negotiated version, not the client version
        assert responses.calls[1].request.url == "https://api.example.com/v0.2.0-beta.2"

    @responses.activate
    def test_from_well_known_uses_negotiated_version_in_url(self):
        """After negotiation, API calls use the negotiated version path."""
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [{"url": "https://api.example.com", "versions": ["0.2.0-beta.2"]}],
            },
        )
        responses.head("https://api.example.com/v0.2.0-beta.2", status=200)
        responses.get(
            "https://api.example.com/v0.2.0-beta.2/product/f6a7b8c9-d0e1-2345-fabc-456789012345",
            json={"uuid": "f6a7b8c9-d0e1-2345-fabc-456789012345", "name": "P", "identifiers": []},
        )
        client = TeaClient.from_well_known("example.com")
        product = client.get_product("f6a7b8c9-d0e1-2345-fabc-456789012345")
        assert product.name == "P"
        assert "/v0.2.0-beta.2/" in responses.calls[2].request.url
        client.close()

    @responses.activate
    def test_from_well_known_prefers_exact_match(self):
        """When both exact and compatible versions exist, exact match wins."""
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [
                    {"url": "https://api.example.com", "versions": ["0.2.0-beta.2", "0.4.0"]},
                ],
            },
        )
        responses.head("https://api.example.com/v0.4.0", status=200)
        client = TeaClient.from_well_known("example.com")
        assert client is not None
        # Should use exact match version
        assert responses.calls[1].request.url == "https://api.example.com/v0.4.0"
        client.close()

    @responses.activate
    def test_unreachable_exact_fails_over_to_compatible(self):
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [
                    {"url": "https://a.example.com", "versions": ["1.0.0"]},
                    {"url": "https://b.example.com", "versions": ["0.3.0"]},
                ],
            },
        )
        responses.head("https://a.example.com/v1.0.0", body=requests.ConnectionError("down"))
        responses.head("https://b.example.com/v0.3.0", status=200)
        with pytest.warns(UserWarning, match="negotiated to server version 0.3.0"):
            client = TeaClient.from_well_known("example.com")
        assert client.spec_version == "0.3.0"
        client.close()

    @pytest.mark.parametrize("token", [None, "secret"])
    @responses.activate
    def test_http_endpoint_from_https_discovery_rejected(self, token):
        """TEA 1.0.0: an http base learned from discovery is rejected; the https endpoint is used instead."""
        responses.get(
            "https://example.com/.well-known/tea",
            json={
                "schemaVersion": 1,
                "endpoints": [
                    {"url": "http://a.example.com", "versions": ["1.0.0"], "priority": 1},
                    {"url": "https://b.example.com", "versions": ["1.0.0"], "priority": 0.5},
                ],
            },
        )
        responses.head("https://b.example.com/v1.0.0", status=200)
        with TeaClient.from_well_known("example.com", token=token) as client:
            assert client._http._base_url == "https://b.example.com/v1.0.0"
        assert all(not c.request.url.startswith("http://") for c in responses.calls)


class TestEndpointFailover:
    """Multi-endpoint failover in from_well_known."""

    WELL_KNOWN_DOC = {
        "schemaVersion": 1,
        "endpoints": [
            {"url": "https://primary.example.com", "versions": ["0.4.0"], "priority": 1.0},
            {"url": "https://fallback.example.com", "versions": ["0.4.0"], "priority": 0.5},
        ],
    }

    @responses.activate
    def test_failover_to_second_on_connection_error(self):
        responses.get("https://example.com/.well-known/tea", json=self.WELL_KNOWN_DOC)
        responses.head(
            "https://primary.example.com/v0.4.0",
            body=requests.ConnectionError("refused"),
        )
        responses.head("https://fallback.example.com/v0.4.0", status=200)

        client = TeaClient.from_well_known("example.com")
        assert client is not None
        client.close()

    @responses.activate
    def test_failover_to_second_on_500(self):
        responses.get("https://example.com/.well-known/tea", json=self.WELL_KNOWN_DOC)
        responses.head("https://primary.example.com/v0.4.0", status=500)
        responses.head("https://fallback.example.com/v0.4.0", status=200)

        client = TeaClient.from_well_known("example.com")
        assert client is not None
        client.close()

    @responses.activate
    def test_all_endpoints_fail_raises_discovery_error(self):
        responses.get("https://example.com/.well-known/tea", json=self.WELL_KNOWN_DOC)
        responses.head(
            "https://primary.example.com/v0.4.0",
            body=requests.ConnectionError("refused"),
        )
        responses.head(
            "https://fallback.example.com/v0.4.0",
            body=requests.ConnectionError("also refused"),
        )

        with pytest.raises(TeaDiscoveryError, match="All 2 endpoint") as exc_info:
            TeaClient.from_well_known("example.com")
        assert exc_info.value.__cause__ is not None

    @responses.activate
    def test_all_endpoints_fail_mixed_errors_raises_discovery_error(self):
        """Mixed TeaConnectionError + TeaServerError still raises TeaDiscoveryError."""
        responses.get("https://example.com/.well-known/tea", json=self.WELL_KNOWN_DOC)
        responses.head(
            "https://primary.example.com/v0.4.0",
            body=requests.ConnectionError("refused"),
        )
        responses.head("https://fallback.example.com/v0.4.0", status=500)

        with pytest.raises(TeaDiscoveryError, match="All 2 endpoint") as exc_info:
            TeaClient.from_well_known("example.com")
        assert isinstance(exc_info.value.__cause__, TeaServerError)

    @responses.activate
    def test_single_endpoint_success_no_failover(self):
        doc = {
            "schemaVersion": 1,
            "endpoints": [{"url": "https://only.example.com", "versions": ["0.4.0"]}],
        }
        responses.get("https://example.com/.well-known/tea", json=doc)
        responses.head("https://only.example.com/v0.4.0", status=200)

        client = TeaClient.from_well_known("example.com")
        assert client is not None
        client.close()

    @responses.activate
    def test_failover_uses_correct_base_url(self):
        """After failover, the client should use the fallback endpoint's URL."""
        responses.get("https://example.com/.well-known/tea", json=self.WELL_KNOWN_DOC)
        responses.head("https://primary.example.com/v0.4.0", status=503)
        responses.head("https://fallback.example.com/v0.4.0", status=200)
        responses.get(
            "https://fallback.example.com/v0.4.0/product/f6a7b8c9-d0e1-2345-fabc-456789012345",
            json={"uuid": "f6a7b8c9-d0e1-2345-fabc-456789012345", "name": "P", "identifiers": []},
        )

        client = TeaClient.from_well_known("example.com")
        product = client.get_product("f6a7b8c9-d0e1-2345-fabc-456789012345")
        assert product.name == "P"
        client.close()


class TestPagination:
    @responses.activate
    def test_get_product_releases_pagination_params(self, client, base_url):
        responses.get(
            f"{base_url}/product/a1b2c3d4-e5f6-7890-abcd-ef1234567890/releases",
            json={
                "timestamp": "2024-03-20T15:30:00Z",
                "pageStartIndex": 50,
                "pageSize": 25,
                "totalResults": 200,
                "results": [],
            },
        )
        resp = client.get_product_releases("a1b2c3d4-e5f6-7890-abcd-ef1234567890", page_token="50", page_size=25)
        request = responses.calls[0].request
        assert "pageOffset=50" in str(request.url)
        assert "pageSize=25" in str(request.url)
        assert resp.page_start_index == 50


class TestProductReleaseCollections:
    @responses.activate
    def test_get_product_release_collections(self, client, base_url):
        responses.get(
            f"{base_url}/productRelease/b2c3d4e5-f6a7-8901-bcde-f12345678901/collections",
            json=[
                {"uuid": "b2c3d4e5-f6a7-8901-bcde-f12345678901", "version": 1, "artifacts": []},
                {"uuid": "b2c3d4e5-f6a7-8901-bcde-f12345678901", "version": 2, "artifacts": []},
            ],
        )
        collections = client.get_product_release_collections("b2c3d4e5-f6a7-8901-bcde-f12345678901")
        assert len(collections) == 2
        assert collections[0].version == 1

    @responses.activate
    def test_get_product_release_collection_by_version(self, client, base_url):
        responses.get(
            f"{base_url}/productRelease/b2c3d4e5-f6a7-8901-bcde-f12345678901/collection/5",
            json={"uuid": "b2c3d4e5-f6a7-8901-bcde-f12345678901", "version": 5, "artifacts": []},
        )
        collection = client.get_product_release_collection("b2c3d4e5-f6a7-8901-bcde-f12345678901", 5)
        assert collection.version == 5


class TestValidationErrors:
    @responses.activate
    def test_validate_raises_tea_validation_error(self, client, base_url):
        # Missing required fields triggers Pydantic ValidationError → TeaValidationError
        responses.get(f"{base_url}/product/f6a7b8c9-d0e1-2345-fabc-456789012345", json={"bad": "data"})
        with pytest.raises(TeaValidationError, match="Invalid Product response"):
            client.get_product("f6a7b8c9-d0e1-2345-fabc-456789012345")

    @responses.activate
    def test_validate_list_raises_tea_validation_error(self, client, base_url):
        # List with invalid items triggers Pydantic ValidationError → TeaValidationError
        responses.get(
            f"{base_url}/component/c3d4e5f6-a7b8-9012-cdef-123456789012/releases",
            json=[{"bad": "data"}],
        )
        with pytest.raises(TeaValidationError, match="Invalid Release response"):
            client.get_component_releases("c3d4e5f6-a7b8-9012-cdef-123456789012")

    @responses.activate
    def test_validate_list_rejects_non_list_response(self, client, base_url):
        responses.get(f"{base_url}/component/c3d4e5f6-a7b8-9012-cdef-123456789012/releases", json={"not": "a list"})
        with pytest.raises(TeaValidationError, match="Expected list"):
            client.get_component_releases("c3d4e5f6-a7b8-9012-cdef-123456789012")


class TestContextManager:
    @responses.activate
    def test_client_as_context_manager(self, base_url):
        responses.get(
            f"{base_url}/component/a7b8c9d0-e1f2-3456-abcd-567890123456",
            json={"uuid": "a7b8c9d0-e1f2-3456-abcd-567890123456", "name": "C1", "identifiers": []},
        )
        with TeaClient(base_url=base_url) as client:
            component = client.get_component("a7b8c9d0-e1f2-3456-abcd-567890123456")
            assert component.name == "C1"


_CLE_RESPONSE = {
    "events": [
        {
            "id": 1,
            "type": "released",
            "effective": "2024-01-01T00:00:00Z",
            "published": "2024-01-01T00:00:00Z",
            "version": "1.0.0",
        }
    ]
}


class TestCLE:
    @responses.activate
    def test_get_product_cle(self, client, base_url):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(f"{base_url}/product/{uuid}/cle", json=_CLE_RESPONSE)
        cle = client.get_product_cle(uuid)
        assert isinstance(cle, CLE)
        assert len(cle.events) == 1
        assert cle.events[0].type == "released"
        assert cle.events[0].version == "1.0.0"
        assert cle.events[0].id == 1

    @responses.activate
    def test_get_product_release_cle(self, client, base_url):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(f"{base_url}/productRelease/{uuid}/cle", json=_CLE_RESPONSE)
        cle = client.get_product_release_cle(uuid)
        assert isinstance(cle, CLE)
        assert f"/productRelease/{uuid}/cle" in responses.calls[0].request.url

    @responses.activate
    def test_get_component_cle(self, client, base_url):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(f"{base_url}/component/{uuid}/cle", json=_CLE_RESPONSE)
        cle = client.get_component_cle(uuid)
        assert isinstance(cle, CLE)
        assert f"/component/{uuid}/cle" in responses.calls[0].request.url

    @responses.activate
    def test_get_component_release_cle(self, client, base_url):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(f"{base_url}/componentRelease/{uuid}/cle", json=_CLE_RESPONSE)
        cle = client.get_component_release_cle(uuid)
        assert isinstance(cle, CLE)
        assert f"/componentRelease/{uuid}/cle" in responses.calls[0].request.url

    def test_get_product_cle_rejects_unsafe_uuid(self, client):
        with pytest.raises(TeaValidationError, match="Invalid uuid"):
            client.get_product_cle("../../etc/passwd")

    @responses.activate
    def test_get_product_cle_malformed_response_raises(self, client, base_url):
        uuid = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        responses.get(f"{base_url}/product/{uuid}/cle", json={"bad": "data"})
        with pytest.raises(TeaValidationError, match="Invalid CLE response"):
            client.get_product_cle(uuid)


class TestWeakChecksumWarning:
    """P2-5: Weak hash algorithms emit a warning."""

    @responses.activate
    def test_md5_checksum_warns(self, client, tmp_path):
        import hashlib
        import warnings

        content = b"test content"
        responses.get("https://artifacts.example.com/sbom.json", body=content)
        md5 = hashlib.md5(content).hexdigest()
        checksums = [Checksum.model_validate({"algType": "MD5", "algValue": md5}, context=LEGACY)]
        dest = tmp_path / "sbom.json"
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            client.download_artifact("https://artifacts.example.com/sbom.json", dest, verify_checksums=checksums)
        weak_warnings = [x for x in w if "weak hash" in str(x.message).lower()]
        assert len(weak_warnings) == 1

    @responses.activate
    def test_sha256_no_warning(self, client, tmp_path):
        import hashlib
        import warnings

        content = b"test content"
        responses.get("https://artifacts.example.com/sbom.json", body=content)
        sha256 = hashlib.sha256(content).hexdigest()
        checksums = [Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value=sha256)]
        dest = tmp_path / "sbom.json"
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            client.download_artifact("https://artifacts.example.com/sbom.json", dest, verify_checksums=checksums)
        weak_warnings = [x for x in w if "weak hash" in str(x.message).lower()]
        assert len(weak_warnings) == 0
