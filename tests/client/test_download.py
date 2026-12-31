import errno
import hashlib
import os
import stat
import threading
from unittest.mock import MagicMock, patch

import pytest
import requests
import responses

from libtea._http import TeaHttpClient
from libtea.client import DEFAULT_MAX_DOWNLOAD_BYTES, TeaClient
from libtea.exceptions import TeaChecksumError, TeaError, TeaValidationError
from libtea.models import Checksum, ChecksumAlgorithm
from tests.spec_data import V1_BASE_URL

ARTIFACT_URL = "https://artifacts.example.com/sbom.json"
ARTIFACT_CONTENT = b'{"bomFormat": "CycloneDX", "specVersion": "1.5"}'


class TestDownloadArtifact:
    @responses.activate
    def test_download_without_checksum(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        dest = tmp_path / "sbom.json"
        result = client.download_artifact(ARTIFACT_URL, dest)
        assert result == dest
        assert dest.read_bytes() == ARTIFACT_CONTENT

    @responses.activate
    def test_download_with_valid_checksum(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        sha256 = hashlib.sha256(ARTIFACT_CONTENT).hexdigest()
        checksums = [Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value=sha256)]
        dest = tmp_path / "sbom.json"
        result = client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
        assert result == dest
        assert dest.exists()

    @responses.activate
    def test_download_with_invalid_checksum_deletes_file(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        checksums = [Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value="badhash")]
        dest = tmp_path / "sbom.json"
        with pytest.raises(TeaChecksumError, match="SHA-256") as exc_info:
            client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
        assert not dest.exists()
        assert exc_info.value.algorithm == "SHA-256"
        assert exc_info.value.expected == "badhash"
        assert exc_info.value.actual is not None

    @responses.activate
    def test_download_with_multiple_checksums(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        sha256 = hashlib.sha256(ARTIFACT_CONTENT).hexdigest()
        sha1 = hashlib.sha1(ARTIFACT_CONTENT).hexdigest()
        checksums = [
            Checksum(algorithm_type=ChecksumAlgorithm.SHA_1, algorithm_value=sha1),
            Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value=sha256),
        ]
        dest = tmp_path / "sbom.json"
        result = client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
        assert result == dest

    @responses.activate
    def test_download_checksum_uppercase_hex_accepted(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        sha256 = hashlib.sha256(ARTIFACT_CONTENT).hexdigest().upper()
        checksums = [Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value=sha256)]
        dest = tmp_path / "sbom.json"
        result = client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
        assert result == dest

    def test_download_with_blake3_raises_clear_error(self, client, tmp_path):
        checksums = [Checksum(algorithm_type=ChecksumAlgorithm.BLAKE3, algorithm_value="somevalue")]
        dest = tmp_path / "sbom.json"
        with pytest.raises(TeaChecksumError, match="BLAKE3") as exc_info:
            client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
        assert exc_info.value.algorithm == "BLAKE3"

    def test_checksum_without_computed_digest_raises_clear_error(self):
        """If an algorithm was not computed, verification should raise explicitly."""
        checksums = [Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value="abc123")]
        with pytest.raises(TeaChecksumError, match="No computed digest") as exc_info:
            TeaClient._verify_checksums(checksums, {}, ARTIFACT_URL)
        assert exc_info.value.algorithm == "SHA-256"

    @responses.activate
    def test_download_zero_byte_artifact(self, client, tmp_path):
        """Zero-byte artifacts are valid (e.g. stub SBOMs)."""
        responses.get(ARTIFACT_URL, body=b"")
        sha256 = hashlib.sha256(b"").hexdigest()
        checksums = [Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value=sha256)]
        dest = tmp_path / "empty.json"
        result = client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
        assert result == dest
        assert dest.read_bytes() == b""

    @responses.activate
    def test_download_multi_chunk_artifact(self, client, tmp_path):
        """Content > 8192 bytes exercises multi-chunk hashing."""
        content = b"A" * 20000
        responses.get(ARTIFACT_URL, body=content)
        sha256 = hashlib.sha256(content).hexdigest()
        checksums = [Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value=sha256)]
        dest = tmp_path / "large.json"
        result = client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
        assert result == dest
        assert dest.read_bytes() == content

    @responses.activate
    def test_multi_checksum_partial_failure(self, client, tmp_path):
        """First checksum passes but second fails — file should be deleted."""
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        sha1 = hashlib.sha1(ARTIFACT_CONTENT).hexdigest()
        checksums = [
            Checksum(algorithm_type=ChecksumAlgorithm.SHA_1, algorithm_value=sha1),
            Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value="0000deadbeef"),
        ]
        dest = tmp_path / "partial.json"
        with pytest.raises(TeaChecksumError, match="SHA-256"):
            client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
        assert not dest.exists()


@responses.activate
def test_default_size_limit(client, tmp_path):
    """Without max_download_bytes the server does not decide how much of the disk it fills."""
    responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
    chunk = MagicMock()
    chunk.__len__.return_value = DEFAULT_MAX_DOWNLOAD_BYTES + 1
    with patch("requests.Response.iter_content", return_value=[chunk]):
        with pytest.raises(TeaValidationError, match="1073741824 bytes; raise it with max_download_bytes"):
            client.download_artifact(ARTIFACT_URL, tmp_path / "f")
    assert os.listdir(tmp_path) == []
    client.download_artifact(ARTIFACT_URL, tmp_path / "f", max_download_bytes=None)
    assert (tmp_path / "f").read_bytes() == ARTIFACT_CONTENT


class TestDestinationFile:
    """The destination changes only once the whole download is there and verified."""

    SHA256 = Checksum(
        algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value=hashlib.sha256(ARTIFACT_CONTENT).hexdigest()
    )
    WRONG = Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value="0" * 64)

    @pytest.mark.parametrize(
        "answer, options",
        [
            ({"status": 404}, {}),
            ({"status": 503}, {}),
            ({"body": requests.ConnectionError("refused")}, {}),
            ({"body": requests.exceptions.ChunkedEncodingError("cut short")}, {}),
            ({"status": 302, "headers": {"Location": "https://10.0.0.1/x"}}, {}),
            ({"body": ARTIFACT_CONTENT}, {"max_download_bytes": 5}),
            ({"body": ARTIFACT_CONTENT}, {"verify_checksums": [WRONG]}),
        ],
        ids=["404", "503", "refused", "cut-short", "blocked-redirect", "too-large", "checksum"],
    )
    @responses.activate
    def test_failure_keeps_the_previous_file(self, client, tmp_path, answer, options):
        responses.get(ARTIFACT_URL, **answer)
        dest = tmp_path / "sbom.json"
        dest.write_bytes(b"previous")
        with pytest.raises(TeaError):
            client.download_artifact(ARTIFACT_URL, dest, **options)
        assert dest.read_bytes() == b"previous"
        assert os.listdir(tmp_path) == ["sbom.json"]

    @responses.activate
    def test_interrupt_keeps_the_previous_file(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        dest = tmp_path / "sbom.json"
        dest.write_bytes(b"previous")
        with (
            patch("requests.Response.iter_content", side_effect=KeyboardInterrupt),
            pytest.raises(KeyboardInterrupt),
        ):
            client.download_artifact(ARTIFACT_URL, dest)
        assert dest.read_bytes() == b"previous"
        assert os.listdir(tmp_path) == ["sbom.json"]

    @responses.activate
    def test_unverified_content_never_has_the_final_name(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        dest = tmp_path / "sbom.json"
        during = []
        with patch.object(
            TeaClient, "_verify_checksums", side_effect=lambda *args: during.extend(os.listdir(tmp_path))
        ):
            client.download_artifact(ARTIFACT_URL, dest, verify_checksums=[self.SHA256])
        assert len(during) == 1 and during != ["sbom.json"]
        assert os.listdir(tmp_path) == ["sbom.json"]

    @responses.activate
    def test_permissions(self, client, tmp_path):
        """A new file gets the usual ones, not a temporary file's; a replaced file keeps its own."""
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        (tmp_path / "usual").touch()
        client.download_artifact(ARTIFACT_URL, tmp_path / "new")
        assert (tmp_path / "new").stat().st_mode == (tmp_path / "usual").stat().st_mode

        (tmp_path / "secret").write_bytes(b"previous")
        (tmp_path / "secret").chmod(0o600)
        client.download_artifact(ARTIFACT_URL, tmp_path / "secret", verify_checksums=[self.SHA256])
        assert (tmp_path / "secret").read_bytes() == ARTIFACT_CONTENT
        assert stat.S_IMODE((tmp_path / "secret").stat().st_mode) == 0o600

    @pytest.mark.skipif(os.geteuid() == 0, reason="root may write to a read-only file")
    @responses.activate
    def test_read_only_file_is_refused_and_kept(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        dest = tmp_path / "sbom.json"
        dest.write_bytes(b"previous")
        dest.chmod(0o444)
        with pytest.raises(PermissionError):
            client.download_artifact(ARTIFACT_URL, dest)
        assert dest.read_bytes() == b"previous"

    @responses.activate
    def test_symlink_is_written_through(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        (tmp_path / "real").mkdir()
        target = tmp_path / "real" / "sbom.json"
        target.write_bytes(b"previous")
        link = tmp_path / "link.json"
        link.symlink_to(target)
        assert client.download_artifact(ARTIFACT_URL, link) == link
        assert link.is_symlink()
        assert target.read_bytes() == ARTIFACT_CONTENT

    @responses.activate
    def test_pipe_is_written_and_kept(self, client, tmp_path):
        """As with /dev/stdout: nothing to rename, and nothing to delete when the server answers 404."""
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        pipe = tmp_path / "pipe"
        os.mkfifo(pipe)
        received = []
        reader = threading.Thread(target=lambda: received.append(pipe.read_bytes()), daemon=True)
        reader.start()
        client.download_artifact(ARTIFACT_URL, pipe)
        reader.join(timeout=10)
        assert received == [ARTIFACT_CONTENT]
        responses.replace(responses.GET, ARTIFACT_URL, status=404)
        with pytest.raises(TeaError):
            client.download_artifact(ARTIFACT_URL, pipe)
        assert pipe.is_fifo()

    @responses.activate
    def test_file_that_cannot_be_replaced_is_written(self, client, tmp_path):
        """A single file mounted into a container is busy for a rename, but writable."""
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        dest = tmp_path / "sbom.json"
        dest.write_bytes(b"previous, and longer than what replaces it" * 10)
        with patch("os.replace", side_effect=OSError(errno.EBUSY, "Device or resource busy")):
            client.download_artifact(ARTIFACT_URL, dest, verify_checksums=[self.SHA256])
        assert dest.read_bytes() == ARTIFACT_CONTENT
        assert os.listdir(tmp_path) == ["sbom.json"]

    @pytest.mark.parametrize("checksums", [[SHA256], [WRONG]], ids=["verified", "checksum"])
    @responses.activate
    def test_writable_file_in_a_read_only_folder(self, client, tmp_path, monkeypatch, checksums):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
        folder = tmp_path / "folder"
        folder.mkdir()
        dest = folder / "sbom.json"
        dest.write_bytes(b"previous")
        dest.chmod(0o640)
        folder.chmod(0o555)
        try:
            if checksums == [self.WRONG]:
                with pytest.raises(TeaChecksumError):
                    client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
                assert dest.read_bytes() == b"previous"
            else:
                client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
                assert dest.read_bytes() == ARTIFACT_CONTENT
            assert stat.S_IMODE(dest.stat().st_mode) == 0o640
            assert os.listdir(folder) == ["sbom.json"]
            assert os.listdir(tmp_path) == ["folder"]
        finally:
            folder.chmod(0o755)

    @pytest.mark.skipif(os.geteuid() == 0, reason="root may write to a read-only folder")
    @responses.activate
    def test_new_file_in_a_read_only_folder_is_refused(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        folder = tmp_path / "folder"
        folder.mkdir(mode=0o555)
        with pytest.raises(PermissionError):
            client.download_artifact(ARTIFACT_URL, folder / "sbom.json")
        folder.chmod(0o755)

    @pytest.mark.parametrize("error", [OSError(errno.ENOSPC, "No space left on device"), KeyboardInterrupt()])
    @responses.activate
    def test_download_is_kept_when_it_cannot_be_copied(self, client, tmp_path, error):
        """The copy has emptied the previous file by then, so the verified content must not be deleted too."""
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        dest = tmp_path / "sbom.json"
        dest.write_bytes(b"previous")

        def copyfile(source, target):
            open(target, "wb").close()
            raise error

        with (
            patch("os.replace", side_effect=OSError(errno.EBUSY, "Device or resource busy")),
            patch("shutil.copyfile", copyfile),
            pytest.raises(type(error)) as raised,
        ):
            client.download_artifact(ARTIFACT_URL, dest)
        (part,) = (path for path in tmp_path.iterdir() if path != dest)
        assert part.read_bytes() == ARTIFACT_CONTENT
        if isinstance(error, OSError):
            assert raised.value.errno == errno.ENOSPC
            assert str(part) in str(raised.value) and str(dest) in str(raised.value)

    @responses.activate
    def test_other_error_when_replacing_keeps_the_previous_file(self, client, tmp_path):
        responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
        dest = tmp_path / "sbom.json"
        dest.write_bytes(b"previous")
        with patch("os.replace", side_effect=OSError(errno.EIO, "I/O error")), pytest.raises(OSError, match="I/O"):
            client.download_artifact(ARTIFACT_URL, dest)
        assert dest.read_bytes() == b"previous"
        assert os.listdir(tmp_path) == ["sbom.json"]


@responses.activate
def test_non_ascii_checksum_is_a_mismatch(client, tmp_path):
    responses.get(ARTIFACT_URL, body=ARTIFACT_CONTENT)
    checksums = [Checksum(algorithm_type=ChecksumAlgorithm.SHA_256, algorithm_value="é" * 64)]
    dest = tmp_path / "sbom.json"
    with pytest.raises(TeaChecksumError, match="SHA-256"):
        client.download_artifact(ARTIFACT_URL, dest, verify_checksums=checksums)
    assert not dest.exists()


@responses.activate
def test_authenticated_off_base_rejected(tmp_path):
    with TeaHttpClient(base_url=V1_BASE_URL, token="secret") as h, pytest.raises(ValueError, match="API base"):
        h.download_with_hashes("https://evil.example.com/x", tmp_path / "x", authenticated=True)
    assert len(responses.calls) == 0


@pytest.mark.parametrize("path", ["/../../other-app/x", "/%2e%2e/%2E%2E/other-app/x", "/./x"])
@responses.activate
def test_authenticated_dot_segments_rejected(tmp_path, path):
    with TeaHttpClient(base_url=V1_BASE_URL, token="secret") as h, pytest.raises(ValueError, match="API base"):
        h.download_with_hashes(f"{V1_BASE_URL}{path}", tmp_path / "x", authenticated=True)
    assert len(responses.calls) == 0


@responses.activate
@pytest.mark.parametrize("url", ["https://api.example.com.evil.com/x", "https://api.example.com@evil.com/x"])
def test_authenticated_lookalike_host_rejected(tmp_path, url):
    with TeaHttpClient(base_url="https://api.example.com", token="secret") as h, pytest.raises(ValueError):
        h.download_with_hashes(url, tmp_path / "x", authenticated=True)
    assert len(responses.calls) == 0
