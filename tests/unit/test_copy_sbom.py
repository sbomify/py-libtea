"""The publish jobs take one JSON file from the SBOM artifact, whatever else it holds."""

import subprocess
from pathlib import Path

import pytest

GITHUB = Path(__file__).parents[2] / ".github"
NAME = "libtea.cdx.json"


@pytest.fixture
def folders(tmp_path):
    """The unpacked artifact and the checkout with its placeholder."""
    artifact, checkout = tmp_path / "artifact", tmp_path / "checkout"
    artifact.mkdir()
    checkout.mkdir()
    (checkout / NAME).write_text("placeholder")
    return artifact, checkout


def _copy(artifact, checkout):
    command = ["bash", str(GITHUB / "scripts" / "copy-sbom.sh"), str(artifact)]
    return subprocess.run(command, cwd=checkout, capture_output=True, text=True)


def test_sbom_replaces_the_placeholder(folders):
    artifact, checkout = folders
    (artifact / NAME).write_text('{"bomFormat": "CycloneDX"}')
    assert _copy(*folders).returncode == 0
    assert (checkout / NAME).read_text() == '{"bomFormat": "CycloneDX"}'


def _folder(sbom):
    sbom.mkdir()
    (sbom / NAME).write_text("{}")


def _symlink(sbom):
    target = sbom.parents[1] / "target.json"
    target.write_text("{}")
    sbom.symlink_to(target)


def _more_files(sbom):
    sbom.write_text("{}")
    (sbom.parent / ".pyproject.toml").write_text("")


@pytest.mark.parametrize(
    "make",
    [
        _folder,
        _symlink,
        _more_files,
        lambda sbom: None,
        lambda sbom: sbom.write_text('{"bomFormat": '),
        lambda sbom: sbom.write_text(""),
    ],
    ids=["folder", "symlink", "more files", "no file", "broken JSON", "empty"],
)
def test_anything_else_is_refused(folders, make):
    artifact, checkout = folders
    make(artifact / NAME)
    result = _copy(*folders)
    assert result.returncode == 1
    assert "::error::The SBOM" in result.stdout
    assert [path.name for path in checkout.iterdir()] == [NAME]
    assert (checkout / NAME).read_text() == "placeholder"


def test_workflow_unpacks_outside_the_checkout():
    steps = (GITHUB / "workflows" / "pypi.yaml").read_text().split("\n      - ")
    downloads = [i for i, step in enumerate(steps) if "actions/download-artifact@" in step]
    assert len(downloads) == 2
    for i in downloads:
        assert "path: ${{ runner.temp }}/pep770-sbom" in steps[i]
        assert 'copy-sbom.sh "$RUNNER_TEMP/pep770-sbom"' in steps[i + 1]
