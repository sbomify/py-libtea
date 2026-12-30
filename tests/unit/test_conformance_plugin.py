"""Test the conformance pytest plugin registration and fixtures."""

from __future__ import annotations

import http.server
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import libtea
from libtea.conformance._checks import ALL_CHECKS, CheckContext
from libtea.conformance._types import CheckResult, CheckStatus
from libtea.conformance.plugin import (
    pytest_addoption,
    pytest_collection_modifyitems,
    pytest_configure,
    pytest_generate_tests,
)


class TestPluginRegistration:
    def test_addoption_callable(self) -> None:
        assert callable(pytest_addoption)

    def test_configure_callable(self) -> None:
        assert callable(pytest_configure)

    def test_plugin_discoverable(self) -> None:
        from libtea.conformance import plugin

        assert hasattr(plugin, "pytest_addoption")
        assert hasattr(plugin, "tea_client")
        assert hasattr(plugin, "test_tea_conformance")


class TestPytestAddoption:
    def test_registers_all_options(self) -> None:
        mock_parser = MagicMock(spec=pytest.Parser)
        mock_group = MagicMock()
        mock_parser.getgroup.return_value = mock_group
        pytest_addoption(mock_parser)
        mock_parser.getgroup.assert_called_once_with("tea-conformance", "TEA server conformance testing")
        option_names = [call.args[0] for call in mock_group.addoption.call_args_list]
        assert "--tea-base-url" in option_names
        assert "--tea-tei" in option_names
        assert "--tea-token" in option_names
        assert "--tea-product-uuid" in option_names
        assert "--tea-release-uuid" in option_names
        assert "--tea-component-uuid" in option_names
        assert "--tea-component-release-uuid" in option_names
        assert "--tea-artifact-uuid" in option_names
        assert "--tea-timeout" in option_names


class TestPytestConfigure:
    def test_registers_marker(self) -> None:
        mock_config = MagicMock(spec=pytest.Config)
        pytest_configure(mock_config)
        mock_config.addinivalue_line.assert_called_once_with("markers", "tea_conformance: TEA server conformance check")


class TestPytestCollectionModifyitems:
    def test_skips_tea_items_when_no_base_url(self) -> None:
        mock_config = MagicMock(spec=pytest.Config)
        mock_config.getoption.return_value = None
        item = MagicMock(spec=pytest.Item)
        item.keywords = {"tea_conformance": True}
        pytest_collection_modifyitems(MagicMock(), mock_config, [item])
        item.add_marker.assert_called_once()
        marker = item.add_marker.call_args[0][0]
        assert marker.kwargs.get("reason") == "--tea-base-url not provided"

    def test_does_not_skip_when_base_url_provided(self) -> None:
        mock_config = MagicMock(spec=pytest.Config)
        mock_config.getoption.return_value = "https://tea.example.com"
        item = MagicMock(spec=pytest.Item)
        item.keywords = {"tea_conformance": True}
        item.fixturenames = ["tea_check_fn"]
        pytest_collection_modifyitems(MagicMock(), mock_config, [item])
        item.add_marker.assert_not_called()

    def test_skips_only_tea_items(self) -> None:
        mock_config = MagicMock(spec=pytest.Config)
        mock_config.getoption.return_value = None
        tea_item = MagicMock(spec=pytest.Item)
        tea_item.keywords = {"tea_conformance": True}
        other_item = MagicMock(spec=pytest.Item)
        other_item.keywords = {}
        pytest_collection_modifyitems(MagicMock(), mock_config, [tea_item, other_item])
        tea_item.add_marker.assert_called_once()
        other_item.add_marker.assert_not_called()


class TestPytestGenerateTests:
    def test_parametrizes_when_fixture_requested(self) -> None:
        mock_metafunc = MagicMock(spec=pytest.Metafunc)
        mock_metafunc.fixturenames = ["tea_check_fn"]
        pytest_generate_tests(mock_metafunc)
        mock_metafunc.parametrize.assert_called_once_with(
            "tea_check_fn",
            ALL_CHECKS,
            ids=[fn.__name__ for fn in ALL_CHECKS],
        )

    def test_does_nothing_without_fixture(self) -> None:
        mock_metafunc = MagicMock(spec=pytest.Metafunc)
        mock_metafunc.fixturenames = ["other_fixture"]
        pytest_generate_tests(mock_metafunc)
        mock_metafunc.parametrize.assert_not_called()


class TestTeaConformance:
    def _get_test_fn(self):
        """Import the plugin's test function without exposing it as a pytest test."""
        from libtea.conformance import plugin

        return plugin.test_tea_conformance

    def test_pass_result(self) -> None:
        fn = self._get_test_fn()
        mock_client = MagicMock()
        ctx = CheckContext()
        check_fn = MagicMock(return_value=CheckResult(name="test", status=CheckStatus.PASS, message="OK"))
        fn(mock_client, ctx, check_fn)

    def test_skip_result(self) -> None:
        fn = self._get_test_fn()
        mock_client = MagicMock()
        ctx = CheckContext()
        check_fn = MagicMock(return_value=CheckResult(name="test", status=CheckStatus.SKIP, message="no data"))
        with pytest.raises(pytest.skip.Exception):
            fn(mock_client, ctx, check_fn)

    def test_fail_result(self) -> None:
        fn = self._get_test_fn()
        mock_client = MagicMock()
        ctx = CheckContext()
        check_fn = MagicMock(return_value=CheckResult(name="test", status=CheckStatus.FAIL, message="bad"))
        with pytest.raises(pytest.fail.Exception):
            fn(mock_client, ctx, check_fn)


class TestTeaClientFixtureLogic:
    def test_client_created_with_correct_params(self) -> None:
        """Verify the fixture logic creates TeaClient with the right params."""
        from libtea.client import TeaClient

        # The fixture extracts base_url, token, and timeout from config.
        # We test the same logic directly.
        client = TeaClient(base_url="https://tea.example.com/v0.4.0", token="secret", timeout=15.0)
        assert client._http._base_url == "https://tea.example.com/v0.4.0"
        client.close()


class TestTeaCheckContextFixtureLogic:
    def test_context_fields_from_options(self) -> None:
        """Verify CheckContext is constructed with the right fields."""
        ctx = CheckContext(
            tei="urn:tei:uuid:example.com:abc",
            product_uuid="p-uuid",
            product_release_uuid="r-uuid",
            component_uuid="c-uuid",
            artifact_uuid="a-uuid",
        )
        assert ctx.tei == "urn:tei:uuid:example.com:abc"
        assert ctx.product_uuid == "p-uuid"
        assert ctx.product_release_uuid == "r-uuid"
        assert ctx.component_uuid == "c-uuid"
        assert ctx.artifact_uuid == "a-uuid"


class TestCollection:
    """The documented ``pytest --tea-base-url URL``, run as its own process."""

    @staticmethod
    def _pytest(cwd, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "pytest", *args], cwd=cwd, env=os.environ | env, capture_output=True, text=True
        )

    def test_every_check_is_collected(self, tmp_path) -> None:
        result = self._pytest(tmp_path, "--collect-only", "-q", "--tea-base-url", "https://tea.example.com/v1")
        assert result.returncode == 0, result.stdout + result.stderr
        for check in ALL_CHECKS:
            assert f"::test_tea_conformance[{check.__name__}]" in result.stdout

    def test_collected_next_to_the_tests_of_the_repository(self, tmp_path) -> None:
        (tmp_path / "test_own.py").write_text("def test_own():\n    pass\n")
        result = self._pytest(tmp_path, "--collect-only", "-q", "--tea-base-url", "https://tea.example.com/v1")
        assert "test_own.py::test_own" in result.stdout
        assert f"{len(ALL_CHECKS) + 1} tests collected" in result.stdout

    @pytest.mark.parametrize("select", [(), ("-m", "tea_conformance")])
    def test_collected_from_a_virtualenv_inside_the_project(self, tmp_path, select) -> None:
        """pytest does not look into .venv, not even for a path in it that is given next to the project itself."""
        (tmp_path / "test_own.py").write_text("def test_own():\n    pass\n")
        site_packages = tmp_path / ".venv" / "lib" / "site-packages"
        shutil.copytree(Path(libtea.__file__).parent, site_packages / "libtea")
        url = "https://tea.example.com/v1"
        result = self._pytest(
            tmp_path, "--collect-only", "-q", "--tea-base-url", url, *select, PYTHONPATH=str(site_packages)
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert result.stdout.count(".venv/lib/site-packages/libtea/conformance/_suite.py::") == len(ALL_CHECKS)
        assert ("test_own.py::test_own" in result.stdout) == (not select)

    def test_not_added_twice_when_the_repository_imports_the_test(self, tmp_path) -> None:
        (tmp_path / "test_tea.py").write_text("from libtea.conformance.plugin import test_tea_conformance\n")
        result = self._pytest(tmp_path, "--collect-only", "-q", "--tea-base-url", "https://tea.example.com/v1")
        assert f"{len(ALL_CHECKS)} tests collected" in result.stdout

    def test_nothing_is_added_without_the_option(self, tmp_path) -> None:
        (tmp_path / "test_own.py").write_text("def test_own():\n    pass\n")
        result = self._pytest(tmp_path, "-q")
        assert result.returncode == 0
        assert "1 passed" in result.stdout

    def test_failing_check_fails_the_run(self, tmp_path) -> None:
        """A server that is no TEA server must not end in a green run."""
        server = http.server.HTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)  # 501 to every GET
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/v1.0.0"
            result = self._pytest(tmp_path, "-q", "--tea-base-url", url, "-k", "check_list_products")
        finally:
            server.shutdown()
            server.server_close()
        assert result.returncode == 1, result.stdout + result.stderr
        assert "1 failed" in result.stdout
