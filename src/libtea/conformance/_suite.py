"""The module pytest collects for ``--tea-base-url``; see ``pytest_collection`` in :mod:`libtea.conformance.plugin`.

It is separate from the plugin because collecting the plugin module itself registers its hooks a second time.
"""

from libtea.conformance.plugin import test_tea_conformance

__all__ = ["test_tea_conformance"]
