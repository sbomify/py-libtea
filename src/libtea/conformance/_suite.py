"""The module that :mod:`libtea.conformance.plugin` has pytest collect for ``--tea-base-url``.

It is separate from the plugin because collecting the plugin module itself registers its hooks a second time.
"""

from libtea.conformance.plugin import test_tea_conformance

__all__ = ["test_tea_conformance"]
