"""The operation catalog and the Python ``admin`` classes agree.

Every admin operation the catalog gives a Python name exists on both ``AsyncAdmin`` and
``SyncAdmin``, every public method on them is one of those, and neither client carries
those names at the top level.
"""

from __future__ import annotations

import pytest

from rine import RineClient, SyncRineClient
from rine._admin import AsyncAdmin
from rine._operation_catalog import OpTier, load_operations
from rine._sync_admin import SyncAdmin

CATALOG_NAMES = {
    op.sdk_admin_py for op in load_operations() if op.tier is OpTier.ADMIN and op.sdk_admin_py
}

#: Top-level admin names kept on the clients as deprecated delegations. None remain.
DEPRECATED_TOP_LEVEL_ADMIN: set[str] = set()


def _public_methods(cls: type) -> set[str]:
    return {n for n, v in vars(cls).items() if callable(v) and not n.startswith("_")}


@pytest.mark.parametrize("admin_class", [AsyncAdmin, SyncAdmin])
def test_admin_class_when_compared_with_the_catalog_then_the_method_sets_are_equal(admin_class):
    assert _public_methods(admin_class) == CATALOG_NAMES


@pytest.mark.parametrize("client_class", [RineClient, SyncRineClient])
def test_client_when_checked_for_admin_names_then_only_the_listed_delegations_remain(client_class):
    on_client = {name for name in CATALOG_NAMES if hasattr(client_class, name)}
    assert on_client == DEPRECATED_TOP_LEVEL_ADMIN
