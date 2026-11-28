"""The generated operation catalog: it loads, its enums parse, and an unknown value raises."""

from __future__ import annotations

from typing import Any

import pytest

from rine._operation_catalog import (
    OpTier,
    Risk,
    load_admin_routes,
    load_operations,
    operation_by_mcp,
    parse_operations,
)


def test_load_operations_when_read_then_ids_are_unique_and_ordered() -> None:
    """The catalog lists each operation once, ordered by id."""
    ids = [op.id for op in load_operations()]
    assert ids == sorted(ids)
    assert len(ids) == len(set(ids)) > 0


def test_load_operations_when_read_then_every_tier_and_risk_is_an_enum_member() -> None:
    """Every row's tier and risk parse into their enums."""
    for op in load_operations():
        assert isinstance(op.tier, OpTier)
        assert isinstance(op.risk, Risk)


def test_operation_by_mcp_when_the_tool_is_known_then_it_returns_its_operation() -> None:
    """A known MCP tool resolves to its operation."""
    op = operation_by_mcp("rine_agent_create")
    assert op is not None
    assert (op.id, op.tier, op.cli) == ("AgentCreate", OpTier.ADMIN, "agent create")


def test_operation_by_mcp_when_the_tool_is_unknown_then_it_returns_none() -> None:
    """A name the catalog does not know resolves to nothing."""
    assert operation_by_mcp("rine_no_such_tool") is None


def _row(tier: str, risk: str) -> dict[str, Any]:
    return {"id": "X", "tier": tier, "risk": risk, "mcp": None, "cli": None, "sdk_admin_py": None}


def test_parse_operations_when_a_row_names_an_unknown_tier_then_it_raises() -> None:
    """A tier outside the enum is refused at load."""
    with pytest.raises(ValueError, match="root"):
        parse_operations([_row(tier="root", risk="read")])


def test_parse_operations_when_a_row_names_an_unknown_risk_then_it_raises() -> None:
    """A risk outside the enum is refused at load."""
    with pytest.raises(ValueError, match="fatal"):
        parse_operations([_row(tier="agent", risk="fatal")])


def test_load_admin_routes_when_read_beside_the_operations_then_it_still_loads() -> None:
    """The admin-route list loads from the same file as the operations."""
    assert len(load_admin_routes()) > 0
