"""Shared constants and disk helpers of the client.funnel tests."""

from __future__ import annotations

import os
import stat

AGENT_ID = "00000000-1111-2222-3333-444444444444"
HOOKS = f"https://rine.network/agents/{AGENT_ID}/funnel/hooks"

HOOK = {
    "hook_name": "orders",
    "hostname": "orders--abc.edge.rine.network",
    "active": True,
    "created_at": "2026-11-27T10:00:00Z",
    "control_ws_url": "wss://funnel.rine.network/_funnel/v1",
    "termination": "shared_edge",
}


def secret_file(config_dir: str, name: str) -> str:
    """Where the secret of hook ``name`` of ``AGENT_ID`` lives under ``config_dir``."""
    return os.path.join(config_dir, "funnel", AGENT_ID, f"{name}.secret")


def mode(path: str) -> int:
    """The permission bits of ``path``."""
    return stat.S_IMODE(os.stat(path).st_mode)


def store(config_dir: str, name: str, text: str) -> str:
    """Put ``text`` at the secret path of ``name`` as an earlier run would have left it."""
    path = secret_file(config_dir, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)
    return path
