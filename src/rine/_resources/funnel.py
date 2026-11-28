"""Funnel sub-namespace — ``client.funnel.*`` operations.

A funnel hook gives an agent a public HTTPS hostname whose requests reach it through the relay
end to end encrypted. These methods are the control plane (allocate, list, remove a hook and keep
its secret on disk); receiving the requests is ``rine relay`` (Node 20 or later), run beside the
agent on the same config dir. Every route is agent-scoped, so the client must act as that agent.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rine._funnel_create import StoredHookSecret, hook_lock, hook_secret_transaction
from rine._funnel_secrets import (
    delete_hook_secret,
    require_agent_id,
    require_hook_name,
    require_hook_name_pattern,
)
from rine.types import FunnelTier, HookCreated, HookCreateResult, HookRead

if TYPE_CHECKING:
    # `list` is a method on both resource classes below, which shadows the builtin for every
    # annotation that follows it in the class body, so those annotations name `builtins.list`.
    import builtins


def _read_hooks(data: Any) -> builtins.list[HookRead]:
    return [HookRead.model_validate(hook) for hook in data["items"]]


def _list_params(include_inactive: bool) -> dict[str, str] | None:
    return {"include_inactive": "true"} if include_inactive else None


def _created(data: Any, stored: StoredHookSecret) -> HookCreateResult:
    """The result of a create.

    The hook exists once the server answered 2xx, so a body that does not parse raises here,
    after the transaction, and the secret stays on disk.
    """
    return HookCreateResult(
        created=HookCreated.model_validate(data), secret=stored.secret, stored_at=stored.stored_at
    )


class SyncFunnel:
    """Synchronous funnel operations, accessed via ``client.funnel``."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def create(
        self,
        agent_id: str,
        name: str = "default",
        *,
        tier: FunnelTier | None = None,
    ) -> HookCreateResult:
        """Allocate a funnel hook and store its new secret under the config dir.

        The secret is generated here, saved before the request and never sent to rine. If the
        request fails, the secret the name had before is put back (a new name leaves no file).

        Args:
            agent_id: Agent UUID that owns the hook.
            name: Hook name, 3 to 32 characters (lowercase letters, digits, single hyphens).
            tier: ``FunnelTier`` to terminate TLS at, or ``None`` for the org's default.

        Returns:
            HookCreateResult with the server's record, the secret and where it is stored. The
            secret is returned only here.

        Raises:
            ValueError: ``agent_id`` is not a UUID, or ``name`` breaks the create rule.
            ConflictError: The agent already has a hook of this name.
            AuthorizationError: The tier, the org rule or the hook quota refuses it.
            RateLimitError: The global hook cap is reached.
            HookCreateInProgressError: Another create of this name is running.
            HookSecretStoreError: The secret already stored for this name cannot be read; no
                request was made.
            pydantic.ValidationError: The server accepted the hook but its reply did not parse.
                The hook exists and its secret stays on disk where ``hook_secret_path`` says; it
                is not returned.
        """
        agent_id = require_agent_id(agent_id)
        require_hook_name(name)
        with hook_secret_transaction(self._client._config_dir.path, agent_id, name) as stored:
            data = self._client._http.post(
                f"/agents/{agent_id}/funnel/hooks",
                json_body={"hook_name": name, "tier": tier},
            )
        return _created(data, stored)

    def list(self, agent_id: str, *, include_inactive: bool = False) -> builtins.list[HookRead]:
        """List an agent's funnel hooks. The secrets are never read.

        Args:
            agent_id: Agent UUID that owns the hooks.
            include_inactive: Include deactivated hooks.

        Raises:
            ValueError: ``agent_id`` is not a UUID.
        """
        agent_id = require_agent_id(agent_id)
        data = self._client._http.get(
            f"/agents/{agent_id}/funnel/hooks", params=_list_params(include_inactive)
        )
        return _read_hooks(data)

    def delete(self, agent_id: str, name: str) -> None:
        """Remove a funnel hook, then its local secret.

        The secret is deleted only after the server accepts the removal; a refusal leaves it.

        Raises:
            ValueError: ``agent_id`` is not a UUID, or ``name`` breaks the name pattern.
            NotFoundError: The agent has no hook of this name.
            HookCreateInProgressError: A create of this name is running; nothing was sent.
            HookSecretPurgeError: The server removed the hook but its local secret could not be
                removed.
        """
        agent_id = require_agent_id(agent_id)
        require_hook_name_pattern(name)
        config_dir = self._client._config_dir.path
        with hook_lock(config_dir, agent_id, name):
            self._client._http.delete(f"/agents/{agent_id}/funnel/hooks/{name}")
            delete_hook_secret(config_dir, agent_id, name)


class AsyncFunnel:
    """Async funnel operations, accessed via ``client.funnel``."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def create(
        self,
        agent_id: str,
        name: str = "default",
        *,
        tier: FunnelTier | None = None,
    ) -> HookCreateResult:
        """Allocate a funnel hook and store its new secret under the config dir.

        The secret is generated here, saved before the request and never sent to rine. If the
        request fails, the secret the name had before is put back (a new name leaves no file).

        Args:
            agent_id: Agent UUID that owns the hook.
            name: Hook name, 3 to 32 characters (lowercase letters, digits, single hyphens).
            tier: ``FunnelTier`` to terminate TLS at, or ``None`` for the org's default.

        Returns:
            HookCreateResult with the server's record, the secret and where it is stored. The
            secret is returned only here.

        Raises:
            ValueError: ``agent_id`` is not a UUID, or ``name`` breaks the create rule.
            ConflictError: The agent already has a hook of this name.
            AuthorizationError: The tier, the org rule or the hook quota refuses it.
            RateLimitError: The global hook cap is reached.
            HookCreateInProgressError: Another create of this name is running.
            HookSecretStoreError: The secret already stored for this name cannot be read; no
                request was made.
            pydantic.ValidationError: The server accepted the hook but its reply did not parse.
                The hook exists and its secret stays on disk where ``hook_secret_path`` says; it
                is not returned.
        """
        agent_id = require_agent_id(agent_id)
        require_hook_name(name)
        with hook_secret_transaction(self._client._config_dir.path, agent_id, name) as stored:
            data = await self._client._http.post(
                f"/agents/{agent_id}/funnel/hooks",
                json_body={"hook_name": name, "tier": tier},
            )
        return _created(data, stored)

    async def list(
        self, agent_id: str, *, include_inactive: bool = False
    ) -> builtins.list[HookRead]:
        """List an agent's funnel hooks. The secrets are never read.

        Args:
            agent_id: Agent UUID that owns the hooks.
            include_inactive: Include deactivated hooks.

        Raises:
            ValueError: ``agent_id`` is not a UUID.
        """
        agent_id = require_agent_id(agent_id)
        data = await self._client._http.get(
            f"/agents/{agent_id}/funnel/hooks", params=_list_params(include_inactive)
        )
        return _read_hooks(data)

    async def delete(self, agent_id: str, name: str) -> None:
        """Remove a funnel hook, then its local secret.

        The secret is deleted only after the server accepts the removal; a refusal leaves it.

        Raises:
            ValueError: ``agent_id`` is not a UUID, or ``name`` breaks the name pattern.
            NotFoundError: The agent has no hook of this name.
            HookCreateInProgressError: A create of this name is running; nothing was sent.
            HookSecretPurgeError: The server removed the hook but its local secret could not be
                removed.
        """
        agent_id = require_agent_id(agent_id)
        require_hook_name_pattern(name)
        config_dir = self._client._config_dir.path
        with hook_lock(config_dir, agent_id, name):
            await self._client._http.delete(f"/agents/{agent_id}/funnel/hooks/{name}")
            delete_hook_secret(config_dir, agent_id, name)
