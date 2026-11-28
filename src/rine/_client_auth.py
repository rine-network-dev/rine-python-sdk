"""One client's view of who it acts as: the signers per tier, their token caches, its own-org pins.

Each request signs as the least principal that may make it (``rine._route_tier``): the
config dir's agent, or the org/branch principal for an admin route. Resolution reads key
files, so each tier resolves lazily, once, and is remembered; the admin tier is the only
one that reads ``root.key``, and it is not resolved until a request needs it. Each
principal has its own token cache because the cache dir depends on whose key signs (the
owner directory for a principal derived from ``root.key``, the runtime directory otherwise).

``owner_dir=None`` is an agent-only client: it signs only as its agent and refuses the
admin tier.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._actor import LocalAgent, local_agent
from rine._custody import ResolvedAuth, local_agent_ids, resolve_agent_auth, resolve_auth
from rine._resolve import is_uuid, names_local_agent
from rine._route_tier import Tier, TokenScope
from rine._token_cache import TokenCache
from rine.errors import AdminTierUnavailableError, AuthenticationError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from rine._crypto._key_pins import KeyPins

_NO_IDENTITY = "No identity found. Run: rine onboard"


class ClientAuth:
    """Resolve each tier once, then serve its signer and token cache from that answer."""

    __slots__ = (
        "_admin",
        "_agent",
        "_config_dir",
        "_local",
        "_margin",
        "_owner_dir",
        "_profile",
        "_time_fn",
        "_tokens",
    )

    def __init__(
        self,
        config_dir: str,
        owner_dir: str | None,
        profile: str | None,
        margin: float,
        time_fn: Callable[[], float],
    ) -> None:
        """Hold nothing yet: the first request that needs a tier reads its key files."""
        self._config_dir = config_dir
        self._owner_dir = owner_dir
        self._profile = profile
        self._margin = margin
        self._time_fn = time_fn
        self._agent: ResolvedAuth | None = None
        self._admin: ResolvedAuth | None = None
        self._local: LocalAgent | None = None
        self._tokens: dict[str, TokenCache] = {}

    def _agent_tier(self) -> ResolvedAuth | None:
        """The agent ``profile`` names in the config dir, else its ``default`` agent."""
        if self._agent is None:
            self._agent = resolve_agent_auth(self._config_dir, self._profile) or (
                None if self._profile is None else resolve_agent_auth(self._config_dir, None)
            )
        return self._agent

    def _admin_tier(self) -> ResolvedAuth | None:
        """The owner-first principal; the first call reads ``root.key``."""
        if self._admin is None:
            self._admin = resolve_auth(self._config_dir, self._owner_dir, self._profile)
        return self._admin

    def _signer_for(self, scope: TokenScope) -> ResolvedAuth | None:
        """Who signs ``scope``: the dir's agent, else the admin principal.

        An agent-tier request falls to the admin tier when it acts as another agent (its
        ``X-Rine-Agent``, else an ``/agents/{id}`` path naming an agent this dir holds keys
        for) or the dir holds no agent profile.

        Raises:
            AdminTierUnavailableError: An agent-only client was asked for the admin tier.
        """
        agent_only = self._owner_dir is None
        own = self._agent_tier()
        if scope.tier is Tier.AGENT:
            if own is not None and self._acts_as(own, self._acting_agent(scope)):
                return own
            if own is None and agent_only:
                return None
        if agent_only:
            if own is None or scope.tier is not Tier.AGENT or scope.actor is None:
                raise AdminTierUnavailableError
            raise AdminTierUnavailableError(
                own_agent=self._local_agent(own).label,
                named=scope.actor,
                unverified="@" not in scope.actor and not is_uuid(scope.actor),
            )
        return self._admin_tier()

    def _local_agent(self, own: ResolvedAuth) -> LocalAgent:
        """The dir's own agent and its handle; the identity record is read once per resolution."""
        if self._local is None:
            self._local = local_agent(self._config_dir, own.signer.principal.ident)
        return self._local

    def _acting_agent(self, scope: TokenScope) -> str | None:
        """The agent ``scope`` acts as: its header, else a path agent whose keys this dir holds."""
        if scope.actor is not None or scope.path_agent is None:
            return scope.actor
        return scope.path_agent if scope.path_agent in local_agent_ids(self._config_dir) else None

    def _acts_as(self, own: ResolvedAuth, actor: str | None) -> bool:
        """Whether ``actor`` is the dir's own agent: none, its id in any case, or its handle."""
        return actor is None or names_local_agent(self._local_agent(own), actor)

    def identity(self) -> ResolvedAuth | None:
        """The principal the dir acts as day to day: its agent, else the admin principal.

        Reads ``root.key`` only when the dir holds no agent profile.
        """
        return self._agent_tier() or self._admin_tier()

    def resolved(self, scope: TokenScope) -> ResolvedAuth:
        """Who signs ``scope``.

        Raises:
            AuthenticationError: This process holds no identity to act as.
            AdminTierUnavailableError: An agent-only client was asked for the admin tier.
        """
        found = self._signer_for(scope)
        if found is None:
            raise AuthenticationError(_NO_IDENTITY)
        return found

    def tokens(self, scope: TokenScope) -> TokenCache:
        """The token cache of the principal that signs ``scope``; one per principal."""
        found = self.resolved(scope)
        key = str(found.signer.principal)
        if key not in self._tokens:
            self._tokens[key] = TokenCache(found.cache_dir, key, self._margin, self._time_fn)
        return self._tokens[key]

    def invalidate(self, scope: TokenScope) -> None:
        """Forget the token held for ``scope``, and the key its signer was read from.

        A refused token can mean the key rotated (``rotate_keys``, or another process), so
        the next fetch reads the key files again rather than sign with a retired seed.
        """
        found = self._signer_for(scope)
        held = None if found is None else self._tokens.get(str(found.signer.principal))
        if held is not None:
            held.clear()
        if found is self._agent:
            self._agent = None
            self._local = None
        elif found is self._admin:
            self._admin = None

    def pin_agents(self, pins: KeyPins, agent_ids: Iterable[str]) -> None:
        """Pin these agents to this client's own org, when it has an identity to name one.

        The agent tier names the org when the dir holds one, so this never reads ``root.key``
        for a dir that has an agent.
        """
        found = self.identity()
        if found is None:
            return
        for agent_id in agent_ids:
            pins.pin_own_agent(agent_id, found.org_id)

    def seed_pins(self, pins: KeyPins) -> None:
        """Pin every agent this client holds leaf keys for."""
        self.pin_agents(pins, local_agent_ids(self._config_dir))
