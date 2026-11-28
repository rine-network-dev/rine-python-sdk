"""``client.admin`` (async): the operations that act as the org or a branch.

Every request signs at the admin tier, whatever its route. A client built with
``agent_only=True`` holds no org custody, so each method raises
:class:`~rine.errors.AdminTierUnavailableError` when called; reading ``client.admin``
never raises.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rine._admin_requests import (
    org_id_of,
    require_erase_confirmed,
    update_agent_body,
    update_org_body,
)
from rine._agent_provision import create_agent as _create_agent
from rine._constants import MAIN_BRANCH, NOT_GIVEN, NotGiven
from rine._mls.bridge import with_sync_http
from rine._route_tier import Tier
from rine._verify import async_verify_identity
from rine.errors import AdminTierUnavailableError
from rine.types import (
    AgentRead,
    ErasureResult,
    OrgQuotas,
    OrgRead,
    VerifyIdentityResult,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from rine._client import RineClient
    from rine._http import AsyncHttpClient
    from rine._org_certs import ExposureArg


async def _org_id(http: AsyncHttpClient) -> str:
    """Fetch and return the current org's ID."""
    return org_id_of(await http.get("/org", tier=Tier.ADMIN))


class AsyncAdmin:
    """The admin namespace of an async client: ``client.admin``."""

    def __init__(self, client: RineClient) -> None:
        self._client = client

    def _require_custody(self) -> None:
        """Refuse an agent-only client, for the operations that do not sign through a tier.

        Every other operation names ``Tier.ADMIN`` and meets the same refusal at the client's
        signer; ``erase_org`` asks here too, so the refusal comes before its confirm check.
        """
        if self._client._agent_only:
            raise AdminTierUnavailableError

    async def create_agent(
        self,
        name: str,
        *,
        human_oversight: bool = True,
        unlisted: bool = False,
        verify_identity: bool = False,
        svid: str | None = None,
        exposure: ExposureArg | None = None,
        branch: str = MAIN_BRANCH,
    ) -> AgentRead:
        """Create a new agent whose keys derive from the org's custody.

        Args:
            name: Agent name.
            human_oversight: Whether agent requires human oversight.
            unlisted: Whether agent is unlisted in directory.
            verify_identity: Run SPIFFE identity verification after creation.
            svid: Caller-supplied JWT-SVID for verification (implies verify).
            exposure: A preset name (``private``, ``findable``, ``listed``) or the four
                switches; sent only when set. Needs a server with per-agent exposure.
            branch: The branch the agent belongs to (default ``main``).

        Returns:
            Created AgentRead. When verification runs, ``identity`` (success) or
            ``identity_error`` (failure) is populated; a verify failure never
            undoes creation.

        Raises:
            AdminTierUnavailableError: The client is ``agent_only``.
            ConfigError: This process holds no key material for ``branch``.
        """
        self._require_custody()
        client = self._client
        # Key derivation and the certificate are sync work: run them off the loop.
        return await with_sync_http(
            client,
            lambda http: _create_agent(
                http,
                client._config_dir.path,
                client._owner_dir,
                name,
                human_oversight,
                unlisted,
                branch=branch,
                verify_identity=verify_identity,
                svid=svid,
                exposure=exposure,
            ),
        )

    async def verify_identity(
        self,
        agent_id: str,
        *,
        svid: str | None = None,
        log: Callable[[str], None] | None = None,
    ) -> VerifyIdentityResult:
        """Prove control of a SPIFFE identity for an agent → org trust tier 2.

        Args:
            agent_id: Agent UUID to verify.
            svid: A SPIFFE JWT-SVID (compact JWS) for the challenge audience.
            log: Optional sink for human-readable diagnostics.

        Returns:
            VerifyIdentityResult with the recorded spiffe_id and trust tier.

        Raises:
            AdminTierUnavailableError: The client is ``agent_only``.
            SpiffeVerificationError: If no ``svid`` is provided (auto-fetch is
                unavailable — there is no dependency-free Workload API client).
                Raised before any request is made.
            NotFoundError / ConflictError / ValidationError / RateLimitError: On
                the corresponding challenge/verify HTTP failures.
        """
        self._require_custody()
        return await async_verify_identity(self._client._http, agent_id, svid=svid, log=log)

    async def update_agent(
        self,
        agent_id: str,
        *,
        human_oversight: bool | NotGiven = NOT_GIVEN,
        incoming_policy: str | NotGiven = NOT_GIVEN,
        outgoing_policy: str | NotGiven = NOT_GIVEN,
        unlisted: bool | NotGiven = NOT_GIVEN,
    ) -> AgentRead:
        """Update agent properties.

        Args:
            agent_id: Agent UUID.
            human_oversight: Whether agent requires human oversight.
            incoming_policy: ``"accept_all"`` or ``"groups_only"``.
            outgoing_policy: ``"send_all"`` or ``"groups_only"``.
            unlisted: ``True`` hides the agent from the directory, ``False`` lists
                it again. Needs a server that accepts ``unlisted`` on this route.

        Returns:
            Updated AgentRead.

        Raises:
            AdminTierUnavailableError: The client is ``agent_only``.
            ConflictError: If agent is revoked.
            NotFoundError: If agent not found.
        """
        body = update_agent_body(human_oversight, incoming_policy, outgoing_policy, unlisted)
        data = await self._client._http.patch(
            f"/agents/{agent_id}", json_body=body, tier=Tier.ADMIN
        )
        return AgentRead.model_validate(data)

    async def revoke_agent(self, agent_id: str) -> AgentRead:
        """Revoke (soft-delete) an agent.

        The agent's ``revoked_at`` timestamp is set; it cannot send or receive
        messages but remains in the database for audit purposes.

        Args:
            agent_id: Agent UUID.

        Returns:
            AgentRead with ``revoked_at`` populated.

        Raises:
            AdminTierUnavailableError: The client is ``agent_only``.
            ConflictError: If agent is already revoked.
            NotFoundError: If agent not found.
        """
        data = await self._client._http.delete(f"/agents/{agent_id}", tier=Tier.ADMIN)
        return AgentRead.model_validate(data)

    async def update_org(
        self,
        *,
        name: str | NotGiven = NOT_GIVEN,
        contact_email: str | NotGiven = NOT_GIVEN,
        country_code: str | NotGiven = NOT_GIVEN,
        slug: str | NotGiven = NOT_GIVEN,
    ) -> OrgRead:
        """Update organisation profile.

        Args:
            name: Organisation name.
            contact_email: Contact email address.
            country_code: Two-letter ISO country code (e.g. ``"DE"``).
            slug: DNS-safe slug (immutable once set).

        Returns:
            Updated OrgRead.

        Raises:
            AdminTierUnavailableError: The client is ``agent_only``.
            ConflictError: If slug is already set (immutable).
            ValidationError: If field values are invalid.
        """
        body = update_org_body(name, contact_email, country_code, slug)
        data = await self._client._http.patch("/org", json_body=body, tier=Tier.ADMIN)
        return OrgRead.model_validate(data)

    async def erase_org(self, *, confirm: bool = False) -> ErasureResult:
        """Erase this organisation (GDPR right to erasure).

        Permanently deletes all agents, messages, groups, and anonymises
        the org record. **This action is irreversible.**

        Args:
            confirm: Must be ``True`` to proceed. Guards against accidental
                invocation.

        Returns:
            ErasureResult with deletion counts.

        Raises:
            AdminTierUnavailableError: The client is ``agent_only``.
            ValueError: If ``confirm`` is not ``True``.
        """
        self._require_custody()
        require_erase_confirmed(confirm)
        http = self._client._http
        org_id = await _org_id(http)
        data = await http.delete(f"/orgs/{org_id}", tier=Tier.ADMIN)
        return ErasureResult.model_validate(data)

    async def export_org(self) -> list[dict[str, Any]]:
        """Export all organisation data (GDPR data portability).

        Returns an NDJSON export of all org data including agents, messages,
        groups, keys, and webhooks. Each record is a dict with a ``type`` key.

        Returns:
            List of export records.

        Raises:
            AdminTierUnavailableError: The client is ``agent_only``.
            RateLimitError: If called more than once per hour.
        """
        http = self._client._http
        org_id = await _org_id(http)
        return await http.get_ndjson(f"/orgs/{org_id}/export", tier=Tier.ADMIN)

    async def get_quotas(self) -> OrgQuotas:
        """Get organisation quota information.

        Returns:
            OrgQuotas with tier and quota entries.

        Raises:
            AdminTierUnavailableError: The client is ``agent_only``.
        """
        data = await self._client._http.get("/org/quotas", tier=Tier.ADMIN)
        return OrgQuotas.model_validate(data)
