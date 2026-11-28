"""What the sync and async admin namespaces share: the request shapes, with no transport.

``client.admin`` exists twice (``_admin.py``, ``_sync_admin.py``); each method there keeps
the awaiting or blocking call and its route, and builds its body and checks here. The route
stays at the call site, where the client-server contract gate reads it with its verb.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rine._base_client import BaseRineClient
from rine.types import OrgRead

if TYPE_CHECKING:
    from rine._constants import NotGiven


def org_id_of(body: Any) -> str:
    """The org id in a ``GET /org`` answer."""
    return str(OrgRead.model_validate(body).id)


def require_erase_confirmed(confirm: bool) -> None:
    """Refuse :meth:`erase_org` unless the caller said they mean it.

    Raises:
        ValueError: ``confirm`` is not ``True``.
    """
    if not confirm:
        msg = "erase_org() permanently destroys all data. Pass confirm=True to proceed."
        raise ValueError(msg)


def update_agent_body(
    human_oversight: bool | NotGiven,
    incoming_policy: str | NotGiven,
    outgoing_policy: str | NotGiven,
    unlisted: bool | NotGiven,
) -> dict[str, Any]:
    return BaseRineClient._build_body(
        ("human_oversight", human_oversight),
        ("incoming_policy", incoming_policy),
        ("outgoing_policy", outgoing_policy),
        ("unlisted", unlisted),
    )


def update_org_body(
    name: str | NotGiven,
    contact_email: str | NotGiven,
    country_code: str | NotGiven,
    slug: str | NotGiven,
) -> dict[str, Any]:
    return BaseRineClient._build_body(
        ("name", name),
        ("contact_email", contact_email),
        ("country_code", country_code),
        ("slug", slug),
    )
