"""The owner side of a recovery: the org root and the org profile in the owner dir.

Ports rine-core's ``recover-owner.ts``. For a caller that needs the org to sign in but
must not rewrite leaf keys or reseat groups; the full recovery is :mod:`rine._recover`.
The phrase is never echoed.
"""

from __future__ import annotations

from dataclasses import dataclass

from rine._config_location import config_dir_at
from rine._crypto.derive_nodes import derive_org
from rine._crypto.org_words import org_words
from rine._crypto.phrase import entropy_from_phrase
from rine._owner import assert_fresh_owner_dir, resolve_owner_dir, save_root
from rine._principal import org_principal
from rine._profiles import DEFAULT_PROFILE, add_profile_if_absent
from rine._types import Profile


@dataclass(frozen=True, slots=True)
class OwnerRestore:
    """The org a phrase names: its id and the 8 words to check against a record."""

    org_id: str
    org_words: str


def save_owner_identity(owner_dir: str, profile: str, root: bytes, org_id: str) -> bool:
    """Write the root and the org's ``profile`` entry into a fresh owner dir.

    Returns whether the profile was added (``False``: it was there already).
    """
    save_root(owner_dir, root)
    return add_profile_if_absent(
        owner_dir, profile, Profile(org_id=org_id, principal=str(org_principal(org_id)))
    )


def restore_owner_from_phrase(
    config_dir: str,
    phrase: str,
    *,
    owner_dir: str | None = None,
    profile: str = DEFAULT_PROFILE,
) -> OwnerRestore:
    """Derive the org from the recovery phrase and write its root and profile to the owner dir.

    No request is made and no leaf key, token or group state is touched: the org id is a
    function of the phrase, so there is nothing to ask a server. Use :func:`recover_org`
    to also restore agents' keys and reseat closed groups.

    Args:
        config_dir: Runtime config directory the owner directory must stay clear of.
        phrase: The 24-word recovery phrase.
        owner_dir: Owner directory to receive ``root.key``; ``RINE_OWNER_DIR`` or
            ``~/.config/rine-owner`` when omitted.
        profile: Name of the org profile written to the owner directory.

    Returns:
        The org id and its verification words.

    Raises:
        ConfigError: The owner directory is unsafe or already holds an org.
        PhraseError: The phrase is not 24 valid BIP39 words.
    """
    directory = config_dir_at(config_dir)
    owner = owner_dir or resolve_owner_dir(directory)
    assert_fresh_owner_dir(owner, directory)
    root = entropy_from_phrase(phrase)
    org = derive_org(root)
    save_owner_identity(owner, profile, root, org.org_id)
    return OwnerRestore(org_id=org.org_id, org_words=org_words(org.org_id))


async def async_restore_owner_from_phrase(
    config_dir: str,
    phrase: str,
    *,
    owner_dir: str | None = None,
    profile: str = DEFAULT_PROFILE,
) -> OwnerRestore:
    """Async variant of :func:`restore_owner_from_phrase`, run on a worker thread."""
    import asyncio

    return await asyncio.to_thread(
        restore_owner_from_phrase, config_dir, phrase, owner_dir=owner_dir, profile=profile
    )
