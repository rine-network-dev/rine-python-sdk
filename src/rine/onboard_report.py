"""What a setup-time onboarding script prints, so every integration says the same thing.

The CrewAI, LangChain and Hermes ``onboard`` scripts run the same two steps (register the org,
create the agent) and tell the operator the same facts. The sentences live here, once, rather
than in three copies that drift. A script prints :func:`registering` before the proof of work
starts, :func:`registered_lines` as soon as the org exists, and :func:`agent_lines` once the
agent is created. The phrase file is named before the agent step, so a failure there still
leaves the operator knowing where the org root's phrase is.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._owner import PHRASE_INSTRUCTION
from rine.verification_display import (
    compare_verification_words_for_agent,
    verification_words_lines,
)

if TYPE_CHECKING:
    from rine._config_location import ConfigDir
    from rine.types import AgentRead, RegistrationResult


def registering(org_name: str, org_slug: str, api_url: str) -> str:
    """The line printed before the proof of work, which takes a while."""
    return f"Registering the org '{org_name}' ({org_slug}) at {api_url} ..."


def registered_lines(registration: RegistrationResult) -> list[str]:
    """What to print once the org exists and the agent is about to be created.

    Args:
        registration: The result of the org registration.

    Returns:
        Lines to print in order: the progress sentence, the org's words, the phrase file and
        what to do with the phrase.
    """
    return [
        "The org is registered. Creating the agent ...",
        f"Org verification words: {registration.org_words}",
        f"Recovery phrase file:   {registration.phrase_path}",
        PHRASE_INSTRUCTION,
    ]


def agent_lines(agent: AgentRead, config_dir: ConfigDir) -> list[str]:
    """What to print once the agent exists.

    The agent's verification words are derived from the signing key just written under
    ``config_dir.path``, never taken from the string the server returned with the agent. The
    directory is shown as found (``config_dir.shown``): a bound project prints its ``.rine``.

    Args:
        agent: The agent just created.
        config_dir: The config directory the agent's keys were written to.

    Returns:
        Lines to print in order, starting with a blank one that sets them off.
    """
    comparison = compare_verification_words_for_agent(
        config_dir.path, str(agent.id), agent.verification_words
    )
    return [
        "",
        f"Agent: {agent.handle}",
        f"Config directory: {config_dir.shown}",
        *verification_words_lines(comparison, label="Verify words"),
    ]
