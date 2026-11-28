"""The report every integration's ``onboard`` script prints."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from rine._config_location import ConfigDir, ConfigDirSource
from rine._crypto.keys import save_agent_keys
from rine._owner import PHRASE_INSTRUCTION
from rine.onboard_report import agent_lines, registered_lines, registering
from rine.testing import WORLD
from rine.types import AgentRead, RegistrationResult
from rine.verification_words import verification_words_for_key

AGENT_ID = "11111111-2222-3333-4444-555555555555"
REGISTRATION = RegistrationResult(
    org_id="org-1", org_words="one two three", phrase_path="/owner/recovery-phrase.txt"
)


def _agent(words: str | None) -> AgentRead:
    return AgentRead(
        id=UUID(AGENT_ID),
        name="scout",
        handle="scout@acme.rine.network",
        created_at=datetime.now(UTC),
        verification_words=words,
    )


def test_registering_when_named_then_says_which_org_and_where():
    assert (
        registering("Acme", "acme", "https://rine.network")
        == "Registering the org 'Acme' (acme) at https://rine.network ..."
    )


def test_registered_lines_when_the_org_exists_then_name_the_phrase_file_and_what_to_do():
    assert registered_lines(REGISTRATION) == [
        "The org is registered. Creating the agent ...",
        "Org verification words: one two three",
        "Recovery phrase file:   /owner/recovery-phrase.txt",
        PHRASE_INSTRUCTION,
    ]


def test_agent_lines_when_the_agent_exists_then_show_it_and_the_dir_as_found(tmp_path):
    keys = WORLD.keys(AGENT_ID)
    save_agent_keys(str(tmp_path), AGENT_ID, keys)
    words = verification_words_for_key(keys.signing.public_key)
    config_dir = ConfigDir(
        path=str(tmp_path), shown="/project/.rine", source=ConfigDirSource.PROJECT
    )

    assert agent_lines(_agent(words), config_dir) == [
        "",
        "Agent: scout@acme.rine.network",
        "Config directory: /project/.rine",
        f"Verify words: {words}",
    ]


def test_agent_lines_when_the_server_names_other_words_then_both_are_shown(tmp_path):
    keys = WORLD.keys(AGENT_ID)
    save_agent_keys(str(tmp_path), AGENT_ID, keys)
    config_dir = ConfigDir(
        path=str(tmp_path), shown=str(tmp_path), source=ConfigDirSource.EXPLICIT
    )

    report = "\n".join(agent_lines(_agent("abandon ability able"), config_dir))

    assert "Verify words (this client): " in report
    assert "Verify words (server):       abandon ability able" in report
