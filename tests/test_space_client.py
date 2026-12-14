"""The space verbs of ``RineClient``: the async facade runs the same protocol as the sync one.

The protocol itself is covered through the sync client in ``test_space_client_sync.py``; here
each verb is called once through the async facade, which runs it on a worker thread.
"""

from __future__ import annotations

import json

import pytest

from rine._spaces import ListingAlarm, SpaceAlarmError, VersionStatus
from rine._spaces.notice import NoticeKind, notice_payload
from rine._spaces.server_errors import VersionConflictError
from rine.local_files import MemorySpaceState
from tests.space_fake_server import SPACE_ID, id_of, kid_of
from tests.space_verbs_server import (
    FalsyState,
    World,
    group_of,
    new_server,
    notice_message,
    notice_result,
)

FILE = "reports/q3.txt"
OTHER_GROUP = "00000000-0000-4000-8000-000000000999"


@pytest.fixture
def world(async_client, monkeypatch) -> World:
    """The async client's space calls, opened on a fresh in-memory space as agent ``a``."""
    server = new_server()
    world = World(server)

    async def resolve(agent=None):
        return id_of(world.agent)

    async def resolve_group(reference, agent=None):
        return group_of(reference, agent)

    monkeypatch.setattr("rine._spaces.client_mixin.open_session", world.open)
    monkeypatch.setattr("rine._files.api._store_client", server.store_client)
    monkeypatch.setattr(async_client, "_resolve_agent_id", resolve)
    monkeypatch.setattr(async_client, "resolve_group", resolve_group)
    return world


@pytest.fixture
def space(async_client, world):
    """The space of the group, as the async client sees it."""
    return async_client.space("ops")


def test_space_when_called_twice_shares_the_clients_state_unless_one_is_passed(async_client):
    own = FalsyState()

    assert async_client.space("a")._state is async_client.space("b")._state
    assert async_client.space("a", state=own)._state is own


async def test_space_when_called_makes_no_request_until_a_verb_runs(space, world):
    assert world.server.calls == []


async def test_every_verb_when_run_on_the_async_client_does_what_the_sync_one_does(space, world):
    world.server.exists = False
    info = await space.create()
    first = await space.put(FILE, b"one", note="draft")
    await space.put(FILE, b"two")
    await space.put("other.txt", b"x")

    got = await space.get(FILE, version=1)
    listed = await space.ls()
    versions = await space.log(FILE)
    restored = await space.restore(FILE, 1)
    pruned = await space.prune(FILE, keep=1, dry_run=True)
    usage = await space.usage()
    changes = await space.changes(since=2)
    removed = await space.rm("other.txt")
    purged = await space.rm(FILE, purge=True)

    assert info.space_id == SPACE_ID
    assert (first.n, first.verification) == (1, VersionStatus.VERIFIED)
    assert (got.data, got.verified_author) == (b"one", id_of("a"))
    assert sorted(e.path for e in listed) == ["other.txt", FILE]
    assert [v.n for v in versions] == [1, 2]
    assert restored.n == 3
    assert pruned.versions_pruned == 2
    assert len(usage.entries) == 2
    assert [c.seq for c in changes.items] == [3, 4]
    assert (removed.n, purged.versions_purged) == (2, 3)


async def test_put_when_if_version_is_stale_raises_the_conflict(space):
    await space.put(FILE, b"one")
    await space.put(FILE, b"two")

    with pytest.raises(VersionConflictError):
        await space.put(FILE, b"three", if_version=1)


async def test_get_when_the_server_rolls_an_entry_back_alarms(space, world):
    for body in (b"one", b"two"):
        await space.put(FILE, body)
    del world.server.rows[next(iter(world.server.rows))][-1]

    with pytest.raises(SpaceAlarmError) as raised:
        await space.get(FILE)

    assert raised.value.alarm is ListingAlarm.SPACE_ROLLBACK


async def _announce(  # noqa: PLR0913 - what a notice says, who signed it and where it landed
    async_client, agent_id, monkeypatch, world, group_id=SPACE_ID, n=2, **options
):
    """Deliver a notice for version ``n`` of the file to the client, as the group's post."""
    tag = next(iter(world.server.rows))
    body = notice_payload(SPACE_ID, tag, n, bytes(32), NoticeKind.WRITE, None)
    result = notice_result(json.dumps(body), **options)

    async def decrypt(*args, **kwargs):
        return result

    monkeypatch.setattr("rine._client.decrypt_group_message_async", decrypt)
    await async_client._decrypt_message(agent_id, notice_message(group_id))


def _reader_with_fresh_state(async_client):
    """A space of a client that has seen nothing, and whose received notices land in its state."""
    async_client._space_state = MemorySpaceState()
    return async_client.space("ops")


async def test_reads_when_a_verified_notice_is_beyond_the_listing_raise_nothing(
    async_client, agent_id, space, world, monkeypatch
):
    await space.put(FILE, b"one")
    await _announce(async_client, agent_id, monkeypatch, world, n=50)

    assert (await space.get(FILE)).data == b"one"
    assert [e.path for e in await space.ls()] == [FILE]
    assert await space.usage() is not None


async def test_get_when_a_members_notice_names_another_members_version_ignores_it(
    async_client, agent_id, space, world, monkeypatch
):
    await space.put(FILE, b"one")
    await space.put(FILE, b"two")
    reader = _reader_with_fresh_state(async_client)
    await _announce(async_client, agent_id, monkeypatch, world, kid=kid_of("b"))

    assert (await reader.get(FILE)).data == b"two"


async def test_get_when_the_author_notice_names_another_hash_alarms_once_then_reads(
    async_client, agent_id, space, world, monkeypatch
):
    await space.put(FILE, b"one")
    await space.put(FILE, b"two")
    reader = _reader_with_fresh_state(async_client)
    await _announce(async_client, agent_id, monkeypatch, world, kid=kid_of("a"))

    with pytest.raises(SpaceAlarmError) as raised:
        await reader.get(FILE)
    assert raised.value.alarm is ListingAlarm.SPACE_ROLLBACK
    assert (await reader.get(FILE)).data == b"two"


async def test_get_when_the_listing_lacks_a_version_below_its_head_alarms_on_every_read(
    async_client, agent_id, space, world, monkeypatch
):
    for body in (b"one", b"two", b"three"):
        await space.put(FILE, body)
    reader = _reader_with_fresh_state(async_client)
    await _announce(async_client, agent_id, monkeypatch, world, kid=kid_of("a"))
    del world.server.rows[next(iter(world.server.rows))][:2]

    for _ in range(2):
        with pytest.raises(SpaceAlarmError) as raised:
            await reader.get(FILE)
        assert raised.value.alarm is ListingAlarm.SPACE_ROLLBACK


@pytest.mark.parametrize(
    "options",
    [
        pytest.param({"group_id": OTHER_GROUP}, id="another_groups_post"),
        pytest.param({"verified": False}, id="unverified"),
    ],
)
async def test_get_when_the_notice_is_not_acceptable_ignores_it(
    async_client, agent_id, space, world, monkeypatch, options
):
    await space.put(FILE, b"one")
    await _announce(async_client, agent_id, monkeypatch, world, **options)

    assert (await space.get(FILE)).data == b"one"
