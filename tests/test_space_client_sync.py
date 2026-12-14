"""The space verbs of ``SyncRineClient``: what each does against a space server in memory.

Only the network and the client's own lookups (which agent acts, which group a name means) are
stood in for. Keys, envelopes, chains, signatures and blobs are the real ones.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from rine._files.errors import ManifestInvalidError
from rine._spaces import (
    ListingAlarm,
    SpaceAlarmError,
    SpaceNoteError,
    SpacePathError,
    SpaceVersionUnavailableError,
    VersionRefusal,
    VersionStatus,
    sign_version,
)
from rine._spaces.listing import check_current, read_log
from rine._spaces.notice import SPACE_UPDATE_TYPE, NoticeKind, notice_payload
from rine._spaces.rows import VersionRow
from rine._spaces.server_errors import SpaceExistsError, VersionConflictError
from rine._utils import to_base64url
from rine.errors import NotFoundError
from rine.local_files import MemorySpaceState, NoticeMark
from tests.space_fake_server import (
    SPACE_ID,
    Directory,
    agent_secrets_of,
    id_of,
    kid_of,
    rival_rotates,
)
from tests.space_verbs_server import (
    FalsyState,
    VerbsServer,
    World,
    group_of,
    new_server,
    notice_message,
    notice_result,
    session_of,
)

FILE = "reports/q3.txt"
OTHER_GROUP = "00000000-0000-4000-8000-000000000999"


@pytest.fixture
def world(sync_client, monkeypatch) -> World:
    """The client's space calls, opened on a fresh in-memory space as agent ``a``."""
    server = new_server()
    world = World(server)
    monkeypatch.setattr("rine._spaces.sync_mixin.open_session", world.open)
    monkeypatch.setattr("rine._files.api._store_client", server.store_client)
    monkeypatch.setattr(sync_client, "_resolve_agent_id", lambda agent=None: id_of(world.agent))
    monkeypatch.setattr(sync_client, "resolve_group", group_of)
    return world


@pytest.fixture
def space(sync_client, world):
    """The space of the group, as the client sees it."""
    return sync_client.space("ops")


def _tag(world: World) -> str:
    return next(iter(world.server.rows))


def test_space_when_called_makes_no_request_until_a_verb_runs(space, world):
    assert world.server.calls == []


def test_space_when_called_twice_shares_the_clients_state_unless_one_is_passed(sync_client):
    own = FalsyState()

    assert sync_client.space("a")._state is sync_client.space("b")._state
    assert sync_client.space("a", state=own)._state is own


def test_create_when_the_space_is_new_keys_it_and_the_ring_it_kept_serves_writes(space, world):
    world.server.exists = False

    info = space.create(history="from_join")
    space.put(FILE, b"first")

    assert (info.space_id, info.history) == (SPACE_ID, "from_join")
    assert space.get(FILE).data == b"first"
    assert [row["epoch"] for row in world.server.epochs] == [0]
    assert world.server.path_commitment is not None


def test_create_when_the_group_has_a_space_raises_space_exists(space):
    with pytest.raises(SpaceExistsError):
        space.create()


def test_put_when_the_entry_is_new_returns_its_first_version_with_the_files_metadata(space):
    entry = space.put(FILE, b"hello", note="draft")

    assert (entry.n, entry.path, entry.name, entry.size) == (1, FILE, "q3.txt", 5)
    assert (entry.media_type, entry.note, entry.entry_id) == (
        "application/octet-stream",
        "draft",
        None,
    )
    assert entry.verification is VersionStatus.VERIFIED


def test_get_when_the_file_was_written_returns_the_bytes_and_the_verified_author(space):
    space.put(FILE, b"hello")

    got = space.get(FILE)

    assert got.data == b"hello"
    assert got.verified_author == id_of("a")
    assert got.entry.entry_id == "entry-1"


def test_get_when_a_version_is_named_opens_that_version_and_otherwise_the_newest(space):
    space.put(FILE, b"one")
    space.put(FILE, b"two")

    assert space.get(FILE).data == b"two"
    assert space.get(FILE, version=1).data == b"one"
    with pytest.raises(SpaceVersionUnavailableError) as raised:
        space.get(FILE, version=9)
    assert raised.value.refusal is VersionRefusal.NO_SUCH_VERSION


def test_get_when_the_path_has_no_entry_raises_not_found(space):
    space.put("a.txt", b"x")

    with pytest.raises(NotFoundError):
        space.get("b.txt")


def test_get_when_another_member_reads_the_file_opens_it_with_the_key_they_were_sealed(
    space, world, sync_client
):
    space.put(FILE, b"for b")
    world.agent = "b"

    got = sync_client.space("ops", state=MemorySpaceState()).get(FILE)

    assert (got.data, got.verified_author) == (b"for b", id_of("a"))


def test_ls_when_files_are_deleted_lists_only_the_live_ones(space):
    space.put("a.txt", b"1")
    space.put("b.txt", b"22")
    space.rm("a.txt")

    listed = space.ls()

    assert [(e.path, e.size, e.entry_id) for e in listed] == [("b.txt", 2, "entry-2")]


def test_ls_when_the_server_pages_walks_every_page(space, world):
    for name in ("a.txt", "b.txt", "c.txt"):
        space.put(name, b"x")
    world.server.page_cap = 1

    assert sorted(e.path for e in space.ls()) == ["a.txt", "b.txt", "c.txt"]


def test_log_when_an_entry_has_versions_lists_them_oldest_first_and_marks_a_delete(space):
    space.put(FILE, b"one")
    space.put(FILE, b"two")
    space.rm(FILE)

    versions = space.log(FILE)

    assert [(v.n, v.deleted, v.path) for v in versions] == [
        (1, False, FILE),
        (2, False, FILE),
        (3, True, FILE),
    ]
    assert versions[0].state.value == "superseded"


def test_log_when_no_path_is_given_lists_every_entry_in_the_order_written(space):
    space.put("a.txt", b"1")
    space.put("b.txt", b"2")
    space.put("a.txt", b"3")

    assert [(v.path, v.n) for v in space.log()] == [("a.txt", 1), ("b.txt", 1), ("a.txt", 2)]


def test_restore_when_an_earlier_version_is_named_writes_it_again_as_the_newest(space, world):
    space.put(FILE, b"one", note="keep")
    space.put(FILE, b"two")

    restored = space.restore(FILE, 1)

    rows = world.server.rows[_tag(world)]
    assert (restored.n, restored.size, restored.note) == (3, 3, None)
    assert space.get(FILE).data == b"one"
    assert rows[2]["blob_id"] == rows[0]["blob_id"]
    assert world.server.notices[-1]["payload"]["kind"] == "restore"


def test_restore_when_the_version_is_a_delete_or_pruned_refuses_it(space):
    space.put(FILE, b"one")
    space.put(FILE, b"two")
    space.put(FILE, b"three")
    space.prune(FILE, keep=1)

    with pytest.raises(SpaceVersionUnavailableError) as pruned:
        space.restore(FILE, 1)
    space.rm(FILE)
    with pytest.raises(SpaceVersionUnavailableError) as deleted:
        space.restore(FILE, 4)

    assert pruned.value.refusal is VersionRefusal.NO_CONTENT
    assert deleted.value.refusal is VersionRefusal.DELETED


def test_rm_when_not_purging_writes_a_tombstone_and_keeps_the_history(space, world):
    space.put(FILE, b"one")

    result = space.rm(FILE, note="obsolete")

    assert (result.path, result.n, result.versions_purged, result.freed_bytes_by_org) == (
        FILE,
        2,
        0,
        {},
    )
    assert space.get(FILE, version=1).data == b"one"
    with pytest.raises(SpaceVersionUnavailableError) as raised:
        space.get(FILE)
    assert raised.value.refusal is VersionRefusal.DELETED
    assert world.server.notices[-1]["payload"]["kind"] == "delete"


def test_rm_when_purging_removes_every_version_and_reports_what_it_freed(space, world):
    space.put(FILE, b"one")
    space.put(FILE, b"three")

    stored = sum(r["cipher_size"] for r in world.server.rows[_tag(world)])

    result = space.rm(FILE, purge=True)

    assert (result.versions_purged, result.freed_bytes_by_org) == (2, {"org-a": stored})
    with pytest.raises(SpaceVersionUnavailableError) as raised:
        space.get(FILE, version=1)
    assert raised.value.refusal is VersionRefusal.NO_CONTENT
    assert world.server.notices[-1]["payload"]["kind"] == "purge"


def test_rm_when_the_path_has_no_entry_raises_not_found(space):
    with pytest.raises(NotFoundError):
        space.rm("nothing.txt")


def test_prune_when_a_dry_run_reports_without_removing_and_otherwise_removes(space, world):
    for body in (b"one", b"two", b"three"):
        space.put(FILE, body)

    dry = space.prune(FILE, keep=1, dry_run=True)
    assert (dry.versions_pruned, dry.entries) == (2, 1)
    assert space.get(FILE, version=1).data == b"one"

    done = space.prune(keep=1)
    assert (done.versions_pruned, done.entries) == (2, 1)
    assert space.get(FILE).data == b"three"
    with pytest.raises(SpaceVersionUnavailableError):
        space.get(FILE, version=1)


def test_prune_when_keep_is_below_one_is_refused_before_any_request(space, world):
    with pytest.raises(ValueError, match="at least one"):
        space.prune(FILE, keep=0)

    assert world.server.calls == []


def test_usage_when_files_were_written_reports_the_bytes_by_org_and_entry(space):
    space.put("a.txt", b"x" * 10)
    space.put("b.txt", b"y" * 20)

    usage = space.usage()

    assert usage.total_bytes == sum(v.cipher_size for e in usage.entries for v in e.versions)
    assert [(o.org_id, o.versions) for o in usage.by_org] == [("org-a", 2)]
    assert len(usage.entries) == 2


def test_changes_when_since_is_given_returns_the_lines_after_it_and_pages_by_limit(space):
    space.put("a.txt", b"1")
    space.put("b.txt", b"2")
    space.rm("a.txt")

    everything = space.changes()
    after_first = space.changes(since=1)
    first_page = space.changes(limit=2)

    assert [c.kind for c in everything.items] == ["write", "write", "delete"]
    assert [c.seq for c in after_first.items] == [2, 3]
    assert (len(first_page.items), first_page.next) == (2, 2)


def test_put_when_it_writes_announces_it_with_a_notice_that_names_no_path(space, world):
    space.put(FILE, b"hello", note="why")

    notice = world.server.notices[0]
    assert notice["type"] == SPACE_UPDATE_TYPE
    assert set(notice["payload"]) == {"space_id", "path_tag", "n", "version_hash", "kind", "note"}
    assert notice["payload"]["version_hash"] == world.server.rows[_tag(world)][0]["version_hash"]
    assert FILE not in str(notice)


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda s: s.put("/bad", b"x"), SpacePathError),
        (lambda s: s.put("a.txt", b"x", note="x" * 5000), SpaceNoteError),
        (lambda s: s.put("a.txt", b"x", media_type="not a type"), ManifestInvalidError),
    ],
)
def test_put_when_the_path_note_or_media_type_is_refused_uploads_nothing(
    space, world, call, error
):
    with pytest.raises(error):
        call(space)

    assert (world.server.blobs, world.server.puts) == ({}, 0)


def test_put_when_the_keys_rotated_under_it_rebuilds_the_write_and_succeeds(space, world):
    world.server.before_put = lambda s: rival_rotates(s, still_due=False)

    entry = space.put(FILE, b"hello")

    assert (entry.n, world.server.puts) == (1, 2)
    assert world.server.rows[_tag(world)][0]["key_epoch"] == 1
    assert space.get(FILE).data == b"hello"


def test_put_when_a_rotation_is_required_rotates_and_writes_again(space, world):
    world.server.before_put = lambda s: setattr(s, "rotation_due", True)

    entry = space.put(FILE, b"hello")

    assert (entry.n, world.server.puts) == (1, 2)
    assert world.server.rows[_tag(world)][0]["key_epoch"] == 1


def _rival_writes(space, *, rearm: int = 0):
    """A hook that makes another write land first, and lands again ``rearm`` more times."""
    left = [rearm]

    def hook(server: VerbsServer) -> None:
        space.put(FILE, b"rival")
        if left[0]:
            left[0] -= 1
            server.before_put = hook

    return hook


def test_put_when_the_entry_moved_on_and_no_version_was_named_writes_after_the_rival(space, world):
    space.put(FILE, b"base")
    world.server.before_put = _rival_writes(space)

    entry = space.put(FILE, b"mine")

    assert (entry.n, space.get(FILE).data) == (3, b"mine")
    assert world.server.puts == 4


def test_put_when_the_entry_moved_on_twice_raises_the_conflict(space, world):
    space.put(FILE, b"base")
    world.server.before_put = _rival_writes(space, rearm=1)

    with pytest.raises(VersionConflictError):
        space.put(FILE, b"mine")


def test_put_when_if_version_is_stale_raises_the_conflict_and_does_not_retry(space, world):
    space.put(FILE, b"base")
    space.put(FILE, b"next")
    puts = world.server.puts

    with pytest.raises(VersionConflictError) as raised:
        space.put(FILE, b"mine", if_version=1)

    assert raised.value.current_n == 2
    assert world.server.puts == puts + 1


def test_put_when_if_version_is_the_newest_writes_after_it(space):
    space.put(FILE, b"base")

    assert space.put(FILE, b"next", if_version=1).n == 2


def _drop_newest(world: World) -> None:
    """The server serves an older state than this client has seen."""
    del world.server.rows[_tag(world)][-1]


@pytest.mark.parametrize(
    "read",
    [
        lambda s: s.get(FILE),
        lambda s: s.log(FILE),
        lambda s: s.log(),
        lambda s: s.ls(),
        lambda s: s.restore(FILE, 1),
        lambda s: s.rm(FILE),
        lambda s: s.put(FILE, b"x"),
    ],
    ids=["get", "log", "log_all", "ls", "restore", "rm", "put"],
)
def test_every_read_when_the_server_rolls_an_entry_back_alarms(space, world, read):
    for body in (b"one", b"two", b"three"):
        space.put(FILE, body)
    _drop_newest(world)

    with pytest.raises(SpaceAlarmError) as raised:
        read(space)

    assert raised.value.alarm is ListingAlarm.SPACE_ROLLBACK


def test_changes_when_a_line_names_a_seen_version_under_another_hash_alarms(space, world):
    space.put(FILE, b"one")
    world.server.changes[0]["version_hash"] = to_base64url(bytes(32))

    with pytest.raises(SpaceAlarmError) as raised:
        space.changes()

    assert raised.value.alarm is ListingAlarm.SPACE_ROLLBACK


def test_the_high_water_mark_when_the_server_rolls_back_stays_where_it_was(space, world):
    for body in (b"one", b"two", b"three"):
        space.put(FILE, body)
    state = space._state
    tag = _tag(world)
    _drop_newest(world)

    with pytest.raises(SpaceAlarmError):
        space.get(FILE)

    assert state.high_water(SPACE_ID, tag).n == 3


def test_the_high_water_mark_when_older_versions_are_pruned_is_not_lowered(space, world):
    for body in (b"one", b"two", b"three"):
        space.put(FILE, body)
    tag = _tag(world)

    space.prune(FILE, keep=1)

    assert space._state.high_water(SPACE_ID, tag).n == 3
    assert space.get(FILE).data == b"three"


def test_a_client_with_no_history_when_the_server_serves_an_older_state_has_nothing_to_catch(
    space, world, sync_client
):
    for body in (b"one", b"two"):
        space.put(FILE, body)
    _drop_newest(world)

    assert sync_client.space("ops", state=MemorySpaceState()).get(FILE).data == b"one"


def test_get_when_a_row_was_altered_on_the_server_alarms_that_the_chain_is_broken(space, world):
    space.put(FILE, b"one")
    world.server.rows[_tag(world)][0]["enc_meta"] = to_base64url(b"tampered")

    with pytest.raises(SpaceAlarmError) as raised:
        space.get(FILE)

    assert raised.value.alarm is ListingAlarm.SPACE_CHAIN_BROKEN


def _forge_author(world: World, index: int) -> None:
    """Version ``index`` re-signed by member ``b`` while it still names ``a`` as its author."""
    row = world.server.rows[_tag(world)][index]
    content = VersionRow.from_wire(row).content
    forged = sign_version(agent_secrets_of("b").ed_seed, SPACE_ID, content)
    row["signature"] = to_base64url(forged.signature)
    row["version_hash"] = to_base64url(forged.version_hash)


@pytest.fixture
def stranger(sync_client, world):
    """The space as a client sees it that has seen nothing of it yet."""
    return sync_client.space("ops", state=MemorySpaceState())


def test_get_when_the_author_signature_is_bad_refuses_the_version_and_shows_it_unverified(
    space, world, stranger
):
    space.put(FILE, b"one")
    _forge_author(world, 0)

    with pytest.raises(SpaceVersionUnavailableError) as named:
        stranger.get(FILE, version=1)
    with pytest.raises(SpaceVersionUnavailableError) as newest:
        stranger.get(FILE)

    assert named.value.refusal is VersionRefusal.NOT_VERIFIED
    assert newest.value.refusal is VersionRefusal.NO_CONTENT
    assert [v.verification for v in stranger.log(FILE)] == [VersionStatus.BAD_SIGNATURE]
    assert [e.verification for e in stranger.ls()] == [VersionStatus.BAD_SIGNATURE]
    with pytest.raises(SpaceVersionUnavailableError):
        stranger.restore(FILE, 1)


def test_get_when_the_newest_version_does_not_verify_opens_the_last_good_one_and_marks_only_it(
    space, world, stranger
):
    space.put(FILE, b"one")
    space.put(FILE, b"two")
    _forge_author(world, 1)

    assert stranger.get(FILE).data == b"one"
    assert stranger._state.high_water(SPACE_ID, _tag(world)).n == 1


def _read_log_as_a(world: World, retired_at: datetime):
    """The log of the written file, read by agent ``a`` through a directory that retired a key."""
    session = replace(
        session_of(world.server, "a"), directory=Directory({kid_of("a"): retired_at})
    )
    return read_log(session, _tag(world))


def test_read_log_when_the_author_key_ended_before_the_row_was_stamped_leaves_it_unverified(
    space, world
):
    space.put(FILE, b"one")

    log = _read_log_as_a(world, datetime(2026, 11, 30, tzinfo=UTC))

    assert log.status(1) is VersionStatus.UNVERIFIED
    assert log.current_n is None


def test_read_log_when_the_author_key_ended_after_the_row_was_stamped_verifies_it(space, world):
    space.put(FILE, b"one")

    log = _read_log_as_a(world, datetime(2026, 12, 2, tzinfo=UTC))

    assert log.status(1) is VersionStatus.VERIFIED


def test_read_log_when_the_author_key_ended_between_two_rows_verifies_only_the_earlier(
    space, world
):
    space.put(FILE, b"one")
    space.put(FILE, b"two")
    world.server.rows[_tag(world)][1]["created_at"] = "2026-12-05T00:00:00Z"

    log = _read_log_as_a(world, datetime(2026, 12, 2, tzinfo=UTC))

    assert (log.status(1), log.status(2)) == (VersionStatus.VERIFIED, VersionStatus.UNVERIFIED)
    assert log.current_n == 1


def test_check_current_when_the_author_key_ended_before_the_row_was_stamped_is_unverified(
    space, world
):
    space.put(FILE, b"one")
    session = replace(
        session_of(world.server, "a"),
        directory=Directory({kid_of("a"): datetime(2026, 11, 30, tzinfo=UTC)}),
    )
    current = session.api.entries().items[0].current

    assert check_current(session, current) is VersionStatus.UNVERIFIED


def _announce(sync_client, agent_id, monkeypatch, plaintext, **options):
    """Deliver a space update post to the client, decrypted to ``plaintext``."""
    group_id = options.pop("group_id", SPACE_ID)
    result = notice_result(plaintext, **options)
    monkeypatch.setattr("rine._sync_client.decrypt_group_message_sync", lambda *a, **k: result)
    sync_client._decrypt_message(agent_id, notice_message(group_id))


def _notice(world: World, **fields) -> str:
    """A notice for the file's next version, with ``fields`` overriding what it says."""
    body = notice_payload(SPACE_ID, _tag(world), 2, bytes(32), NoticeKind.WRITE, None)
    return json.dumps({**body, **fields})


def _reader_with_fresh_state(sync_client):
    """A space of a client that has seen nothing, and whose received notices land in its state."""
    sync_client._space_state = MemorySpaceState()
    return sync_client.space("ops")


def test_reads_when_a_verified_notice_is_beyond_the_listing_raise_nothing_and_keep_the_mark(
    sync_client, agent_id, space, world, monkeypatch
):
    space.put(FILE, b"one")
    _announce(sync_client, agent_id, monkeypatch, _notice(world, n=50))

    assert space.get(FILE).data == b"one"
    assert [e.path for e in space.ls()] == [FILE]
    assert space.usage() is not None
    assert space._state.high_water(SPACE_ID, _tag(world)).n == 1


def test_get_when_a_members_notice_names_another_members_version_ignores_it_and_drops_it(
    sync_client, agent_id, space, world, monkeypatch
):
    space.put(FILE, b"one")
    space.put(FILE, b"two")
    reader = _reader_with_fresh_state(sync_client)
    forged = _notice(world, version_hash=to_base64url(bytes(32)))
    _announce(sync_client, agent_id, monkeypatch, forged, kid=kid_of("b"))

    assert reader.get(FILE).data == b"two"
    assert reader._state.notices(SPACE_ID, _tag(world)) == ()


def test_get_when_the_author_notice_names_another_hash_alarms_once_then_reads(
    sync_client, agent_id, space, world, monkeypatch
):
    space.put(FILE, b"one")
    space.put(FILE, b"two")
    reader = _reader_with_fresh_state(sync_client)
    forged = _notice(world, version_hash=to_base64url(bytes(32)))
    _announce(sync_client, agent_id, monkeypatch, forged, kid=kid_of("a"))

    with pytest.raises(SpaceAlarmError) as raised:
        reader.get(FILE)
    assert raised.value.alarm is ListingAlarm.SPACE_ROLLBACK
    assert reader.get(FILE).data == b"two"


def test_get_when_the_listing_lacks_a_version_below_its_head_alarms_on_every_read(
    sync_client, agent_id, space, world, monkeypatch
):
    for data in (b"one", b"two", b"three"):
        space.put(FILE, data)
    reader = _reader_with_fresh_state(sync_client)
    _announce(sync_client, agent_id, monkeypatch, _notice(world), kid=kid_of("a"))
    del world.server.rows[_tag(world)][:2]

    for _ in range(2):
        with pytest.raises(SpaceAlarmError) as raised:
            reader.get(FILE)
        assert raised.value.alarm is ListingAlarm.SPACE_ROLLBACK


def test_get_when_a_pending_notice_is_reached_by_the_listing_with_its_hash_settles_it(
    sync_client, agent_id, space, world, monkeypatch
):
    space.put(FILE, b"one")
    space.put(FILE, b"two")
    second = world.server.rows[_tag(world)].pop()
    reader = _reader_with_fresh_state(sync_client)
    notice = _notice(world, version_hash=second["version_hash"])
    _announce(sync_client, agent_id, monkeypatch, notice, kid=kid_of("a"))

    assert reader.get(FILE).data == b"one"
    assert len(reader._state.notices(SPACE_ID, _tag(world))) == 1
    world.server.rows[_tag(world)].append(second)

    assert reader.get(FILE).data == b"two"
    assert reader._state.notices(SPACE_ID, _tag(world)) == ()


def test_get_when_a_notice_names_the_space_in_capitals_still_alarms(
    sync_client, agent_id, space, world, monkeypatch
):
    space.put(FILE, b"one")
    reader = _reader_with_fresh_state(sync_client)
    forged = _notice(world, n=1, space_id=SPACE_ID.upper(), version_hash=to_base64url(bytes(32)))
    _announce(sync_client, agent_id, monkeypatch, forged, kid=kid_of("a"))

    with pytest.raises(SpaceAlarmError):
        reader.get(FILE)


def test_notice_when_it_is_at_or_below_the_stored_mark_is_not_kept(
    sync_client, agent_id, space, world, monkeypatch
):
    space.put(FILE, b"one")
    space.put(FILE, b"two")
    for n in (1, 2):
        _announce(sync_client, agent_id, monkeypatch, _notice(world, n=n))

    assert space._state.notices(SPACE_ID, _tag(world)) == ()


def test_notice_when_kept_names_the_key_id_the_message_verified_under(
    sync_client, agent_id, space, world, monkeypatch
):
    space.put(FILE, b"one")
    _announce(sync_client, agent_id, monkeypatch, _notice(world), kid=kid_of("a"))

    assert space._state.notices(SPACE_ID, _tag(world)) == (
        NoticeMark(2, to_base64url(bytes(32)), kid_of("a")),
    )


def test_notice_when_seventeen_arrive_keeps_the_sixteen_lowest(
    sync_client, agent_id, space, world, monkeypatch
):
    space.put(FILE, b"one")
    for n in range(18, 1, -1):
        _announce(sync_client, agent_id, monkeypatch, _notice(world, n=n))

    assert [m.n for m in space._state.notices(SPACE_ID, _tag(world))] == list(range(2, 18))


@pytest.mark.parametrize(
    ("fields", "options"),
    [
        pytest.param({}, {"group_id": OTHER_GROUP}, id="another_groups_post"),
        pytest.param({"space_id": OTHER_GROUP}, {}, id="another_groups_space"),
        pytest.param({}, {"verified": False}, id="unverified"),
        pytest.param({"n": 0}, {}, id="n_below_one"),
        pytest.param({"n": True}, {}, id="n_is_a_bool"),
        pytest.param({"n": "2"}, {}, id="n_is_text"),
        pytest.param({"version_hash": None}, {}, id="no_version_hash"),
        pytest.param({"path_tag": 7}, {}, id="path_tag_is_not_text"),
    ],
)
def test_get_when_the_notice_is_not_acceptable_ignores_it(
    sync_client, agent_id, space, world, monkeypatch, fields, options
):
    space.put(FILE, b"one")
    _announce(sync_client, agent_id, monkeypatch, _notice(world, **fields), **options)

    assert space.get(FILE).data == b"one"


@pytest.mark.parametrize("plaintext", ["not json", "[1, 2]", "null"])
def test_get_when_the_notice_is_not_a_json_object_ignores_it(
    sync_client, agent_id, space, world, monkeypatch, plaintext
):
    space.put(FILE, b"one")
    _announce(sync_client, agent_id, monkeypatch, plaintext)

    assert space.get(FILE).data == b"one"
