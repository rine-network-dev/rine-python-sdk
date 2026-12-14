"""Both space state stores keep the same promises: marks never lower, the ring is replaced whole."""

from __future__ import annotations

import threading

import pytest

from rine.local_files import (
    ConfigDirSpaceState,
    HighWater,
    MemorySpaceState,
    NoticeMark,
    SpaceStateStore,
)

SPACE = "9f1c2d3e-aaaa-bbbb-cccc-000000000001"
OTHER = "9f1c2d3e-aaaa-bbbb-cccc-000000000002"


@pytest.fixture(params=["memory", "config_dir"])
def store(request, tmp_path) -> SpaceStateStore:
    if request.param == "memory":
        return MemorySpaceState()
    return ConfigDirSpaceState(str(tmp_path))


def test_store_conforms_to_the_protocol(store):
    assert isinstance(store, SpaceStateStore)


def test_store_when_nothing_is_recorded_returns_none(store):
    assert store.high_water(SPACE, "tag") is None
    assert store.ring(SPACE) is None


def test_high_water_when_recorded_is_returned_per_space_and_entry(store):
    store.record_high_water(SPACE, "tag", HighWater(2, "h2"))

    assert store.high_water(SPACE, "tag") == HighWater(2, "h2")
    assert store.high_water(SPACE, "other") is None
    assert store.high_water(OTHER, "tag") is None


def test_high_water_when_a_lower_or_equal_n_arrives_keeps_the_first_mark(store):
    store.record_high_water(SPACE, "tag", HighWater(3, "h3"))
    store.record_high_water(SPACE, "tag", HighWater(2, "h2"))
    store.record_high_water(SPACE, "tag", HighWater(3, "forked"))

    assert store.high_water(SPACE, "tag") == HighWater(3, "h3")


def test_high_water_when_a_higher_n_arrives_replaces_the_mark(store):
    store.record_high_water(SPACE, "tag", HighWater(3, "h3"))
    store.record_high_water(SPACE, "tag", HighWater(4, "h4"))

    assert store.high_water(SPACE, "tag") == HighWater(4, "h4")


def test_ring_when_stored_twice_holds_only_the_second(store):
    store.store_ring(SPACE, {"max_epoch": 0})
    store.store_ring(SPACE, {"max_epoch": 1})

    assert store.ring(SPACE) == {"max_epoch": 1}
    assert store.ring(OTHER) is None


def test_ring_when_the_caller_edits_what_it_passed_or_got_back_the_store_is_unchanged(store):
    given = {"epochs": [{"epoch": 0}]}
    store.store_ring(SPACE, given)
    given["epochs"].append({"epoch": 9})
    store.ring(SPACE)["epochs"].append({"epoch": 8})  # type: ignore[index]

    assert store.ring(SPACE) == {"epochs": [{"epoch": 0}]}


def test_high_water_when_threads_race_ends_at_the_highest_mark(store):
    marks = [HighWater(n, f"h{n}") for n in range(1, 9)]
    threads = [
        threading.Thread(target=store.record_high_water, args=(SPACE, "tag", mark))
        for mark in marks
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert store.high_water(SPACE, "tag") == HighWater(8, "h8")


def test_notices_when_recorded_are_returned_per_space_and_entry(store):
    store.record_notice(SPACE, "tag", NoticeMark(2, "h2", "kid-x"))

    assert store.notices(SPACE, "tag") == (NoticeMark(2, "h2", "kid-x"),)
    assert store.notices(SPACE, "other") == ()
    assert store.notices(OTHER, "tag") == ()


def test_record_notice_when_the_same_n_and_author_arrive_again_keeps_the_first(store):
    store.record_notice(SPACE, "tag", NoticeMark(2, "first", "kid-x"))
    store.record_notice(SPACE, "tag", NoticeMark(2, "second", "kid-x"))
    store.record_notice(SPACE, "tag", NoticeMark(2, "other-author", "kid-y"))

    assert store.notices(SPACE, "tag") == (
        NoticeMark(2, "first", "kid-x"),
        NoticeMark(2, "other-author", "kid-y"),
    )


def test_record_notice_when_over_the_cap_drops_the_highest_n(store):
    for n in range(17, 0, -1):
        store.record_notice(SPACE, "tag", NoticeMark(n, f"h{n}", "kid-x"))

    assert [mark.n for mark in store.notices(SPACE, "tag")] == list(range(1, 17))


def test_drop_notices_when_given_exact_matches_removes_only_those(store):
    keep = NoticeMark(3, "h3", "kid-x")
    store.record_notice(SPACE, "tag", NoticeMark(2, "h2", "kid-x"))
    store.record_notice(SPACE, "tag", keep)

    store.drop_notices(SPACE, "tag", [NoticeMark(2, "h2", "kid-x"), NoticeMark(3, "h3", "kid-y")])

    assert store.notices(SPACE, "tag") == (keep,)
    store.drop_notices(SPACE, "tag", [keep])
    assert store.notices(SPACE, "tag") == ()


def test_notices_never_touch_the_high_water_mark(store):
    store.record_notice(SPACE, "tag", NoticeMark(50, "h50", "kid-x"))

    assert store.high_water(SPACE, "tag") is None


def test_memory_state_when_a_new_store_is_made_starts_empty():
    first = MemorySpaceState()
    first.store_ring(SPACE, {"max_epoch": 0})

    assert MemorySpaceState().ring(SPACE) is None
