"""The config-dir space state: marks never lower, the ring persists, a bad file fails closed."""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from rine.errors import ConfigError
from rine.local_files import ConfigDirSpaceState, HighWater, NoticeMark

SPACE = "9f1c2d3e-aaaa-bbbb-cccc-000000000001"


def test_state_is_empty_before_anything_is_recorded(tmp_path):
    state = ConfigDirSpaceState(str(tmp_path))
    assert state.high_water(SPACE, "tag") is None
    assert state.ring(SPACE) is None
    assert not (tmp_path / "spaces").exists()


def test_a_high_water_mark_survives_a_new_store_on_the_same_dir(tmp_path):
    ConfigDirSpaceState(str(tmp_path)).record_high_water(SPACE, "tag", HighWater(3, "h3"))
    assert ConfigDirSpaceState(str(tmp_path)).high_water(SPACE, "tag") == HighWater(3, "h3")


def test_a_mark_never_lowers_and_a_different_hash_at_the_same_n_is_not_taken(tmp_path):
    state = ConfigDirSpaceState(str(tmp_path))
    state.record_high_water(SPACE, "tag", HighWater(3, "h3"))
    state.record_high_water(SPACE, "tag", HighWater(2, "h2"))
    state.record_high_water(SPACE, "tag", HighWater(3, "forged"))
    assert state.high_water(SPACE, "tag") == HighWater(3, "h3")
    state.record_high_water(SPACE, "tag", HighWater(4, "h4"))
    assert state.high_water(SPACE, "tag") == HighWater(4, "h4")


def test_marks_and_ring_do_not_disturb_each_other(tmp_path):
    state = ConfigDirSpaceState(str(tmp_path))
    state.record_high_water(SPACE, "a", HighWater(1, "ha"))
    state.store_ring(SPACE, {"epochs": [1, 2]})
    state.record_high_water(SPACE, "b", HighWater(5, "hb"))
    assert state.ring(SPACE) == {"epochs": [1, 2]}
    assert state.high_water(SPACE, "a") == HighWater(1, "ha")
    assert state.high_water(SPACE, "b") == HighWater(5, "hb")


def test_files_are_private(tmp_path):
    ConfigDirSpaceState(str(tmp_path)).store_ring(SPACE, {})
    assert (tmp_path / "spaces").stat().st_mode & 0o777 == 0o700
    assert (tmp_path / "spaces" / f"{SPACE}.json").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "space_id", ["", "..", "../x", "a/b", "a\\b", "a\0b", "x" * 129, ".hidden"]
)
def test_a_space_id_that_is_not_one_plain_name_is_refused(tmp_path, space_id):
    state = ConfigDirSpaceState(str(tmp_path))
    with pytest.raises(ConfigError):
        state.record_high_water(space_id, "tag", HighWater(1, "h"))
    with pytest.raises(ConfigError):
        state.high_water(space_id, "tag")
    assert not (tmp_path.parent / "x.json").exists()


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        "[]",
        '{"high_water": []}',
        '{"high_water": {"t": {"n": true, "version_hash": "h"}}}',
        '{"high_water": {}, "notices": []}',
        '{"high_water": {}, "notices": {"t": {}}}',
        '{"high_water": {}, "notices": {"t": [{"n": 1, "version_hash": "h"}]}}',
        '{"high_water": {}, "notices": {"t": [{"n": 1.5, "version_hash": "h", "author_kid": "k"}]}}',
    ],
)
def test_a_state_file_that_cannot_be_read_fails_closed_and_is_left_alone(tmp_path, body):
    spaces = tmp_path / "spaces"
    spaces.mkdir()
    path = spaces / f"{SPACE}.json"
    path.write_text(body)
    state = ConfigDirSpaceState(str(tmp_path))
    with pytest.raises(ConfigError):
        state.high_water(SPACE, "tag")
    with pytest.raises(ConfigError):
        state.record_high_water(SPACE, "tag", HighWater(1, "h"))
    assert path.read_text() == body


def test_a_state_file_without_notices_still_reads(tmp_path):
    spaces = tmp_path / "spaces"
    spaces.mkdir()
    (spaces / f"{SPACE}.json").write_text(
        '{"v":1,"high_water":{"tag":{"n":2,"version_hash":"h2"}},"ring":null}'
    )
    state = ConfigDirSpaceState(str(tmp_path))
    assert state.high_water(SPACE, "tag") == HighWater(2, "h2")
    assert state.notices(SPACE, "tag") == ()


def test_a_notice_survives_a_new_store_and_leaves_marks_and_ring_alone(tmp_path):
    state = ConfigDirSpaceState(str(tmp_path))
    state.record_high_water(SPACE, "tag", HighWater(1, "h1"))
    state.record_notice(SPACE, "tag", NoticeMark(4, "h4", "kid-x"))
    state.store_ring(SPACE, {"epochs": [1, 2]})

    again = ConfigDirSpaceState(str(tmp_path))
    assert again.notices(SPACE, "tag") == (NoticeMark(4, "h4", "kid-x"),)
    assert again.high_water(SPACE, "tag") == HighWater(1, "h1")
    assert again.ring(SPACE) == {"epochs": [1, 2]}


def test_an_emptied_notice_list_removes_its_key_from_the_file(tmp_path):
    state = ConfigDirSpaceState(str(tmp_path))
    mark = NoticeMark(4, "h4", "kid-x")
    state.record_notice(SPACE, "tag", mark)
    state.drop_notices(SPACE, "tag", [mark])

    assert "kid-x" not in (tmp_path / "spaces" / f"{SPACE}.json").read_text()


def test_concurrent_writers_do_not_lose_each_others_marks(tmp_path):
    state = ConfigDirSpaceState(str(tmp_path))
    tags = [f"tag{i}" for i in range(8)]
    threads = [
        threading.Thread(target=state.record_high_water, args=(SPACE, tag, HighWater(1, tag)))
        for tag in tags
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert [state.high_water(SPACE, tag) for tag in tags] == [HighWater(1, tag) for tag in tags]
    assert not any(name.endswith(".lock") for name in os.listdir(Path(tmp_path) / "spaces"))
