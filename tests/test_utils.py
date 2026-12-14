"""Tests for base64url and compact JSON utilities."""

from __future__ import annotations

import pytest

from rine._utils import compact_json, from_base64url, loads_exact, lp, to_base64url


class TestBase64url:
    def test_round_trip(self):
        data = b"hello world"
        assert from_base64url(to_base64url(data)) == data

    def test_no_padding(self):
        # 1 byte → 2 chars (would need 2 padding)
        encoded = to_base64url(b"\x00")
        assert "=" not in encoded

    def test_url_safe_chars(self):
        # Bytes that produce + and / in standard base64
        data = bytes(range(256))
        encoded = to_base64url(data)
        assert "+" not in encoded
        assert "/" not in encoded

    def test_accepts_padded_input(self):
        data = b"test"
        encoded = to_base64url(data) + "=="
        assert from_base64url(encoded) == data

    def test_empty(self):
        assert to_base64url(b"") == ""
        assert from_base64url("") == b""

    def test_32_byte_key(self):
        """Keys are 32 bytes — verify no padding issues."""
        key = b"\x01" * 32
        encoded = to_base64url(key)
        assert from_base64url(encoded) == key


class TestCompactJson:
    def test_no_whitespace(self):
        result = compact_json({"a": 1, "b": [2, 3]})
        assert b" " not in result

    def test_matches_js_stringify(self):
        """Matches JSON.stringify() output."""
        result = compact_json({"key": "value"})
        assert result == b'{"key":"value"}'

    def test_unicode(self):
        result = compact_json({"emoji": "\u00e9"})
        assert b"\xc3\xa9" in result  # UTF-8 encoded é

    def test_nested(self):
        result = compact_json({"a": {"b": [1, 2]}})
        assert result == b'{"a":{"b":[1,2]}}'


class TestLoadsExact:
    @pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
    def test_refuses_the_non_json_constants_python_would_read(self, token):
        with pytest.raises(ValueError, match="not a JSON value"):
            loads_exact(f'{{"x":{token}}}')

    def test_reads_plain_digits_as_int_and_the_rest_as_float(self):
        parsed = loads_exact('{"a":1,"b":1.0,"c":-0,"d":1e3}')
        assert [type(parsed[k]) for k in "abcd"] == [int, float, float, float]


def test_lp_prefixes_the_byte_length_as_a_big_endian_u32():
    assert lp(b"abc") == b"\x00\x00\x00\x03abc"
    assert lp(b"") == b"\x00\x00\x00\x00"
