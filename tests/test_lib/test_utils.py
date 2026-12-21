#!/usr/bin/env python3
"""Unit tests for utils.py."""
from unittest.mock import patch

import pytest

from rss2irc.lib import CachedData
from rss2irc.lib import utils
from rss2irc.lib.exceptions import CacheWriteError


@pytest.mark.parametrize(
    "new_rc,old_rc,expected",
    [
        (0, 0, 0),
        (0, 1, 1),
        (1, 1, 1),
        (1, 0, 1),
        (2, 1, 2),
        (1, 2, 2),
        (-1, 0, 0),
    ],
)
def test_escalate_retcode(new_rc, old_rc, expected):
    """Test that escalate_retcode() works as expected."""
    result = utils.escalate_retcode(new_rc, old_rc)
    assert result == expected


@pytest.mark.parametrize(
    "retcode,mask,expected",
    [
        (0, False, 0),
        (0, True, 0),
        (1, False, 1),
        (1, True, 0),
        (20, False, 20),
        (20, True, 0),
    ],
)
def test_mask_retcode(retcode, mask, expected):
    """Test that mask_retcode() works as expected."""
    result = utils.mask_retcode(retcode, mask)
    assert result == expected


def test_wrap_write_cache(fixture_cache_file):
    """Test happy path in wrap_write_cache_exception()."""
    cache = CachedData()
    result = utils.wrap_write_cache(cache, fixture_cache_file)

    assert result == 0


@patch("rss2irc.lib.utils.write_cache")
def test_wrap_write_cache_exception(mock_write_cache, caplog):
    """Test exception handling in wrap_write_cache_exception()."""
    expected_record = (
        "rss2irc.lib.utils",
        40,
        "Failed to write data into cache file '/path/does/not/exist'.",
    )
    cache = CachedData()
    cache_file = "/path/does/not/exist"
    mock_write_cache.side_effect = CacheWriteError("pytest")

    result = utils.wrap_write_cache(cache, cache_file)

    assert result == 1
    assert expected_record in caplog.record_tuples
