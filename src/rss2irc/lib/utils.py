#!/usr/bin/env python3
"""Utility functions used in rss2irc."""
import logging
import pickle
import traceback
from typing import Dict

import requests

from . import CachedData
from .config_options import HTTP_TIMEOUT
from .exceptions import CacheReadError
from .exceptions import CacheWriteError
from .exceptions import EmptyResponseError
from .exceptions import NotModifiedError

module_logger = logging.getLogger("rss2irc.lib.utils")


def calc_log_level(count: int) -> int:
    """Return logging log level as int based on count."""
    log_level = 40 - max(count, 0) * 10
    log_level = max(log_level, 10)
    return log_level


def escalate_retcode(new_rc: int, old_rc: int) -> int:
    """Return retcode which is bigger."""
    retcode = old_rc
    if new_rc > old_rc:
        retcode = new_rc

    return retcode


def get_rss(
    url: str,
    timeout: int = HTTP_TIMEOUT,
    extra_headers: Dict = None,
) -> requests.models.Response:
    """Return body of given URL as a string.

    :raises EmptyResponseError: raised when HTTP rsp body is empty
    :raises NotModifiedError: raised when HTTP Status Code is 304
    :raises requests.exceptions.BaseHTTPError: raised when HTTP error occurs
    """
    user_agent = "rss2irc-script"
    headers = {
        "User-Agent": user_agent,
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        ),
    }
    if extra_headers:
        for key, value in extra_headers.items():
            headers[key] = value

    module_logger.debug("Make request at URL '%s'.", url)
    rsp = requests.get(url, timeout=timeout, headers=headers)
    module_logger.debug("Got HTTP Status Code '%i'.", rsp.status_code)
    rsp.raise_for_status()

    if rsp.status_code == 304:
        raise NotModifiedError

    if not rsp.text:
        raise EmptyResponseError

    return rsp


def mask_retcode(retcode: int, mask: bool) -> int:
    """Determine whether or not to mask error return code, if so mask it."""
    if mask:
        retcode = 0

    return retcode


def read_cache(cache_file: str) -> CachedData:
    """Read file with Py pickle in it.

    :raises CacheReadError: raised when unhandled exception occurs
    """
    if not cache_file:
        return CachedData()

    try:
        with open(cache_file, "rb") as fhandle:
            cache = pickle.load(fhandle)
    except FileNotFoundError:
        cache = CachedData()
        module_logger.warning("Cache file '%s' doesn't exist.", cache_file)
    except EOFError:
        # NOTE(zstyblik): occurred with empty file.
        cache = CachedData()
        module_logger.debug(
            "Cache file '%s' is probably empty: %s",
            cache_file,
            traceback.format_exc(),
        )
    except Exception as exception:
        raise CacheReadError from exception

    module_logger.debug("Cache: %s", cache)
    return cache


def wrap_read_cache(cache_file: str) -> CachedData | None:
    """Call read_cache() and return cached data or log error and return None."""
    cache = None
    try:
        cache = read_cache(cache_file)
    except CacheReadError:
        module_logger.exception(
            "Error while reading cache file '%s'.",
            cache_file,
        )
        cache = None

    return cache


def wrap_write_cache(cache: CachedData, cache_file: str) -> int:
    """Call write_cache() and return 0 on success or 1 on error."""
    retcode = 0
    try:
        write_cache(cache, cache_file)
    except CacheWriteError:
        module_logger.exception(
            "Failed to write data into cache file '%s'.",
            cache_file,
        )
        retcode = 1

    return retcode


def write_cache(data: CachedData, cache_file: str) -> None:
    """Dump data into file as a pickle.

    :raises CacheWriteError: raised when unhandled exception occurs
    """
    if not cache_file or data is None:
        return

    try:
        with open(cache_file, "wb") as fhandle:
            pickle.dump(data, fhandle, pickle.HIGHEST_PROTOCOL)
    except Exception as exception:
        raise CacheWriteError from exception
