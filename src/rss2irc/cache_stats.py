#!/usr/bin/env python3
"""Cache stats tool.

2024/Jun/11 @ Zdenek Styblik <stybla@turnovfree.net>
"""
import argparse
import logging
import sys
import traceback
from dataclasses import dataclass
from datetime import datetime

from rss2irc import rss2irc
from rss2irc.lib import CachedData
from rss2irc.lib import utils

BUCKET_COUNT = 10
SERVICE = "cache-stats"


@dataclass
class Bucket:
    """Class represents a time range bucket."""

    ts_min: int
    ts_max: int
    count: int


def calc_distribution(cache: CachedData, buckets) -> int:
    """Calculate item distribution inside cache."""
    logger = logging.getLogger(SERVICE)
    keys = list(buckets.keys())
    error_cnt = 0
    for item in cache.items.values():
        try:
            timestamp = get_timestamp(item)
        except (KeyError, TypeError, ValueError):
            error_cnt += 1
            logger.debug("%s", traceback.format_exc())
            continue

        accounted = False
        for key in keys:
            if (
                timestamp >= buckets[key].ts_min
                and timestamp <= buckets[key].ts_max
            ):
                buckets[key].count += 1
                accounted = True

        if not accounted:
            logger.debug("Unaccounted key: %s", timestamp)
            error_cnt += 1

    return error_cnt


def get_timestamp(data) -> int:
    """Convert input data to int.

    :raises KeyError: raised when expected key is not found in data
    :raises TypeError: raised for unsupported data types
    :raises ValueError: raised when conversion of value to int fails
    """
    if isinstance(data, (int, float)):
        return int(data)
    elif isinstance(data, dict):
        if "expiration" not in data:
            raise KeyError("dict has no key 'expiration'")

        return int(data["expiration"])

    raise TypeError("unsupported type '{}'".format(type(data)))


def get_timestamp_minmax(cache: CachedData) -> (int, int, int):
    """Return timestamp min, max and no. of errors."""
    logger = logging.getLogger(SERVICE)
    ts_min = 99999999999
    ts_max = 0
    error_cnt = 0
    for item in cache.items.values():
        try:
            timestamp = get_timestamp(item)
        except (KeyError, TypeError, ValueError):
            error_cnt += 1
            logger.debug("%s", traceback.format_exc())
            continue

        ts_min = min(ts_min, timestamp)
        ts_max = max(ts_max, timestamp)

    return ts_min, ts_max, error_cnt


def generate_buckets(ts_min: int, ts_max: int, step: int):
    """Generate time range buckets."""
    logger = logging.getLogger(SERVICE)
    buckets = {}
    for i in range(0, BUCKET_COUNT):
        lower = ts_min + i * step
        if i != 0:
            # compensate for overlaps
            lower += 1

        higher = ts_min + (i + 1) * step
        if i + 1 == BUCKET_COUNT:
            # compensate for remainder
            higher = ts_max

        key = (lower, higher)
        buckets[key] = Bucket(ts_min=lower, ts_max=higher, count=0)
        logger.debug("%i:%s:%s", i, key, higher - lower)

    return buckets


def main():
    """Read cache file and print-out stats."""
    args = parse_args()
    logging.basicConfig(level=logging.INFO, stream=sys.stdout)
    logger = logging.getLogger(SERVICE)
    logger.setLevel(args.log_level)

    cache = rss2irc.read_cache(logger, args.cache_file)
    logger.info(
        "Number of items in cache '%s' is %d.",
        args.cache_file,
        len(cache.items),
    )
    print_cached_items_stats(cache)
    print_data_source_info(cache)
    logger.info("---")
    logger.info("All done.")
    sys.exit(0)


def print_cached_items_stats(cache: CachedData) -> None:
    """Printout stats about cached items."""
    logger = logging.getLogger(SERVICE)
    if not cache.items:
        logger.debug("No items in cache - nothing to do.")
        return

    ts_min, ts_max, error_cnt = get_timestamp_minmax(cache)
    ts_diff = ts_max - ts_min
    logger.info("Min timestamp %i", ts_min)
    logger.info("Max timestamp %i", ts_max)
    logger.info("Diff timestamp %i", ts_diff)
    logger.info("Error count: %i", error_cnt)
    if ts_diff == 0:
        logger.info("Cache distribution:")
        logger.info("---")
        logger.info("%s:%s%%", (ts_min, ts_max), 100)
        return

    if ts_diff < 0:
        raise ValueError("Timestamp diff cannot be less than 0")

    step = ts_diff // BUCKET_COUNT
    remainder = ts_diff % BUCKET_COUNT
    logger.info("Step: %s", step)
    logger.info("Remainder: %s", remainder)
    buckets = generate_buckets(ts_min, ts_max, step)
    error_cnt = calc_distribution(cache, buckets)
    logger.info("Error count: %i", error_cnt)
    logger.info("Cache distribution:")
    logger.info("---")
    item_cnt = len(cache.items)
    for key, value in buckets.items():
        pct = round(value.count / item_cnt * 100, 1)
        logger.info("%s:%s%%", key, pct)


def print_data_source_info(cache: CachedData) -> None:
    """Printout information about data sources."""
    logger = logging.getLogger(SERVICE)
    if not cache.data_sources:
        logger.debug("Cache has no data sources - nothing to printout.")
        return

    logger.info("---")
    for data_source in cache.data_sources.values():
        logger.info("Source URL: '%s'", data_source.url)
        try:
            last_used = datetime.fromtimestamp(data_source.last_used_ts)
            last_used_formatted = last_used.strftime("%Y-%m-%d")
        except Exception:
            last_used_formatted = "error"
            logger.exception(
                "Failed to convert '%s' to datetime due to exception.",
                data_source.last_used_ts,
            )

        logger.info("Last used: '%s'", last_used_formatted)
        logger.info("Error count: '%s'", data_source.http_error_count)


def parse_args() -> argparse.Namespace:
    """Return parsed CLI args."""
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--cache",
        dest="cache_file",
        type=str,
        default=None,
        required=True,
        help="File which contains cache.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Increase log level verbosity. Can be passed multiple times.",
    )
    args = parser.parse_args()
    args.log_level = utils.calc_log_level(args.verbose)
    args.log_level = min(args.log_level, logging.INFO)

    return args


if __name__ == "__main__":
    main()
