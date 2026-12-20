#!/usr/bin/env python3
"""Slack utility functions used in rss2irc."""
import logging
import os
import traceback
from typing import List

from slack_sdk import WebClient

from rss2irc.lib.exceptions import SlackTokenError

module_logger = logging.getLogger("rss2irc.lib.slack_utils")


def get_slack_token() -> str:
    """Get Slack token from ENV variable.

    :raises SlackTokenError: raised when env variable SLACK_TOKEN is not set
    """
    slack_token = os.environ.get("SLACK_TOKEN", None)
    if slack_token:
        return slack_token

    raise SlackTokenError("SLACK_TOKEN env variable must be set")


def get_slack_web_client(token: str, base_url: str, timeout: int) -> WebClient:
    """Return instance of Slack Web Client."""
    return WebClient(token, base_url=base_url, timeout=timeout)


def post_to_slack(
    msg_blocks: List,
    msg_as_text: str,
    slack_client: WebClient,
    slack_channel: str,
) -> None:
    """Post news to Slack channel."""
    try:
        module_logger.debug("Will post %s", repr(msg_blocks))
        # NOTE(zstyblik): "we highly recommended that you include text to
        # provide a fallback when using blocks."
        rsp = slack_client.chat_postMessage(
            channel=slack_channel,
            blocks=msg_blocks,
            text=msg_as_text,
        )
        module_logger.debug("Response from Slack: %s", rsp)
        if not rsp:
            raise ValueError("Slack response is not OK.")

        is_ok = rsp.get("ok", False)
        if not is_ok:
            raise ValueError("Slack response is not OK.")
    except ValueError:
        module_logger.debug(
            "Failed to post to Slack due to exception: %s",
            traceback.format_exc(),
        )
        raise
