#!/usr/bin/env python3
"""Unit tests for rss2irc.lib.slack_utils.py."""
from rss2irc.lib import slack_utils
from rss2irc.lib.exceptions import SlackTokenError


def test_get_slack_token(monkeypatch):
    """Test get_slack_token()."""
    monkeypatch.setenv("SLACK_TOKEN", "test")

    token = slack_utils.get_slack_token()
    assert token == "test"


def test_get_slack_token_no_token():
    """Test get_slack_token() when ENV variable is not set."""
    exception = None
    try:
        slack_utils.get_slack_token()
    except SlackTokenError as value_error:
        exception = value_error

    assert isinstance(exception, SlackTokenError) is True
    assert exception.args[0] == "SLACK_TOKEN env variable must be set"
