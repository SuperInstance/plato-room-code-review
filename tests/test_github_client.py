"""Tests for the GitHub API client.

The client talks to two kinds of endpoint: JSON ones, and the diff
endpoint, which answers with the diff itself as plain text. Both have to
come back intact.
"""

from __future__ import annotations

import io

import pytest

from plato_room_code_review import github_client
from plato_room_code_review.github_client import GitHubClient


class FakeResponse:
    def __init__(self, body: bytes, status: int = 200):
        self._body = body
        self.status = status
        self.headers = {"X-RateLimit-Remaining": "4999"}

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def fake_urlopen(monkeypatch):
    def install(body: bytes, status: int = 200):
        def _open(req, *args, **kwargs):
            return FakeResponse(body, status)

        monkeypatch.setattr(github_client, "urlopen", _open)

    return install


class TestRequest:
    def test_json_endpoint_is_parsed(self, fake_urlopen):
        fake_urlopen(b'{"state": "open"}')
        client = GitHubClient(token="t")
        assert client._request("GET", "/repos/o/r") == {"state": "open"}

    def test_plain_text_endpoint_comes_back_as_text(self, fake_urlopen):
        """The diff endpoint answers with the diff, not with JSON."""
        diff = b"diff --git a/x b/x" + bytes([10]) + b"+hello" + bytes([10])
        fake_urlopen(diff)
        client = GitHubClient(token="t")
        result = client._request(
            "GET", "/repos/o/r/pulls/1", accept="application/vnd.github.v3.diff"
        )
        assert result == diff.decode("utf-8")

    def test_no_content_returns_an_empty_dict(self, fake_urlopen):
        fake_urlopen(b"", status=204)
        client = GitHubClient(token="t")
        assert client._request("DELETE", "/repos/o/r") == {}


class TestFetchPrDiff:
    def test_the_diff_is_returned_verbatim(self, fake_urlopen):
        diff = b"diff --git a/x b/x" + bytes([10]) + b"+hello" + bytes([10])
        fake_urlopen(diff)
        client = GitHubClient(token="t")
        assert client.fetch_pr_diff("o", "r", 1) == diff.decode("utf-8")

    def test_without_a_token_it_falls_back_to_the_sample(self):
        client = GitHubClient(token="")
        assert isinstance(client.fetch_pr_diff("o", "r", 1), str)
