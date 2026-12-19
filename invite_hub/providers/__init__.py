from __future__ import annotations

from typing import Any

import httpx

from .base import Code, HttpProvider, Library, NewUser, RemoteUser, Result, Step, TestReport
from .immich import ImmichProvider
from .jellyfin import JellyfinProvider
from .navidrome import NavidromeProvider
from .nextcloud import NextcloudProvider

PROVIDERS: dict[str, type[HttpProvider]] = {
    p.kind: p for p in (JellyfinProvider, NavidromeProvider, NextcloudProvider, ImmichProvider)
}


def make_provider(
    kind: str, url: str, credentials: dict[str, Any], transport: httpx.AsyncBaseTransport | None = None
) -> HttpProvider:
    return PROVIDERS[kind](url, credentials, transport=transport)


__all__ = [
    "PROVIDERS",
    "Code",
    "HttpProvider",
    "Library",
    "NewUser",
    "RemoteUser",
    "Result",
    "Step",
    "TestReport",
    "make_provider",
]
