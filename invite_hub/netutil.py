"""Bug 9: X-Forwarded-* is honoured only from TRUSTED_PROXIES; rate limits use the real client IP."""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from .config import Network

log = logging.getLogger("invite_hub.proxy")

Scope = MutableMapping[str, Any]
ASGIApp = Callable[[Scope, Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]], Awaitable[None]]


def _ip(s: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(s.strip())
    except ValueError:
        return None


def is_trusted(addr: str, trusted: tuple[Network, ...]) -> bool:
    ip = _ip(addr)
    return ip is not None and any(ip in n for n in trusted)


def resolve_client(
    peer: str, headers: dict[str, str], trusted: tuple[Network, ...]
) -> tuple[str, str | None, str | None]:
    """Return (client_ip, scheme, host). scheme/host are None when headers must be ignored."""
    if not is_trusted(peer, trusted):
        return peer, None, None
    client = peer
    # Walk right to left: the right-most untrusted address is the real client.
    for hop in reversed([h.strip() for h in headers.get("x-forwarded-for", "").split(",") if h.strip()]):
        if _ip(hop) is None:
            break
        client = hop
        if not is_trusted(hop, trusted):
            break
    proto = headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() or None
    host = headers.get("x-forwarded-host", "").split(",")[0].strip() or None
    return client, proto if proto in ("http", "https") else None, host


class ProxyHeadersMiddleware:
    def __init__(self, app: ASGIApp, trusted: tuple[Network, ...]) -> None:
        self.app = app
        self.trusted = trusted
        self._seen = 0
        self._all_private = True
        self._warned = False

    async def __call__(self, scope: Scope, receive: Any, send: Any) -> None:
        if scope["type"] in ("http", "websocket") and scope.get("client"):
            peer = scope["client"][0]
            headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
            client, proto, host = resolve_client(peer, headers, self.trusted)
            scope["client"] = (client, scope["client"][1])
            if proto:
                scope["scheme"] = proto
            if host:
                scope["headers"] = [(k, v) for k, v in scope["headers"] if k != b"host"] + [(b"host", host.encode())]
            self._check_private(client)
        await self.app(scope, receive, send)

    def _check_private(self, client: str) -> None:
        if self._warned or self.trusted:
            return
        ip = _ip(client)
        self._seen += 1
        self._all_private &= bool(ip and (ip.is_private or ip.is_loopback))
        if self._seen >= 20:
            self._warned = True
            if self._all_private:
                log.warning(
                    "Every request so far came from a private IP and TRUSTED_PROXIES is empty. "
                    "If a reverse proxy sits in front of invite-hub, set TRUSTED_PROXIES to its "
                    "address, or all clients share one rate-limit bucket."
                )
