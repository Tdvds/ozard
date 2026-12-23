"""Provider interface, typed results, HTTP call classification and the retry policy."""

from __future__ import annotations

import asyncio
import contextvars
import secrets
import socket
import ssl
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, ClassVar
from urllib.parse import urlsplit

import httpx

from ..redact import redact


class Code(StrEnum):
    OK = "ok"
    AUTH_FAILED = "auth_failed"  # wrong credentials (HTTP 401, Subsonic 40/44)
    LOCKED_OUT = "locked_out"  # provider is throttling this IP (HTTP 429)
    NOT_ADMIN = "not_admin"  # authenticated, but lacks admin role / permission (HTTP 403)
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"  # username/email already taken
    INVALID_INPUT = "invalid_input"  # rejected by provider validation (e.g. password policy)
    DNS = "dns"
    REFUSED = "refused"
    TLS = "tls"
    TIMEOUT = "timeout"
    NETWORK = "network"
    HTTP_ERROR = "http_error"  # unexpected HTTP status
    PROTOCOL = "protocol"  # response is not what this provider's API returns
    UNSUPPORTED = "unsupported"


AUTH_CODES = {Code.AUTH_FAILED, Code.LOCKED_OUT, Code.NOT_ADMIN}
RETRYABLE = {Code.TIMEOUT, Code.REFUSED, Code.NETWORK}
IDEMPOTENT = {"GET", "HEAD", "PUT", "DELETE"}


class ProviderError(Exception):
    def __init__(self, code: Code, message: str = "", status: int | None = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.status = status


@dataclass
class Result[T]:
    ok: bool
    value: T | None = None
    code: Code = Code.OK
    message: str = ""  # provider's own message, already redacted
    status: int | None = None

    @staticmethod
    def success(value: T | None = None) -> Result[T]:
        return Result(ok=True, value=value)

    @staticmethod
    def fail(err: ProviderError) -> Result[T]:
        return Result(ok=False, code=err.code, message=redact(err.message)[:500], status=err.status)


@dataclass
class Step:
    name: str  # connect | authenticate | admin | create | delete
    ok: bool
    code: Code = Code.OK
    message: str = ""
    status: int | None = None


@dataclass
class TestReport:
    steps: list[Step] = field(default_factory=list)
    version: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.steps) and all(s.ok for s in self.steps)


@dataclass
class RemoteUser:
    id: str
    username: str
    email: str | None = None
    disabled: bool = False
    is_admin: bool = False


@dataclass
class Library:
    id: str
    name: str


@dataclass
class NewUser:
    username: str
    password: str
    email: str | None = None
    # per-server invite settings: libraries, is_admin, remote_access, hidden
    settings: dict[str, Any] = field(default_factory=dict)


# Every HTTP call appends a redacted one-line summary here; provisioning stores it in the audit log.
trace: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar("trace", default=None)


def _record(line: str) -> None:
    t = trace.get()
    if t is not None:
        t.append(redact(line))


def classify_exception(exc: BaseException) -> ProviderError:
    """Bug 8: tell DNS, TCP refused, TLS, timeout and other network errors apart."""
    if isinstance(exc, httpx.TimeoutException):
        return ProviderError(Code.TIMEOUT, str(exc) or "timed out")
    chain: list[BaseException] = []
    e: BaseException | None = exc
    todo: list[BaseException] = [exc]
    while todo:
        e = todo.pop()
        if e is None or e in chain:
            continue
        chain.append(e)
        todo += [x for x in (e.__cause__, e.__context__) if x is not None]
        if isinstance(e, BaseExceptionGroup):  # anyio happy-eyeballs groups per-address errors
            todo += list(e.exceptions)
    for e in chain:
        if isinstance(e, socket.gaierror):
            return ProviderError(Code.DNS, str(e))
        if isinstance(e, ConnectionRefusedError):
            return ProviderError(Code.REFUSED, str(e))
        if isinstance(e, ssl.SSLError):
            return ProviderError(Code.TLS, str(e))
    text = " ".join(str(e) for e in chain).lower()
    if any(s in text for s in ("name or service not known", "nodename nor servname", "getaddrinfo", "no address")):
        return ProviderError(Code.DNS, str(exc))
    # anyio reports "All connection attempts failed" when every resolved address refused the connection.
    if "refused" in text or "errno 111" in text or "10061" in text or "all connection attempts failed" in text:
        return ProviderError(Code.REFUSED, str(exc))
    if "ssl" in text or "certificate" in text or "tls" in text:
        return ProviderError(Code.TLS, str(exc))
    return ProviderError(Code.NETWORK, str(exc) or type(exc).__name__)


def status_error(resp: httpx.Response, message: str = "") -> ProviderError:
    s = resp.status_code
    msg = message or resp.text[:300]
    if s == 401:
        return ProviderError(Code.AUTH_FAILED, msg, s)
    if s == 403:
        return ProviderError(Code.NOT_ADMIN, msg, s)
    if s == 404:
        return ProviderError(Code.NOT_FOUND, msg, s)
    if s == 429:
        return ProviderError(Code.LOCKED_OUT, msg, s)
    return ProviderError(Code.HTTP_ERROR, msg, s)


Sleep = Callable[[float], Awaitable[None]]


class AuthFailureTracker:
    """Bug 4: notice repeated auth failures so the UI can say 'possibly locked out, wait 20 s'."""

    window = 20.0

    def __init__(self) -> None:
        self._fails: dict[str, list[float]] = {}

    def record(self, key: str, now: float | None = None) -> bool:
        """Record a failure; True if this is a repeat within the window."""
        now = time.monotonic() if now is None else now
        recent = [t for t in self._fails.get(key, []) if t > now - self.window] + [now]
        self._fails[key] = recent
        return len(recent) >= 2


auth_failures = AuthFailureTracker()


class HttpProvider:
    """Base for every provider: one place for timeouts, retries and error classification."""

    kind: ClassVar[str]
    FIELDS: ClassVar[list[tuple[str, str, bool]]] = []  # (credential field, label key, is secret)
    REQUIRES_EMAIL: ClassVar[bool] = False
    SUPPORTS_QUOTA: ClassVar[bool] = False  # settings["quota_bytes"] is applied on create
    TIMEOUT = httpx.Timeout(15.0, connect=5.0)
    MAX_ATTEMPTS = 3
    BACKOFF = 0.5

    def __init__(
        self,
        url: str,
        credentials: dict[str, Any],
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Sleep | None = None,
    ) -> None:
        self.base = url.rstrip("/")
        self.creds = credentials
        self._transport = transport
        self._sleep = sleep

    def _client(self) -> httpx.AsyncClient:
        # httpx never retries by itself; retries live only in request() below.
        return httpx.AsyncClient(timeout=self.TIMEOUT, transport=self._transport, follow_redirects=False)

    async def request(self, method: str, path: str, **kw: Any) -> httpx.Response:
        """One HTTP call. Network errors on idempotent methods back off and retry; nothing else does."""
        attempts = self.MAX_ATTEMPTS if method.upper() in IDEMPOTENT else 1
        url = self.base + path
        for attempt in range(1, attempts + 1):
            try:
                async with self._client() as c:
                    resp = await c.request(method, url, **kw)
                line = f"{method} {urlsplit(url).path} -> {resp.status_code}"
                if resp.status_code >= 400:  # keep the provider's reason; _record redacts secrets
                    line += f" {' '.join(resp.text.split())[:160]}"
                _record(line)
                return resp
            except httpx.HTTPError as exc:
                err = classify_exception(exc)
                _record(f"{method} {urlsplit(url).path} -> {err.code}")
                if err.code not in RETRYABLE or attempt == attempts:
                    raise err from exc
                await (self._sleep or asyncio.sleep)(self.BACKOFF * 2 ** (attempt - 1))
        raise AssertionError("unreachable")

    def auth_failed(self, resp: httpx.Response | None = None, message: str = "") -> ProviderError:
        repeat = auth_failures.record(f"{self.kind}:{self.base}")
        msg = message or (resp.text[:200] if resp is not None else "")
        if repeat:
            msg = "repeated authentication failures: possibly locked out, wait 20 s. " + msg
        return ProviderError(Code.AUTH_FAILED, msg, resp.status_code if resp is not None else None)

    # ---- the Provider interface -------------------------------------------------------------

    async def test(self) -> TestReport:
        """Bug 6: authenticate, confirm admin, then create and delete a throwaway user."""
        report = TestReport()

        async def step(name: str, fn: Callable[[], Awaitable[Any]]) -> Any:
            try:
                value = await fn()
                report.steps.append(Step(name, True))
                return value
            except ProviderError as e:
                report.steps.append(Step(name, False, e.code, redact(e.message)[:300], e.status))
                raise

        try:
            report.version = await step("connect", self.server_version)
            await step("authenticate", self.authenticate)
            await step("admin", self.check_admin)
        except ProviderError:
            return report
        probe = NewUser(
            username=f"invitehub-test-{secrets.token_hex(4)}",
            password=secrets.token_urlsafe(24) + "aA1!",
            email=None,
        )
        probe.email = f"{probe.username}@invite-hub.invalid"
        created: str | None = None
        try:
            created = await step("create", lambda: self._create(probe))
        except ProviderError:
            pass
        finally:
            if created is not None:
                try:
                    await step("delete", lambda: self._delete(created))
                except ProviderError:
                    pass
        return report

    async def create_user(self, user: NewUser) -> Result[str]:
        return await self._wrap(self._create(user))

    async def disable_user(self, remote_id: str) -> Result[None]:
        return await self._wrap(self._disable(remote_id))

    async def enable_user(self, remote_id: str) -> Result[None]:
        return await self._wrap(self._enable(remote_id))

    async def delete_user(self, remote_id: str) -> Result[None]:
        return await self._wrap(self._delete(remote_id))

    async def set_password(self, remote_id: str, password: str) -> Result[None]:
        return await self._wrap(self._set_password(remote_id, password))

    async def list_users(self) -> Result[list[RemoteUser]]:
        return await self._wrap(self._list_users())

    async def list_libraries(self) -> Result[list[Library]]:
        return await self._wrap(self._list_libraries())

    async def find_user(self, username: str, email: str | None = None) -> Result[RemoteUser | None]:
        """Match on username, or on email for providers that identify users by email (Immich)."""

        async def go() -> RemoteUser | None:
            users = await self._list_users()
            if self.REQUIRES_EMAIL:
                key = (email or "").lower()
                return next((u for u in users if (u.email or "").lower() == key), None) if key else None
            key = username.lower()
            return next((u for u in users if u.username.lower() == key), None)

        return await self._wrap(go())

    async def verify_login(self, username: str, password: str) -> Result[None]:
        return await self._wrap(self._verify_login(username, password))

    @staticmethod
    async def _wrap[T](coro: Awaitable[T]) -> Result[T]:
        try:
            return Result.success(await coro)
        except ProviderError as e:
            return Result.fail(e)

    # ---- implemented per provider ------------------------------------------------------------

    async def server_version(self) -> str:
        raise NotImplementedError

    async def authenticate(self) -> None:
        raise NotImplementedError

    async def check_admin(self) -> None:
        raise NotImplementedError

    async def _create(self, user: NewUser) -> str:
        raise NotImplementedError

    async def _disable(self, remote_id: str) -> None:
        raise NotImplementedError

    async def _enable(self, remote_id: str) -> None:
        raise NotImplementedError

    async def _delete(self, remote_id: str) -> None:
        raise NotImplementedError

    async def _set_password(self, remote_id: str, password: str) -> None:
        raise NotImplementedError

    async def _list_users(self) -> list[RemoteUser]:
        raise NotImplementedError

    async def _list_libraries(self) -> list[Library]:
        return []

    async def _verify_login(self, username: str, password: str) -> None:
        raise NotImplementedError


def json_or_error(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError as e:
        raise ProviderError(
            Code.PROTOCOL,
            f"expected JSON, got {resp.headers.get('content-type', '?')} (HTTP {resp.status_code}); "
            "is the URL pointing at the right service?",
            resp.status_code,
        ) from e
