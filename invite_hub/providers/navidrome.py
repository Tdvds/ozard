"""Navidrome via its native REST API (Subsonic user management returns 501: bug 1)."""

from __future__ import annotations

from typing import Any, ClassVar

import httpx

from ..auth import random_password
from ..crypto import fingerprint
from .base import (
    Code,
    HttpProvider,
    Library,
    NewUser,
    ProviderError,
    RemoteUser,
    json_or_error,
    status_error,
)

HEADER = "X-ND-Authorization"


class NavidromeProvider(HttpProvider):
    kind: ClassVar[str] = "navidrome"
    # (field, label key, secret) - bug 2/3: separate username and password, labelled as such
    FIELDS: ClassVar[list[tuple[str, str, bool]]] = [
        ("username", "field.admin_username", False),
        ("password", "field.admin_password", True),
    ]
    # Shared across instances: every login counts toward Navidrome's 5-per-20s limit (bug 4).
    _tokens: ClassVar[dict[str, str]] = {}

    @property
    def _key(self) -> str:
        return f"{self.base}|{fingerprint(self.creds)}"

    async def server_version(self) -> str:
        # Missing-parameter ping: answered before authentication, so it never counts as a failed login.
        r = await self.request("GET", "/rest/ping", params={"f": "json"})
        try:
            body = r.json().get("subsonic-response", {})
        except ValueError:
            body = {}
        if body.get("type") not in (None, "navidrome"):
            raise ProviderError(Code.PROTOCOL, f"this is {body.get('type')}, not Navidrome", r.status_code)
        if not body:
            raise ProviderError(Code.PROTOCOL, "no Subsonic response at /rest/ping: is this Navidrome?", r.status_code)
        return str(body.get("serverVersion", ""))

    async def _login(self) -> dict[str, Any]:
        username, password = self.creds.get("username", ""), self.creds.get("password", "")
        if not username or not password:
            raise ProviderError(Code.INVALID_INPUT, "admin username and password are required")
        r = await self.request("POST", "/auth/login", json={"username": username, "password": password})
        if r.status_code == 401:
            raise self.auth_failed(r, "Navidrome rejected the username or password")
        if r.status_code != 200:
            raise status_error(r)
        data: dict[str, Any] = json_or_error(r)
        if "token" not in data:
            raise ProviderError(Code.PROTOCOL, "login response has no token")
        self._tokens[self._key] = data["token"]
        self._login_data = data
        return data

    async def authenticate(self) -> None:
        await self._login()

    async def check_admin(self) -> None:
        data = getattr(self, "_login_data", None) or await self._login()
        if not data.get("isAdmin"):
            raise ProviderError(Code.NOT_ADMIN, f"'{data.get('username')}' is not a Navidrome admin")

    async def api(self, method: str, path: str, **kw: Any) -> httpx.Response:
        """Native API call with the cached JWT; logs in once if there is none or it expired."""
        for fresh in (False, True):
            token = self._tokens.get(self._key)
            if token is None or fresh:
                await self._login()
                token = self._tokens[self._key]
            r = await self.request(method, path, headers={HEADER: f"Bearer {token}"}, **kw)
            if new := r.headers.get(HEADER):
                self._tokens[self._key] = new.removeprefix("Bearer ").strip()
            if r.status_code != 401 or fresh:
                return r
            self._tokens.pop(self._key, None)
        raise AssertionError("unreachable")

    async def _create(self, user: NewUser) -> str:
        if not user.password:
            raise ProviderError(Code.INVALID_INPUT, "a password is required")
        s = user.settings
        is_admin = bool(s.get("is_admin"))
        body = {
            "userName": user.username,
            "name": user.username,
            "email": user.email or "",
            "password": user.password,
            "isAdmin": is_admin,
        }
        r = await self.api("POST", "/api/user", json=body)
        if r.status_code == 400 and "unique" in r.text:
            raise ProviderError(Code.CONFLICT, f"username '{user.username}' already exists", 400)
        if r.status_code != 200:
            raise status_error(r)
        uid = str(json_or_error(r).get("id", ""))
        if not uid:
            raise ProviderError(Code.PROTOCOL, "create returned no id")
        libs = [int(x) for x in s.get("libraries") or []]
        if libs and not is_admin:
            r = await self.api("PUT", f"/api/user/{uid}/library", json={"libraryIds": libs})
            if r.status_code != 200:
                err = status_error(r, f"setting libraries failed: {r.text[:200]}")
                await self._delete(uid)  # keep create all-or-nothing
                raise err
        return uid

    async def _get(self, remote_id: str) -> dict[str, Any]:
        r = await self.api("GET", f"/api/user/{remote_id}")
        if r.status_code != 200:
            raise status_error(r)
        data: dict[str, Any] = json_or_error(r)
        return data

    async def _disable(self, remote_id: str) -> None:
        # Navidrome has no disabled flag (see docs/providers.md): lock the account with an unknown password.
        await self._set_password(remote_id, random_password())

    async def _set_password(self, remote_id: str, password: str) -> None:
        user = await self._get(remote_id)
        user["password"] = password
        r = await self.api("PUT", f"/api/user/{remote_id}", json=user)  # PUT replaces the whole object
        if r.status_code != 200:
            raise status_error(r)

    async def _enable(self, remote_id: str) -> None:
        raise ProviderError(
            Code.UNSUPPORTED,
            "Navidrome has no disabled flag; the account was locked by replacing its password. "
            "Set a new password in Navidrome, or delete the account and send a new invite.",
        )

    async def _delete(self, remote_id: str) -> None:
        r = await self.api("DELETE", f"/api/user/{remote_id}")
        if r.status_code not in (200, 204, 404):  # 404: already gone, which is what we want
            raise status_error(r)

    async def _list_users(self) -> list[RemoteUser]:
        r = await self.api("GET", "/api/user", params={"_start": 0, "_end": 10000})
        if r.status_code != 200:
            raise status_error(r)
        return [
            RemoteUser(str(u["id"]), u.get("userName", ""), u.get("email") or None, False, bool(u.get("isAdmin")))
            for u in json_or_error(r)
        ]

    async def _list_libraries(self) -> list[Library]:
        r = await self.api("GET", "/api/library")
        if r.status_code != 200:
            raise status_error(r)
        return [Library(str(x["id"]), x.get("name", "")) for x in json_or_error(r)]

    async def _verify_login(self, username: str, password: str) -> None:
        r = await self.request("POST", "/auth/login", json={"username": username, "password": password})
        if r.status_code == 401:
            raise self.auth_failed(r)
        if r.status_code != 200:
            raise status_error(r)
