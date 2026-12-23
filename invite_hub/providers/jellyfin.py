"""Jellyfin 12.x with an admin API key."""

from __future__ import annotations

from typing import Any, ClassVar

import httpx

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

CLIENT = 'MediaBrowser Client="invite-hub", Device="invite-hub", DeviceId="invite-hub", Version="0.1.0"'


class JellyfinProvider(HttpProvider):
    kind: ClassVar[str] = "jellyfin"
    FIELDS: ClassVar[list[tuple[str, str, bool]]] = [("api_key", "field.jellyfin_api_key", True)]

    async def api(self, method: str, path: str, **kw: Any) -> httpx.Response:
        key = self.creds.get("api_key", "")
        if not key:
            raise ProviderError(Code.INVALID_INPUT, "an API key is required")
        # 12.x accepts only this header by default; X-Emby-Token is legacy (docs/providers.md).
        return await self.request(method, path, headers={"Authorization": f'MediaBrowser Token="{key}"'}, **kw)

    def _check(self, r: httpx.Response, *ok: int) -> httpx.Response:
        if r.status_code in ok:
            return r
        if r.status_code == 401:
            raise self.auth_failed(r, "Jellyfin rejected the API key")
        raise status_error(r)

    async def server_version(self) -> str:
        r = await self.request("GET", "/System/Info/Public")
        data = json_or_error(self._check(r, 200))
        if "jellyfin" not in str(data.get("ProductName", "")).lower():
            raise ProviderError(Code.PROTOCOL, f"this is {data.get('ProductName')!r}, not Jellyfin")
        return str(data.get("Version", ""))

    async def authenticate(self) -> None:
        self._check(await self.api("GET", "/System/Info"), 200)

    async def check_admin(self) -> None:
        r = await self.api("GET", "/Auth/Keys")  # requires elevation
        if r.status_code == 403:
            raise ProviderError(Code.NOT_ADMIN, "this token is not an administrator API key", 403)
        self._check(r, 200)

    async def _create(self, user: NewUser) -> str:
        r = await self.api("POST", "/Users/New", json={"Name": user.username, "Password": user.password})
        if r.status_code == 400 and "already exists" in r.text:
            raise ProviderError(Code.CONFLICT, f"username '{user.username}' already exists", 400)
        if r.status_code == 400:
            raise ProviderError(Code.INVALID_INPUT, r.text[:300], 400)
        uid = str(json_or_error(self._check(r, 200)).get("Id", ""))
        if not uid:
            raise ProviderError(Code.PROTOCOL, "create returned no Id")
        try:
            await self._update_policy(uid, self._policy_changes(user.settings))
        except ProviderError:
            await self._delete(uid)  # all-or-nothing: no half-configured user
            raise
        return uid

    @staticmethod
    def _policy_changes(s: dict[str, Any]) -> dict[str, Any]:
        libs = [str(x) for x in s.get("libraries") or []]
        return {
            "IsAdministrator": bool(s.get("is_admin", False)),
            "EnableRemoteAccess": bool(s.get("remote_access", True)),
            "IsHidden": bool(s.get("hidden", True)),
            "EnableAllFolders": not libs,
            "EnabledFolders": libs,
        }

    async def _update_policy(self, uid: str, changes: dict[str, Any]) -> None:
        # Omitted policy fields reset to defaults, so post back the full current policy.
        r = self._check(await self.api("GET", f"/Users/{uid}"), 200)
        policy = dict(json_or_error(r).get("Policy") or {})
        if not policy.get("AuthenticationProviderId"):
            raise ProviderError(Code.PROTOCOL, "user has no Policy.AuthenticationProviderId")
        policy.update(changes)
        self._check(await self.api("POST", f"/Users/{uid}/Policy", json=policy), 200, 204)

    async def _disable(self, remote_id: str) -> None:
        await self._update_policy(remote_id, {"IsDisabled": True})

    async def _enable(self, remote_id: str) -> None:
        await self._update_policy(remote_id, {"IsDisabled": False})

    async def _set_password(self, remote_id: str, password: str) -> None:
        # An API key has the administrator role, so no current password is needed. Signs the user out everywhere.
        r = await self.api("POST", "/Users/Password", params={"userId": remote_id}, json={"NewPw": password})
        self._check(r, 200, 204)

    async def _delete(self, remote_id: str) -> None:
        self._check(await self.api("DELETE", f"/Users/{remote_id}"), 200, 204, 404)

    async def _list_users(self) -> list[RemoteUser]:
        r = self._check(await self.api("GET", "/Users"), 200)
        return [
            RemoteUser(
                str(u["Id"]),
                u.get("Name", ""),
                None,
                bool((u.get("Policy") or {}).get("IsDisabled")),
                bool((u.get("Policy") or {}).get("IsAdministrator")),
            )
            for u in json_or_error(r)
        ]

    async def _list_libraries(self) -> list[Library]:
        r = self._check(await self.api("GET", "/Library/VirtualFolders"), 200)
        return [Library(str(x.get("ItemId")), x.get("Name", "")) for x in json_or_error(r)]

    async def _verify_login(self, username: str, password: str) -> None:
        r = await self.request(
            "POST",
            "/Users/AuthenticateByName",
            json={"Username": username, "Pw": password},
            headers={"Authorization": CLIENT},
        )
        self._check(r, 200)
