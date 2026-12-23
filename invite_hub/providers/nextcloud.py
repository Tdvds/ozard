"""Nextcloud via the OCS Provisioning API (v2 endpoints, so HTTP status mirrors the OCS status)."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import quote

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

OCS = "/ocs/v2.php/cloud"
HEADERS = {"OCS-APIRequest": "true", "Accept": "application/json"}

# addUser meta codes (apps/provisioning_api UsersController)
CREATE_ERRORS = {
    102: Code.CONFLICT,
    101: Code.INVALID_INPUT,
    104: Code.INVALID_INPUT,
    107: Code.INVALID_INPUT,  # password policy: the message says what is wrong
    108: Code.INVALID_INPUT,
    110: Code.INVALID_INPUT,
}


class NextcloudProvider(HttpProvider):
    kind: ClassVar[str] = "nextcloud"
    FIELDS: ClassVar[list[tuple[str, str, bool]]] = [
        ("username", "field.admin_username", False),
        ("password", "field.app_password", True),
    ]
    SUPPORTS_QUOTA: ClassVar[bool] = True

    async def ocs(self, method: str, path: str, auth: tuple[str, str] | None = None, **kw: Any) -> httpx.Response:
        auth = auth or (self.creds.get("username", ""), self.creds.get("password", ""))
        if not all(auth):
            raise ProviderError(Code.INVALID_INPUT, "admin username and app password are required")
        r = await self.request(method, OCS + path, auth=auth, headers=HEADERS, **kw)
        if r.status_code == 401:
            raise self.auth_failed(r, "Nextcloud rejected the username or app password")
        return r

    @staticmethod
    def _meta(r: httpx.Response) -> tuple[int, str, Any]:
        body = json_or_error(r)
        ocs = body.get("ocs", {}) if isinstance(body, dict) else {}
        meta = ocs.get("meta", {})
        return int(meta.get("statuscode", 0) or 0), str(meta.get("message") or ""), ocs.get("data")

    def _ok(self, r: httpx.Response) -> Any:
        code, msg, data = self._meta(r)
        if r.status_code == 200 and code in (100, 200):
            return data
        raise status_error(r, msg or f"OCS status {code}")

    async def server_version(self) -> str:
        r = await self.request("GET", "/status.php")
        data = json_or_error(r)
        if not isinstance(data, dict) or "versionstring" not in data:
            raise ProviderError(Code.PROTOCOL, "no Nextcloud status.php here", r.status_code)
        if not data.get("installed"):
            raise ProviderError(Code.PROTOCOL, "Nextcloud is not installed yet")
        return str(data["versionstring"])

    async def authenticate(self) -> None:
        self._me = self._ok(await self.ocs("GET", "/user"))

    async def check_admin(self) -> None:
        me = getattr(self, "_me", None)
        if me is None:
            await self.authenticate()
            me = self._me
        if "admin" not in (me or {}).get("groups", []):
            raise ProviderError(Code.NOT_ADMIN, f"'{(me or {}).get('id')}' is not in the Nextcloud admin group")

    async def _create(self, user: NewUser) -> str:
        form: dict[str, str | list[str]] = {
            "userid": user.username,
            "password": user.password,
            "displayName": user.username,
            "groups[]": [str(g) for g in user.settings.get("libraries") or []],
        }
        if user.email:
            form["email"] = user.email
        if quota := user.settings.get("quota_bytes"):
            form["quota"] = str(int(quota))  # bytes; omitted = Nextcloud's default quota
        r = await self.ocs("POST", "/users", data=form)
        code, msg, data = self._meta(r)
        if r.status_code == 200 and code in (100, 200):
            uid = str((data or {}).get("id") or user.username)
            if user.settings.get("is_admin"):
                self._ok(await self.ocs("POST", f"/users/{quote(uid)}/groups", data={"groupid": "admin"}))
            return uid
        self._check_403(r)
        if code in CREATE_ERRORS:
            raise ProviderError(CREATE_ERRORS[code], msg or f"OCS status {code}", r.status_code)
        raise status_error(r, msg)

    @staticmethod
    def _check_403(r: httpx.Response) -> None:
        if r.status_code == 403:
            raise ProviderError(
                Code.NOT_ADMIN,
                "Nextcloud refused (403). The account needs to be an admin; if it is, this Nextcloud may "
                "require password confirmation: try the admin's login password instead of an app password.",
                403,
            )

    async def _set_password(self, remote_id: str, password: str) -> None:
        r = await self.ocs("PUT", f"/users/{quote(remote_id)}", data={"key": "password", "value": password})
        self._check_403(r)
        code, msg, _ = self._meta(r)
        if code in (101, 107):  # too long, or the password policy: the message says what is wrong
            raise ProviderError(Code.INVALID_INPUT, msg, r.status_code)
        self._ok(r)

    async def _put(self, path: str) -> None:
        r = await self.ocs("PUT", path)
        if r.status_code == 404:
            raise ProviderError(Code.NOT_FOUND, "user not found", 404)
        self._ok(r)

    async def _disable(self, remote_id: str) -> None:
        await self._put(f"/users/{quote(remote_id)}/disable")

    async def _enable(self, remote_id: str) -> None:
        await self._put(f"/users/{quote(remote_id)}/enable")

    async def _delete(self, remote_id: str) -> None:
        r = await self.ocs("DELETE", f"/users/{quote(remote_id)}")
        if r.status_code != 404:  # already gone is fine
            self._ok(r)

    async def _list_users(self) -> list[RemoteUser]:
        data = self._ok(await self.ocs("GET", "/users/details"))
        users = (data or {}).get("users", {})
        return [
            RemoteUser(
                str(u.get("id", uid)),
                str(u.get("id", uid)),
                u.get("email") or None,
                not u.get("enabled", True),
                "admin" in (u.get("groups") or []),
            )
            for uid, u in (users.items() if isinstance(users, dict) else [])
        ]

    async def _list_libraries(self) -> list[Library]:
        data = self._ok(await self.ocs("GET", "/groups"))
        return [Library(g, g) for g in (data or {}).get("groups", []) if g != "admin"]

    async def _verify_login(self, username: str, password: str) -> None:
        self._ok(await self.ocs("GET", "/user", auth=(username, password)))
