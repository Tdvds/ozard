"""Immich 4.x with a permission-scoped API key. Users are identified by email, not username."""

from __future__ import annotations

from typing import Any, ClassVar

import httpx

from .base import (
    Code,
    HttpProvider,
    NewUser,
    ProviderError,
    RemoteUser,
    json_or_error,
    status_error,
)

PERMISSIONS = ("user.read", "adminUser.create", "adminUser.read", "adminUser.update", "adminUser.delete")


class ImmichProvider(HttpProvider):
    kind: ClassVar[str] = "immich"
    FIELDS: ClassVar[list[tuple[str, str, bool]]] = [("api_key", "field.immich_api_key", True)]
    REQUIRES_EMAIL: ClassVar[bool] = True
    SUPPORTS_QUOTA: ClassVar[bool] = True

    async def api(self, method: str, path: str, **kw: Any) -> httpx.Response:
        key = self.creds.get("api_key", "")
        if not key:
            raise ProviderError(Code.INVALID_INPUT, "an API key is required")
        r = await self.request(method, "/api" + path, headers={"x-api-key": key}, **kw)
        if r.status_code == 401:
            raise self.auth_failed(r, "Immich rejected the API key")
        if r.status_code == 403:
            msg = str(json_or_error(r).get("message", "")) if r.content else ""
            raise ProviderError(
                Code.NOT_ADMIN,
                f"{msg or 'forbidden'}. The key's owner must be an admin and the key needs: {', '.join(PERMISSIONS)}",
                403,
            )
        return r

    def _ok(self, r: httpx.Response, *ok: int) -> Any:
        if r.status_code in ok:
            return json_or_error(r) if r.content else None
        raise status_error(r)

    async def server_version(self) -> str:
        r = await self.request("GET", "/api/server/version")
        data = json_or_error(r)
        if r.status_code != 200 or not isinstance(data, dict) or "major" not in data:
            raise ProviderError(Code.PROTOCOL, "no Immich server at this URL", r.status_code)
        return f"{data['major']}.{data.get('minor', 0)}.{data.get('patch', 0)}"

    async def authenticate(self) -> None:
        self._me = self._ok(await self.api("GET", "/users/me"), 200)

    async def check_admin(self) -> None:
        me = getattr(self, "_me", None)
        if me is None:
            await self.authenticate()
            me = self._me
        if not (me or {}).get("isAdmin"):
            raise ProviderError(Code.NOT_ADMIN, "this API key belongs to a user who is not an Immich admin")
        self._ok(await self.api("GET", "/admin/users"), 200)  # proves adminUser.read

    async def _create(self, user: NewUser) -> str:
        if not user.email:
            raise ProviderError(Code.INVALID_INPUT, "Immich needs an email address")
        body = {
            "email": user.email,
            "name": user.username,
            "password": user.password,
            "isAdmin": bool(user.settings.get("is_admin")),
            "shouldChangePassword": False,
            "notify": False,
            "quotaSizeInBytes": user.settings.get("quota_bytes"),  # None = unlimited
        }
        r = await self.api("POST", "/admin/users", json=body)
        if r.status_code == 400:
            msg = str(json_or_error(r).get("message", r.text[:200]))
            code = Code.CONFLICT if "not available" in msg.lower() else Code.INVALID_INPUT
            raise ProviderError(code, msg, 400)
        return str(self._ok(r, 200, 201)["id"])

    async def _disable(self, remote_id: str) -> None:
        # No disable flag in Immich: soft delete, restorable until user.deleteDelay (default 7 days).
        self._ok(await self.api("DELETE", f"/admin/users/{remote_id}", json={"force": False}), 200, 204)

    async def _enable(self, remote_id: str) -> None:
        self._ok(await self.api("POST", f"/admin/users/{remote_id}/restore"), 200, 201)

    async def _set_password(self, remote_id: str, password: str) -> None:
        # PUT works on every version; 4.x also has PATCH and plans to drop PUT in 5.x.
        body = {"password": password, "shouldChangePassword": False}
        self._ok(await self.api("PUT", f"/admin/users/{remote_id}", json=body), 200)

    async def _delete(self, remote_id: str) -> None:
        r = await self.api("DELETE", f"/admin/users/{remote_id}", json={"force": True})
        if r.status_code in (200, 204, 404):
            return
        if r.status_code == 400:
            # Immich answers 400 "User not found" for a soft-deleted ("disabled") user, and for one that
            # is gone. Gone is what we want; a soft-deleted user is restored first, then removed for good.
            current = next((u for u in await self._list_users() if u.id == remote_id), None)
            if current is None:
                return
            if current.disabled:
                await self._enable(remote_id)
                r = await self.api("DELETE", f"/admin/users/{remote_id}", json={"force": True})
        self._ok(r, 200, 204)

    async def _list_users(self) -> list[RemoteUser]:
        data = self._ok(await self.api("GET", "/admin/users", params={"withDeleted": "true"}), 200)
        return [
            RemoteUser(
                str(u["id"]), u.get("name", ""), u.get("email"), bool(u.get("deletedAt")), bool(u.get("isAdmin"))
            )
            for u in data or []
        ]

    async def _verify_login(self, username: str, password: str) -> None:
        r = await self.request("POST", "/api/auth/login", json={"email": username, "password": password})
        if r.status_code == 401:
            raise self.auth_failed(r)
        self._ok(r, 200, 201)
