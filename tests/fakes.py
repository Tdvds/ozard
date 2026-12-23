"""In-process fakes of the four provider APIs, modelled on docs/providers.md.

They implement only what invite-hub calls, with the behaviours that caused the original bugs:
Navidrome's 5-logins-per-20s limit and 501 Subsonic user management, Jellyfin's full-policy POST,
Nextcloud OCS status codes, Immich email identity and soft delete.
"""

from __future__ import annotations

import itertools
import json
import time
import uuid
from typing import Any
from urllib.parse import parse_qs

import httpx

ADMIN = {"username": "nd-boss", "password": "nd-secret-pw"}  # deliberately not "admin" (bug 2)


def j(status: int, body: Any = None, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status, json=body if body is not None else {}, headers=headers)


class Fake:
    host = ""

    def __init__(self) -> None:
        self.users: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []
        self.down = False
        self.slow = False
        self.dns_fail = False

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, req.url.path))
        if self.dns_fail:
            import socket

            try:
                raise socket.gaierror(-2, "Name or service not known")
            except socket.gaierror as e:
                raise httpx.ConnectError("[Errno -2] Name or service not known", request=req) from e
        if self.down:
            try:
                raise ConnectionRefusedError(111, "Connection refused")
            except ConnectionRefusedError as e:
                raise httpx.ConnectError("[Errno 111] Connection refused", request=req) from e
        if self.slow:
            raise httpx.ReadTimeout("timed out", request=req)
        return self.handle(req)

    def handle(self, req: httpx.Request) -> httpx.Response:
        raise NotImplementedError

    def count(self, method: str, path: str) -> int:
        return sum(1 for c in self.calls if c == (method, path))


class FakeNavidrome(Fake):
    host = "navidrome.test"

    def __init__(self) -> None:
        super().__init__()
        self.accounts = {ADMIN["username"]: {"password": ADMIN["password"], "isAdmin": True}}
        self.logins: list[float] = []
        self.tokens: dict[str, str] = {}
        self.ids = itertools.count(1)
        self.libraries = [{"id": 1, "name": "Music"}, {"id": 2, "name": "Audiobooks"}]
        self.user_libs: dict[str, list[int]] = {}

    def handle(self, req: httpx.Request) -> httpx.Response:
        p, m = req.url.path, req.method
        if p.startswith("/rest/"):
            if p.removeprefix("/rest/").removesuffix(".view") in ("createUser", "deleteUser", "updateUser"):
                return httpx.Response(501, text="Not implemented")
            return j(
                200,
                {
                    "subsonic-response": {
                        "status": "failed",
                        "version": "1.16.1",
                        "type": "navidrome",
                        "serverVersion": "0.65.0",
                        "error": {"code": 10},
                    }
                },
            )
        if p == "/auth/login":
            now = time.monotonic()
            self.logins = [t for t in self.logins if t > now - 20] + [now]
            if len(self.logins) > 5:  # counts every login, successful or not
                return httpx.Response(429, text="Too Many Requests", headers={"Retry-After": "20"})
            body = json.loads(req.content)
            acct = self.accounts.get(body.get("username", ""))
            if not acct or acct["password"] != body.get("password"):
                return j(401, {"error": "Invalid username or password"})
            tok = uuid.uuid4().hex
            self.tokens[tok] = body["username"]
            return j(200, {"id": "x", "username": body["username"], "isAdmin": acct["isAdmin"], "token": tok})
        auth = req.headers.get("x-nd-authorization", "")
        who = self.tokens.get(auth.removeprefix("Bearer "))
        if who is None:
            return j(401, {"error": "Not authenticated"})
        if not self.accounts[who]["isAdmin"]:
            return j(403, {"error": "Permission denied"})
        hdr = {"X-ND-Authorization": auth.removeprefix("Bearer ")}
        if p == "/api/user" and m == "GET":
            return j(200, list(self.users.values()), hdr)
        if p == "/api/library":
            return j(200, self.libraries, hdr)
        if p == "/api/user" and m == "POST":
            b = json.loads(req.content)
            if any(u["userName"].lower() == b["userName"].lower() for u in self.users.values()):
                return j(400, {"errors": {"userName": "ra.validation.unique"}})
            uid = f"nd{next(self.ids)}"
            self.users[uid] = {
                "id": uid,
                "userName": b["userName"],
                "name": b.get("name", ""),
                "email": b.get("email", ""),
                "isAdmin": b.get("isAdmin", False),
            }
            self.accounts[b["userName"]] = {"password": b["password"], "isAdmin": b.get("isAdmin", False)}
            return j(200, {"id": uid}, hdr)
        parts = p.split("/")
        if len(parts) >= 4 and parts[2] == "user":
            uid = parts[3]
            if uid not in self.users:
                return j(404, {"error": "not found"})
            u = self.users[uid]
            if len(parts) == 5 and parts[4] == "library" and m == "PUT":
                ids = json.loads(req.content)["libraryIds"]
                if not ids:
                    return httpx.Response(400, text="at least one library")
                self.user_libs[uid] = ids
                return j(200, [x for x in self.libraries if x["id"] in ids], hdr)
            if m == "GET":
                return j(200, u, hdr)
            if m == "PUT":
                b = json.loads(req.content)
                for k in ("userName", "name", "email", "isAdmin"):
                    if k not in b:
                        return j(400, {"error": f"full object required, missing {k}"})
                if b.get("password"):
                    self.accounts[u["userName"]]["password"] = b["password"]
                u.update({k: b[k] for k in ("name", "email", "isAdmin")})
                return j(200, u, hdr)
            if m == "DELETE":
                del self.accounts[u["userName"]]
                del self.users[uid]
                return j(200, {}, hdr)
        return j(404, {"error": "no route"})


class FakeJellyfin(Fake):
    host = "jellyfin.test"
    KEY = "jf-admin-key"

    def __init__(self) -> None:
        super().__init__()
        self.libraries = [{"Name": "Films", "ItemId": "f1"}, {"Name": "Series", "ItemId": "s1"}]
        self.passwords: dict[str, str] = {}

    def handle(self, req: httpx.Request) -> httpx.Response:
        p, m = req.url.path, req.method
        if p == "/System/Info/Public":
            return j(200, {"ProductName": "Jellyfin Server", "Version": "12.4.0"})
        if p == "/Users/AuthenticateByName":
            b = json.loads(req.content)
            u = next((u for u in self.users.values() if u["Name"] == b["Username"]), None)
            if not u or self.passwords.get(u["Id"]) != b["Pw"]:
                return httpx.Response(401)
            if u["Policy"]["IsDisabled"]:
                return httpx.Response(403)
            return j(200, {"AccessToken": "t"})
        if req.headers.get("authorization") != f'MediaBrowser Token="{self.KEY}"':
            return httpx.Response(401)
        if p in ("/System/Info", "/Auth/Keys"):
            return j(200, {})
        if p == "/Library/VirtualFolders":
            return j(200, self.libraries)
        if p == "/Users" and m == "GET":
            return j(200, list(self.users.values()))
        if p == "/Users/Password" and m == "POST":
            if (uid := req.url.params["userId"]) not in self.users:
                return httpx.Response(404)
            self.passwords[uid] = json.loads(req.content)["NewPw"]
            return httpx.Response(204)
        if p == "/Users/New":
            b = json.loads(req.content)
            if any(u["Name"].lower() == b["Name"].lower() for u in self.users.values()):
                return httpx.Response(400, text=f"A user with the name '{b['Name']}' already exists.")
            uid = uuid.uuid4().hex
            self.users[uid] = {
                "Id": uid,
                "Name": b["Name"],
                "Policy": {
                    "AuthenticationProviderId": "Default",
                    "PasswordResetProviderId": "Default",
                    "IsDisabled": False,
                    "IsHidden": True,
                    "IsAdministrator": False,
                    "EnableRemoteAccess": True,
                    "EnableAllFolders": True,
                    "EnabledFolders": [],
                    "LoginAttemptsBeforeLockout": -1,
                },
            }
            self.passwords[uid] = b.get("Password", "")
            return j(200, self.users[uid])
        parts = p.split("/")
        if len(parts) >= 3 and parts[1] == "Users":
            uid = parts[2]
            if uid not in self.users:
                return httpx.Response(404)
            if len(parts) == 4 and parts[3] == "Policy":
                b = json.loads(req.content)
                if not b.get("AuthenticationProviderId") or not b.get("PasswordResetProviderId"):
                    return httpx.Response(400, text="required fields missing")
                self.users[uid]["Policy"] = b
                return httpx.Response(204)
            if m == "GET":
                return j(200, self.users[uid])
            if m == "DELETE":
                del self.users[uid]
                return httpx.Response(204)
        return httpx.Response(404)


class FakeNextcloud(Fake):
    host = "nextcloud.test"
    ADMIN = ("nc-root", "nc-app-password")

    def __init__(self) -> None:
        super().__init__()
        self.passwords: dict[str, str] = {self.ADMIN[0]: self.ADMIN[1]}
        self.users[self.ADMIN[0]] = {"id": self.ADMIN[0], "email": None, "enabled": True, "groups": ["admin"]}
        self.groups = ["admin", "family", "friends"]

    @staticmethod
    def ocs(status: int, data: Any = None, code: int | None = None, message: str = "") -> httpx.Response:
        return j(
            status,
            {
                "ocs": {
                    "meta": {
                        "status": "ok" if status == 200 else "failure",
                        "statuscode": code or status,
                        "message": message,
                    },
                    "data": data or {},
                }
            },
        )

    def handle(self, req: httpx.Request) -> httpx.Response:
        p, m = req.url.path, req.method
        if p == "/status.php":
            return j(200, {"installed": True, "versionstring": "35.0.4", "productname": "Nextcloud"})
        if req.headers.get("ocs-apirequest") != "true":
            return self.ocs(400, code=997, message="OCS-APIRequest header missing")
        auth = req.headers.get("authorization", "")
        import base64

        try:
            user, pw = base64.b64decode(auth.removeprefix("Basic ")).decode().split(":", 1)
        except ValueError:
            return self.ocs(401, code=997)
        if self.passwords.get(user) != pw:
            return self.ocs(401, code=997, message="Current user is not logged in")
        me = self.users[user]
        p = p.removeprefix("/ocs/v2.php/cloud")
        if p == "/user":
            return self.ocs(200, me)
        if "admin" not in me["groups"]:
            return self.ocs(403, code=403, message="Logged in user must be an admin")
        if p == "/groups":
            return self.ocs(200, {"groups": self.groups})
        if p == "/users/details":
            return self.ocs(200, {"users": self.users})
        if p == "/users" and m == "POST":
            f = parse_qs(req.content.decode())
            uid = f["userid"][0]
            if uid in self.users:
                return self.ocs(400, code=102, message="User already exists")
            if len(f["password"][0]) < 10:
                return self.ocs(400, code=107, message="Password needs to be at least 10 characters long")
            for g in f.get("groups[]", []):
                if g not in self.groups:
                    return self.ocs(400, code=104, message="group does not exist")
            self.users[uid] = {
                "id": uid,
                "email": f.get("email", [None])[0],
                "enabled": True,
                "groups": f.get("groups[]", []),
                "quota": f.get("quota", ["default"])[0],
            }
            self.passwords[uid] = f["password"][0]
            return self.ocs(200, {"id": uid})
        parts = p.split("/")
        if len(parts) >= 3 and parts[1] == "users":
            uid = parts[2]
            if uid not in self.users:
                return self.ocs(404, code=998)
            if len(parts) == 4 and parts[3] in ("disable", "enable") and m == "PUT":
                self.users[uid]["enabled"] = parts[3] == "enable"
                if parts[3] == "disable":
                    self.passwords[uid + "#disabled"] = self.passwords.pop(uid)
                else:
                    self.passwords[uid] = self.passwords.pop(uid + "#disabled", "")
                return self.ocs(200)
            if len(parts) == 4 and parts[3] == "groups" and m == "POST":
                self.users[uid]["groups"].append(parse_qs(req.content.decode())["groupid"][0])
                return self.ocs(200)
            if len(parts) == 3 and m == "PUT":
                f = parse_qs(req.content.decode())
                if f["key"] != ["password"]:
                    return self.ocs(400, code=113)
                if "policy" in f["value"][0]:
                    return self.ocs(400, code=107, message="Password is among the most common ones")
                self.passwords[uid] = f["value"][0]
                return self.ocs(200)
            if m == "DELETE":
                del self.users[uid]
                self.passwords.pop(uid, None)
                return self.ocs(200)
        return self.ocs(404, code=998)


class FakeImmich(Fake):
    host = "immich.test"
    KEY = "im-admin-key"

    def __init__(self) -> None:
        super().__init__()
        self.passwords: dict[str, str] = {}
        self.users["admin-id"] = {
            "id": "admin-id",
            "email": "owner@example.com",
            "name": "Owner",
            "isAdmin": True,
            "deletedAt": None,
        }

    def handle(self, req: httpx.Request) -> httpx.Response:
        p, m = req.url.path.removeprefix("/api"), req.method
        if p == "/server/version":
            return j(200, {"major": 4, "minor": 0, "patch": 0})
        if p == "/auth/login":
            b = json.loads(req.content)
            u = next((u for u in self.users.values() if u["email"] == b["email"] and not u["deletedAt"]), None)
            if not u or self.passwords.get(u["id"]) != b["password"]:
                return j(401, {"message": "Incorrect email or password"})
            return j(201, {"accessToken": "t", "userId": u["id"]})
        if req.headers.get("x-api-key") != self.KEY:
            return j(401, {"message": "Invalid API key"})
        if p == "/users/me":
            return j(200, self.users["admin-id"])
        if p == "/admin/users" and m == "GET":
            return j(200, list(self.users.values()))
        if p == "/admin/users" and m == "POST":
            b = json.loads(req.content)
            if any(u["email"].lower() == b["email"].lower() for u in self.users.values()):
                return j(400, {"message": "Email is not available"})
            uid = uuid.uuid4().hex
            self.users[uid] = {
                "id": uid,
                "email": b["email"],
                "name": b["name"],
                "isAdmin": b.get("isAdmin", False),
                "deletedAt": None,
                "quotaSizeInBytes": b.get("quotaSizeInBytes"),
            }
            self.passwords[uid] = b["password"]
            return j(201, self.users[uid])
        parts = p.split("/")
        if len(parts) >= 4 and parts[1] == "admin":
            uid = parts[3]
            # Like Immich: a soft-deleted user is "not found" (400) for everything except restore.
            if uid not in self.users or (self.users[uid]["deletedAt"] and not p.endswith("/restore")):
                return j(400, {"message": "User not found"})
            if len(parts) == 5 and parts[4] == "restore":
                self.users[uid]["deletedAt"] = None
                return j(200, self.users[uid])
            if m == "PUT":
                self.passwords[uid] = json.loads(req.content)["password"]
                return j(200, self.users[uid])
            if m == "DELETE":
                if json.loads(req.content or b"{}").get("force"):
                    del self.users[uid]
                else:
                    self.users[uid]["deletedAt"] = "2026-12-19T00:00:00Z"
                return j(200, {})
        return j(404, {"message": "no route"})


def make_fakes() -> dict[str, Fake]:
    return {f.host: f for f in (FakeNavidrome(), FakeJellyfin(), FakeNextcloud(), FakeImmich())}


def transport(fakes: dict[str, Fake]) -> httpx.MockTransport:
    def route(req: httpx.Request) -> httpx.Response:
        fake = fakes.get(req.url.host)
        if fake is None:
            import socket

            try:
                raise socket.gaierror(-2, "Name or service not known")
            except socket.gaierror as e:
                raise httpx.ConnectError("[Errno -2] Name or service not known", request=req) from e
        return fake(req)

    return httpx.MockTransport(route)


CREDS = {
    "navidrome": (f"http://{FakeNavidrome.host}", dict(ADMIN)),
    "jellyfin": (f"http://{FakeJellyfin.host}", {"api_key": FakeJellyfin.KEY}),
    "nextcloud": (
        f"http://{FakeNextcloud.host}",
        {"username": FakeNextcloud.ADMIN[0], "password": FakeNextcloud.ADMIN[1]},
    ),
    "immich": (f"http://{FakeImmich.host}", {"api_key": FakeImmich.KEY}),
}
