"""Wait for the provider containers, create their first admin, write credentials to a JSON file.

Usage: python tests/integration/seed.py tests/integration/creds.json
"""

from __future__ import annotations

import json
import sys
import time

import httpx

NAVIDROME = "http://localhost:14533"
NAVIDROME_LIMITED = "http://localhost:14534"
JELLYFIN = "http://localhost:18096"
NEXTCLOUD = "http://localhost:18080"
IMMICH = "http://localhost:12283"
PW = "it-Admin-password-1"
CLIENT = 'MediaBrowser Client="seed", Device="seed", DeviceId="seed", Version="1"'


def wait(url: str, timeout: float = 600) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if httpx.get(url, timeout=5).status_code < 500:
                return
        except httpx.HTTPError:
            pass
        time.sleep(3)
    raise SystemExit(f"timed out waiting for {url}")


def navidrome(base: str) -> dict[str, str]:
    wait(base + "/app/")
    r = httpx.post(base + "/auth/createAdmin", json={"username": "nd-boss", "password": PW})
    assert r.status_code in (200, 403), r.text  # 403: already created on a previous run
    return {"url": base, "username": "nd-boss", "password": PW}


def jellyfin() -> dict[str, str]:
    wait(JELLYFIN + "/System/Info/Public")
    c = httpx.Client(base_url=JELLYFIN, timeout=30, headers={"Authorization": CLIENT})
    c.post(
        "/Startup/Configuration",
        json={"UICulture": "en-US", "MetadataCountryCode": "NL", "PreferredMetadataLanguage": "en"},
    ).raise_for_status()
    c.get("/Startup/User").raise_for_status()
    c.post("/Startup/User", json={"Name": "jf-boss", "Password": PW}).raise_for_status()
    c.post("/Startup/RemoteAccess", json={"EnableRemoteAccess": True}).raise_for_status()
    c.post("/Startup/Complete").raise_for_status()
    tok = c.post("/Users/AuthenticateByName", json={"Username": "jf-boss", "Pw": PW}).json()["AccessToken"]
    auth = {"Authorization": f'MediaBrowser Token="{tok}"'}
    c.post("/Auth/Keys", params={"app": "invite-hub-it"}, headers=auth).raise_for_status()
    keys = c.get("/Auth/Keys", headers=auth).json()["Items"]
    return {"url": JELLYFIN, "api_key": keys[0]["AccessToken"]}


def nextcloud() -> dict[str, str]:
    end = time.monotonic() + 900
    while time.monotonic() < end:  # first start installs Nextcloud, which takes a while
        try:
            if httpx.get(NEXTCLOUD + "/status.php", timeout=5).json().get("installed"):
                break
        except (httpx.HTTPError, ValueError):
            pass
        time.sleep(5)
    return {"url": NEXTCLOUD, "username": "nc-root", "password": "it-Nextcloud-admin-pw-1"}


def immich() -> dict[str, str]:
    wait(IMMICH + "/api/server/ping")
    c = httpx.Client(base_url=IMMICH + "/api", timeout=30)
    r = c.post("/auth/admin-sign-up", json={"email": "owner@example.com", "password": PW, "name": "Owner"})
    assert r.status_code in (200, 201, 400), r.text
    tok = c.post("/auth/login", json={"email": "owner@example.com", "password": PW}).json()["accessToken"]
    key = c.post(
        "/api-keys", json={"name": "invite-hub-it", "permissions": ["all"]}, headers={"Authorization": f"Bearer {tok}"}
    )
    key.raise_for_status()
    return {"url": IMMICH, "api_key": key.json()["secret"]}


if __name__ == "__main__":
    creds = {
        "navidrome": navidrome(NAVIDROME),
        "navidrome_limited": navidrome(NAVIDROME_LIMITED),
        "jellyfin": jellyfin(),
        "nextcloud": nextcloud(),
        "immich": immich(),
    }
    with open(sys.argv[1], "w") as f:
        json.dump(creds, f, indent=2)
    print("seeded:", ", ".join(creds))
