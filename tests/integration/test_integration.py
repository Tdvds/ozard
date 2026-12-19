"""Integration suite against real containers. Start them and seed first:

docker compose -f tests/integration/docker-compose.yml up -d
python tests/integration/seed.py tests/integration/creds.json
pytest -m integration tests/integration
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from invite_hub.app import create_app
from invite_hub.config import load_settings
from invite_hub.db import Member, Server, run_migrations
from invite_hub.providers import Code, make_provider

from .. import contract
from ..conftest import admin_login, csrf_of, env

pytestmark = pytest.mark.integration
CREDS_FILE = Path(os.environ.get("IT_CREDS", Path(__file__).parent / "creds.json"))
KINDS = ["navidrome", "jellyfin", "nextcloud", "immich"]


@pytest.fixture(scope="module")
def creds() -> dict[str, dict[str, str]]:
    if not CREDS_FILE.exists():
        pytest.skip(f"{CREDS_FILE} missing: run tests/integration/seed.py first")
    data: dict[str, dict[str, str]] = json.loads(CREDS_FILE.read_text())
    return data


def factory(kind: str, creds: dict[str, dict[str, str]], key: str | None = None) -> contract.Factory:
    c = dict(creds[key or kind])
    url = c.pop("url")

    def make(override: dict[str, Any] | None) -> Any:
        return make_provider(kind, url, override or c)

    return make


@pytest.mark.parametrize("kind", KINDS)
async def test_it_contract_test_passes(kind: str, creds: dict[str, dict[str, str]]) -> None:
    await contract.check_test_passes(factory(kind, creds))


@pytest.mark.parametrize("kind", KINDS)
async def test_it_contract_lifecycle(kind: str, creds: dict[str, dict[str, str]]) -> None:
    await contract.check_lifecycle(factory(kind, creds), kind)


@pytest.mark.parametrize("kind", KINDS)
async def test_it_contract_libraries(kind: str, creds: dict[str, dict[str, str]]) -> None:
    await contract.check_list_libraries(factory(kind, creds))


@pytest.mark.parametrize("kind", ["navidrome", "jellyfin", "immich"])
async def test_it_wrong_credentials(kind: str, creds: dict[str, dict[str, str]]) -> None:
    bad = {k: (v if k in ("url", "username") else "wrong-" + v) for k, v in creds[kind].items()}
    bad.pop("url")
    await contract.check_wrong_credentials(factory(kind, creds), bad)


async def test_it_bug_01_subsonic_create_user_is_501(creds: dict[str, dict[str, str]]) -> None:
    url = creds["navidrome"]["url"]
    async with httpx.AsyncClient() as c:
        r = await c.get(url + "/rest/createUser", params={"f": "json"})
    assert r.status_code == 501


async def test_it_bug_04_navidrome_lockout_maps_to_locked_out(creds: dict[str, dict[str, str]]) -> None:
    make = factory("navidrome", creds, "navidrome_limited")
    bad = {"username": creds["navidrome_limited"]["username"], "password": "wrong"}
    codes = []
    for _ in range(6):
        codes.append((await make(bad).test()).steps[-1].code)
    assert Code.LOCKED_OUT in codes, codes
    report = await make(None).test()  # correct credentials also fail during lockout
    assert report.steps[-1].code == Code.LOCKED_OUT
    await asyncio.sleep(21)
    assert (await make(None).test()).ok


async def test_it_slow_and_down() -> None:
    p = make_provider("jellyfin", "http://localhost:1", {"api_key": "k"})
    assert (await p.test()).steps[0].code == Code.REFUSED
    p = make_provider("jellyfin", "http://no-such-host.invalid", {"api_key": "k"})
    assert (await p.test()).steps[0].code == Code.DNS


def test_it_full_flow(tmp_path: Path, creds: dict[str, dict[str, str]]) -> None:
    """Test connection, create invite, join, verify login on each provider, disable, delete."""
    settings = load_settings(env(tmp_path))
    run_migrations(settings.db_url)
    with TestClient(create_app(settings, run_scheduler=False)) as c:
        tok = admin_login(c)
        for kind in KINDS:
            cr = dict(creds[kind])
            url = cr.pop("url")
            r = c.post(
                "/servers",
                data={"csrf": tok, "kind": kind, "name": kind, "internal_url": url, "public_url": url, **cr},
                follow_redirects=False,
            )
            assert r.status_code == 303, r.text
        with c.app.state.sessions() as db:  # type: ignore[attr-defined]
            ids = [s.id for s in db.scalars(select(Server))]
        r = c.post(
            "/invites", data={"csrf": tok, "server": [str(i) for i in ids], "max_uses": "1"}, follow_redirects=False
        )
        code = re.search(r"/j/([A-Za-z0-9_-]+)", c.get(r.headers["location"]).text).group(1)  # type: ignore[union-attr]
        jt = csrf_of(c.get(f"/j/{code}").text)
        r = c.post(
            f"/j/{code}",
            data={
                "csrf": jt,
                "username": "itflow",
                "email": "itflow@example.com",
                "password": "It-flow-password-9",
                "password2": "It-flow-password-9",
            },
        )
        assert "Your accounts are ready" in r.text, r.text

        async def logins(expect_ok: bool) -> None:
            for kind in KINDS:
                p = factory(kind, creds)(None)
                name = "itflow@example.com" if kind == "immich" else "itflow"
                res = await p.verify_login(name, "It-flow-password-9")
                assert res.ok is expect_ok, (kind, res)

        asyncio.run(logins(True))
        with c.app.state.sessions() as db:  # type: ignore[attr-defined]
            mid = db.scalars(select(Member)).one().id
        tok = csrf_of(c.get("/users").text)
        c.post(f"/members/{mid}/disable", data={"csrf": tok})
        asyncio.run(logins(False))
        c.post(f"/members/{mid}/delete", data={"csrf": tok})
        with c.app.state.sessions() as db:  # type: ignore[attr-defined]
            assert db.scalars(select(Member)).one().status == "deleted"
