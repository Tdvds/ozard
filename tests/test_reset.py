"""Password reset links with a PIN, and upgrading a database that is already in use."""

from __future__ import annotations

import html
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from invite_hub.db import AuditLog, Member, PasswordReset, run_migrations, utcnow
from invite_hub.providers import make_provider

from .conftest import admin_login, csrf_of
from .fakes import CREDS, Fake, transport
from .test_bugs import add_server, db, join, make_invite

NEW = "brand-new-password"


def setup_member(c: TestClient) -> str:
    tok = admin_login(c)
    for k in CREDS:
        add_server(c, tok, k)
    join(c, make_invite(c, tok, [1, 2, 3, 4]))
    return tok


def make_link(c: TestClient, tok: str) -> tuple[str, str]:
    r = c.post("/members/1/reset", data={"csrf": tok})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    path, pin = re.search(r"(/reset/[\w-]+)", r.text), re.search(r'id="pin">(\d{6})<', r.text)
    assert path and pin
    return path.group(1), pin.group(1)


def use(c: TestClient, path: str, pin: str, password: str = NEW, again: str | None = None) -> httpx.Response:
    tok = csrf_of(c.get("/login" if c.get(path).status_code == 404 else path).text)
    return c.post(path, data={"csrf": tok, "pin": pin, "password": password, "password2": again or password})


def wrong(pin: str) -> str:
    return f"{(int(pin) + 1) % 10**6:06d}"


async def logins(fakes: dict[str, Fake], password: str) -> set[str]:
    ok = set()
    for kind, (url, creds) in CREDS.items():
        name = "alice@example.com" if kind == "immich" else "alice"
        if (await make_provider(kind, url, creds, transport(fakes)).verify_login(name, password)).ok:
            ok.add(kind)
    return ok


async def test_reset_changes_password_everywhere_and_link_works_once(
    client: TestClient, fakes: dict[str, Fake]
) -> None:
    path, pin = make_link(client, setup_member(client))
    client.cookies.clear()  # the person who opens it is not logged in
    r = use(client, path, pin)
    assert r.status_code == 200 and "alert good" in r.text
    fakes["navidrome.test"].logins.clear()  # type: ignore[attr-defined]
    assert await logins(fakes, NEW) == set(CREDS)
    assert await logins(fakes, "a-long-password") == set()
    assert client.get(path).status_code == 404
    with db(client) as s:
        assert s.query(PasswordReset).count() == 0
        assert not any(NEW in a.summary or pin in a.summary for a in s.query(AuditLog))


async def test_wrong_pin_changes_nothing_and_locks_after_five(client: TestClient, fakes: dict[str, Fake]) -> None:
    path, pin = make_link(client, setup_member(client))
    assert use(client, path, pin, again="something-else").status_code == 400  # a typo costs no attempt
    for _ in range(5):
        assert use(client, path, wrong(pin)).status_code == 400
    assert client.get(path).status_code == 404
    assert "no longer works" in use_locked(client, path, pin)
    assert await logins(fakes, NEW) == set()


def use_locked(c: TestClient, path: str, pin: str) -> str:
    c.cookies.set("lang", "en")
    tok = csrf_of(c.get("/settings").text)
    return c.post(path, data={"csrf": tok, "pin": pin, "password": NEW, "password2": NEW}).text


def test_new_link_replaces_old_and_links_expire(client: TestClient) -> None:
    tok = setup_member(client)
    old, _ = make_link(client, tok)
    path, _ = make_link(client, tok)
    assert client.get(old).status_code == 404 and client.get(path).status_code == 200
    with db(client) as s, s.begin():
        row = s.query(PasswordReset).one()
        assert path.rsplit("/", 1)[1] not in (row.token_hash, row.pin_hash)  # only hashes at rest
        row.expires_at = utcnow() - timedelta(seconds=1)
    assert client.get(path).status_code == 404


def test_disabled_member_cannot_reset(client: TestClient) -> None:
    """Navidrome's lock is a random password, so a reset would quietly unlock the account."""
    tok = setup_member(client)
    path, _ = make_link(client, tok)
    client.post("/members/1/disable", data={"csrf": tok})
    assert client.get(path).status_code == 404
    assert client.post("/members/1/reset", data={"csrf": tok}).status_code == 400


def test_reset_link_needs_admin(client: TestClient) -> None:
    setup_member(client)
    client.cookies.clear()
    tok = csrf_of(client.get("/login").text)
    r = client.post("/members/1/reset", data={"csrf": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


async def test_partial_failure_keeps_link_usable(client: TestClient, fakes: dict[str, Fake]) -> None:
    path, pin = make_link(client, setup_member(client))
    r = use(client, path, pin, "breaks-policy-here")  # only Nextcloud refuses this one
    assert "Password is among the most common ones" in html.unescape(r.text) and "alert good" not in r.text
    assert "alert good" in use(client, path, pin).text
    fakes["navidrome.test"].logins.clear()  # type: ignore[attr-defined]
    assert await logins(fakes, NEW) == set(CREDS)


async def test_retry_after_reset_uses_the_new_password(client: TestClient, fakes: dict[str, Fake]) -> None:
    tok = admin_login(client)
    for k in CREDS:
        add_server(client, tok, k)
    code = make_invite(client, tok, [1, 2, 3, 4])
    immich, handle = fakes["immich.test"], fakes["immich.test"].handle

    def fail_create(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/api/admin/users":
            raise httpx.ReadTimeout("timed out", request=req)
        return handle(req)

    immich.handle = fail_create  # type: ignore[method-assign]
    join(client, code)
    immich.handle = handle  # type: ignore[method-assign]
    assert "alert good" in use(client, *make_link(client, tok)).text
    with db(client) as s:
        failed = next(a.id for a in s.get(Member, 1).accounts if a.status == "failed")
    client.post(f"/accounts/{failed}/retry", data={"csrf": tok})
    assert "immich" in await logins(fakes, NEW)


def test_upgrade_keeps_existing_data(tmp_path: Path) -> None:
    from alembic import command
    from alembic.config import Config

    import invite_hub

    url = f"sqlite:///{(tmp_path / 'live.db').as_posix()}"
    here = Path(invite_hub.__file__).parent
    cfg = Config(str(here / "alembic.ini"))
    cfg.set_main_option("script_location", str(here / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "229b8615ff94")  # the version people already run

    now = "'2026-12-19 15:00:00'"
    engine = create_engine(url)
    with engine.begin() as c:
        for sql in (
            f"INSERT INTO admin VALUES (1, 'root', 'hash', NULL, {now})",
            f"INSERT INTO server VALUES (1, 'jellyfin', 'JF', 'http://jf', 'https://jf', 'sealed', {now}, {now})",
            "INSERT INTO invite (id, code, label, created_at, uses, revoked) "
            f"VALUES (1, 'code', 'Family', {now}, 1, 0)",
            "INSERT INTO invite_server (invite_id, server_id, settings) VALUES (1, 1, '{}')",
            "INSERT INTO member (id, invite_id, username, email, created_at, status) "
            f"VALUES (1, 1, 'emma', 'emma@example.com', {now}, 'active')",
            "INSERT INTO account (id, member_id, server_id, remote_id, status, updated_at) "
            f"VALUES (1, 1, 1, 'abc', 'ok', {now})",
            "INSERT INTO setting VALUES ('seerr_url', 'https://seerr')",
        ):
            c.execute(text(sql))

    tables = ("admin", "server", "invite", "invite_server", "member", "account", "setting", "audit_log")

    def dump() -> dict[str, Any]:
        with engine.connect() as c:
            return {t: c.execute(text(f"SELECT * FROM {t}")).all() for t in tables}

    before = dump()
    assert all(before[t] for t in tables if t != "audit_log")
    run_migrations(url)
    run_migrations(url)  # every restart runs this again
    assert dump() == before
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM password_reset")).scalar() == 0
    engine.dispose()
