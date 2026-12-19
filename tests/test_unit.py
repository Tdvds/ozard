from __future__ import annotations

from datetime import timedelta

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select

from invite_hub.db import Invite, Member, utcnow
from invite_hub.i18n import pick_lang, t
from invite_hub.ratelimit import RateLimiter
from invite_hub.service import invite_state

from .conftest import admin_login, csrf_of
from .fakes import Fake
from .test_bugs import add_server, db, join, make_invite


def test_invite_state_machine() -> None:
    now = utcnow()
    inv = Invite(code="c", uses=0, revoked=False, max_uses=2, expires_at=now + timedelta(hours=1))
    assert invite_state(inv, now) == "active"
    inv.uses = 2
    assert invite_state(inv, now) == "exhausted"
    inv.uses, inv.expires_at = 0, now - timedelta(seconds=1)
    assert invite_state(inv, now) == "expired"
    inv.revoked = True
    assert invite_state(inv, now) == "revoked"  # revoked wins over everything
    assert invite_state(Invite(code="d", uses=99, revoked=False, max_uses=None, expires_at=None), now) == "active"


def test_rate_limiter_window() -> None:
    rl = RateLimiter(2, 10)
    assert rl.hit("a", 0) and rl.hit("a", 1) and not rl.hit("a", 2)
    assert rl.hit("b", 2)  # per key
    assert rl.hit("a", 10.5)  # window slid


def test_i18n() -> None:
    assert pick_lang(None, "nl-NL,nl;q=0.9,en;q=0.8") == "nl"
    assert pick_lang("en", "nl") == "en"
    assert pick_lang(None, "de") == "en"
    assert t("nl", "join.submit") == "Mijn accounts aanmaken"
    assert t("nl", "app") == "invite-hub"  # falls back to English


def test_health_sets_no_cookie(client: TestClient) -> None:
    r = client.get("/health")
    assert r.status_code == 200 and r.text == "ok" and "set-cookie" not in r.headers


def test_setup_only_once_and_admin_required(client: TestClient) -> None:
    assert client.get("/", follow_redirects=False).headers["location"] == "/login"
    assert client.get("/login", follow_redirects=False).headers["location"] == "/setup"
    admin_login(client)
    assert client.get("/setup", follow_redirects=False).headers["location"] == "/login"


def test_csrf_required(client: TestClient) -> None:
    admin_login(client)
    r = client.post("/invites", data={"server": "1"})
    assert r.status_code == 403


def test_cookie_flags(client: TestClient) -> None:
    tok = csrf_of(client.get("/setup").text)
    r = client.post(
        "/setup",
        data={"csrf": tok, "username": "root", "password": "correct horse 1", "password2": "correct horse 1"},
        follow_redirects=False,
    )
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie  # Secure only when PUBLIC_URL is https


def test_totp_login(client: TestClient) -> None:
    tok = admin_login(client)
    client.post("/settings/totp", data={"csrf": tok, "action": "start"})
    page = client.get("/settings").text
    secret = page.split('<p class="secret">')[1].split("</p>")[0]
    client.post("/settings/totp", data={"csrf": tok, "action": "confirm", "code": pyotp.TOTP(secret).now()})
    assert "Enabled." in client.get("/settings").text
    client.post("/logout", data={"csrf": tok})
    tok = csrf_of(client.get("/login").text)
    base = {"csrf": tok, "username": "root", "password": "correct horse 1"}
    assert client.post("/login", data=base).status_code == 401
    r = client.post("/login", data={**base, "totp": pyotp.TOTP(secret).now()}, follow_redirects=False)
    assert r.status_code == 303


def test_passphrase_and_immich_email(client: TestClient, fakes: dict[str, Fake]) -> None:
    tok = admin_login(client)
    add_server(client, tok, "immich")
    with db(client) as s:
        from invite_hub.db import Server

        sid = s.scalars(select(Server)).one().id
    code = make_invite(client, tok, [sid], passphrase="open sesame")
    tok = csrf_of(client.get(f"/j/{code}").text)
    form = {"csrf": tok, "username": "carol", "password": "a-long-password", "password2": "a-long-password"}
    assert "Wrong passphrase" in client.post(f"/j/{code}", data={**form, "passphrase": "x", "email": "c@x.nl"}).text
    assert "email address is required" in client.post(f"/j/{code}", data={**form, "passphrase": "open sesame"}).text
    r = client.post(f"/j/{code}", data={**form, "passphrase": "open sesame", "email": "c@x.nl"})
    assert "Your accounts are ready" in r.text and "c@x.nl" in r.text


def test_max_uses_enforced(client: TestClient) -> None:
    tok = admin_login(client)
    add_server(client, tok, "jellyfin")
    with db(client) as s:
        from invite_hub.db import Server

        sid = s.scalars(select(Server)).one().id
    code = make_invite(client, tok, [sid], max_uses="1")
    assert "ready" in join(client, code, "dave").text
    page = client.get(f"/j/{code}")
    assert page.status_code == 404 and "no longer valid" in page.text and 'name="password"' not in page.text


async def test_expiry_disables_then_deletes(client: TestClient, fakes: dict[str, Fake]) -> None:
    tok = admin_login(client)
    add_server(client, tok, "nextcloud")
    with db(client) as s:
        from invite_hub.db import Server

        sid = s.scalars(select(Server)).one().id
    code = make_invite(client, tok, [sid], lifetime_days="1", delete_after_days="2")
    join(client, code, "frank")
    nc = fakes["nextcloud.test"]
    svc = client.app.state.service  # type: ignore[attr-defined]

    assert await svc.run_expiry(utcnow()) == 0
    assert await svc.run_expiry(utcnow() + timedelta(days=1, minutes=1)) == 1
    assert nc.users["frank"]["enabled"] is False
    with db(client) as s:
        assert s.scalars(select(Member)).one().status == "disabled"
    assert await svc.run_expiry(utcnow() + timedelta(days=3, minutes=2)) == 1
    assert "frank" not in nc.users
    with db(client) as s:
        assert s.scalars(select(Member)).one().status == "deleted"


def test_user_management_actions(client: TestClient, fakes: dict[str, Fake]) -> None:
    tok = admin_login(client)
    add_server(client, tok, "jellyfin")
    with db(client) as s:
        from invite_hub.db import Server

        sid = s.scalars(select(Server)).one().id
    join(client, make_invite(client, tok, [sid]), "gina")
    with db(client) as s:
        mid = s.scalars(select(Member)).one().id
    jf = fakes["jellyfin.test"]
    (uid,) = jf.users
    tok = csrf_of(client.get("/users").text)
    client.post(f"/members/{mid}/disable", data={"csrf": tok})
    assert jf.users[uid]["Policy"]["IsDisabled"] is True
    assert jf.users[uid]["Policy"]["EnableRemoteAccess"] is True  # full policy preserved
    client.post(f"/members/{mid}/extend", data={"csrf": tok})
    assert jf.users[uid]["Policy"]["IsDisabled"] is False
    assert "gina" in client.get(f"/users?server={sid}").text
    client.post(f"/members/{mid}/delete", data={"csrf": tok})
    assert not jf.users
    assert "account.delete" in client.get("/audit").text


def test_csrf_error_explains_missing_cookie(client: TestClient) -> None:
    tok = csrf_of(client.get("/setup").text)
    client.cookies.clear()  # what a browser does with a Secure cookie on a plain-http address
    data = {"csrf": tok, "username": "root", "password": "correct horse 1", "password2": "correct horse 1"}
    r = client.post("/setup", data=data)
    assert r.status_code == 403 and "did not keep the session cookie" in r.text and "http://testserver" in r.text


def test_storage_quota_reaches_immich_and_nextcloud(client: TestClient, fakes: dict[str, Fake]) -> None:
    from invite_hub.db import Server

    tok = admin_login(client)
    add_server(client, tok, "immich")
    add_server(client, tok, "nextcloud")
    with db(client) as s:
        ids = {r.kind: r.id for r in s.scalars(select(Server))}
    form = client.get("/invites/new").text
    assert f'name="quota_{ids["immich"]}"' in form and f'name="quota_{ids["nextcloud"]}"' in form
    code = make_invite(client, tok, list(ids.values()), **{f"quota_{ids['immich']}": "2,5"})
    assert "ready" in join(client, code, "hank", "hank@example.com").text
    im = next(u for u in fakes["immich.test"].users.values() if u["email"] == "hank@example.com")
    assert im["quotaSizeInBytes"] == int(2.5 * 1024**3)
    assert fakes["nextcloud.test"].users["hank"]["quota"] == "default"  # empty field: Nextcloud's default

    code = make_invite(client, tok, [ids["nextcloud"]], **{f"quota_{ids['nextcloud']}": "10"})
    join(client, code, "ivy", "ivy@example.com")
    assert fakes["nextcloud.test"].users["ivy"]["quota"] == str(10 * 1024**3)

    r = client.post("/invites", data={"csrf": tok, "server": [str(ids["immich"])], f"quota_{ids['immich']}": "-1"})
    assert r.status_code == 400


async def test_immich_delete_after_disable(fakes: dict[str, Fake]) -> None:
    """Disable is a soft delete in Immich; deleting afterwards must still remove the user."""
    from invite_hub.providers import NewUser, make_provider
    from invite_hub.providers.base import trace

    from .fakes import CREDS, transport

    url, creds = CREDS["immich"]
    p = make_provider("immich", url, creds, transport(fakes))
    uid = (await p.create_user(NewUser("kim", "a-long-password", "kim@example.com"))).value
    assert uid and (await p.disable_user(uid)).ok
    res = await p.delete_user(uid)
    assert res.ok, res
    assert uid not in fakes["immich.test"].users
    assert (await p.delete_user(uid)).ok  # already gone counts as deleted

    lines: list[str] = []
    tok = trace.set(lines)
    await p.enable_user("no-such-id")
    trace.reset(tok)
    assert any("User not found" in line for line in lines), lines  # the provider's reason is in the audit log


def test_onboarding_lists_apps_per_platform_and_seerr_only_for_jellyfin() -> None:
    from jinja2 import Environment, FileSystemLoader

    from invite_hub.app import APP_LINKS
    from invite_hub.i18n import t

    env = Environment(loader=FileSystemLoader("invite_hub/templates"), autoescape=True)
    env.globals.update(_=lambda k, **kw: t("en", k, **kw), err=lambda *a: "", admin=None, guest=True, lang="en")

    class R:
        def __init__(self, kind: str) -> None:
            self.kind, self.ok, self.server_name, self.public_url = kind, True, kind.title(), f"https://{kind}.example"

    class Outcome:
        all_ok = True
        member = type("M", (), {"username": "kim", "email": "kim@example.com"})()

        def __init__(self, kinds: list[str]) -> None:
            self.results = [R(k) for k in kinds]

    def page(kinds: list[str]) -> str:
        return env.get_template("joined.html").render(
            outcome=Outcome(kinds), seerr="https://seerr.example", apps=APP_LINKS
        )

    html = page(["jellyfin", "navidrome", "nextcloud", "immich"])
    for plat in ("TV", "Android", "iPhone / iPad", "Windows", "Mac", "Linux"):
        assert f"<dt>{plat}</dt>" in html
    assert "org.jellyfin.androidtv" in html and "get.immich.app/ios" in html and "feishin" in html
    assert html.count('href="https://seerr.example"') == 1
    assert "seerr.example" not in page(["navidrome", "immich"])
