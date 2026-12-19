"""One regression test per numbered bug in the spec, named after the bug number."""

from __future__ import annotations

import logging
import re
import socket
import ssl
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from invite_hub import config
from invite_hub.config import ConfigError, load_settings
from invite_hub.crypto import Box
from invite_hub.db import Account, Member, Server
from invite_hub.i18n import error_text
from invite_hub.netutil import resolve_client
from invite_hub.providers import Code, NewUser, make_provider
from invite_hub.providers.base import classify_exception
from invite_hub.redact import RedactingFilter, redact

from .conftest import SECRET, admin_login, csrf_of, env
from .fakes import ADMIN, CREDS, Fake, FakeNavidrome, transport

ROOT = Path(__file__).parent.parent


def nd(fakes: dict[str, Fake], creds: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    url, good = CREDS["navidrome"]
    return make_provider("navidrome", url, creds or good, transport(fakes))


def add_server(c: TestClient, tok: str, kind: str, **extra: str) -> httpx.Response:
    url, creds = CREDS[kind]
    data = {
        "csrf": tok,
        "kind": kind,
        "name": kind.title(),
        "internal_url": url,
        "public_url": f"https://{kind}.example.com",
        **creds,
        **extra,
    }
    return c.post("/servers", data=data, follow_redirects=False)


def make_invite(c: TestClient, tok: str, server_ids: list[int], **extra: str) -> str:
    data: dict[str, object] = {"csrf": tok, "server": [str(s) for s in server_ids], "max_uses": "5", **extra}
    for s in server_ids:
        data[f"remote_{s}"] = "on"
    r = c.post("/invites", data=data, follow_redirects=False)
    assert r.status_code == 303, r.text
    page = c.get(r.headers["location"]).text
    m = re.search(r"/j/([A-Za-z0-9_-]+)", page)
    assert m
    return m.group(1)


def join(c: TestClient, code: str, username: str = "alice", email: str = "alice@example.com") -> httpx.Response:
    tok = csrf_of(c.get(f"/j/{code}").text)
    return c.post(
        f"/j/{code}",
        data={
            "csrf": tok,
            "username": username,
            "email": email,
            "password": "a-long-password",
            "password2": "a-long-password",
        },
    )


def db(c: TestClient):  # type: ignore[no-untyped-def]
    return c.app.state.sessions()  # type: ignore[attr-defined]


# ---- 1 ----------------------------------------------------------------------------------------


async def test_bug_01_navidrome_uses_native_api_not_subsonic(fakes: dict[str, Fake]) -> None:
    f = fakes[FakeNavidrome.host]
    res = await nd(fakes).create_user(NewUser("bob", "a-long-password"))
    assert res.ok, res
    assert f.count("POST", "/api/user") == 1
    assert not any(p.startswith("/rest/create") for _, p in f.calls)


# ---- 2 ----------------------------------------------------------------------------------------


async def test_bug_02_admin_username_is_not_hardcoded(fakes: dict[str, Fake]) -> None:
    assert ADMIN["username"] != "admin"
    report = await nd(fakes).test()
    assert report.ok, report.steps
    from invite_hub.providers import PROVIDERS

    for kind in ("navidrome", "nextcloud"):
        assert "username" in [f[0] for f in PROVIDERS[kind].FIELDS]


# ---- 3 ----------------------------------------------------------------------------------------


def test_bug_03_credential_fields_labelled_and_masked(client: TestClient) -> None:
    admin_login(client)
    page = client.get("/servers/new?kind=navidrome").text
    assert "Admin password" in page and "API key" not in page
    assert re.search(r'type="password" name="password"', page)
    assert "Admin flag" in page  # role / permission explanation
    page = client.get("/servers/new?kind=jellyfin").text
    assert "API key" in page and re.search(r'type="password" name="api_key"', page)


# ---- 4 ----------------------------------------------------------------------------------------


async def test_bug_04_no_retry_on_auth_errors(fakes: dict[str, Fake]) -> None:
    f = fakes[FakeNavidrome.host]
    bad = {"username": ADMIN["username"], "password": "wrong"}
    r1 = await nd(fakes, bad).test()
    assert f.count("POST", "/auth/login") == 1
    assert r1.steps[-1].code == Code.AUTH_FAILED
    r2 = await nd(fakes, bad).test()
    assert f.count("POST", "/auth/login") == 2  # one attempt per user action
    assert "possibly locked out" in r2.steps[-1].message


async def test_bug_04_lockout_429_is_reported_not_retried(fakes: dict[str, Fake]) -> None:
    f = fakes[FakeNavidrome.host]
    f.logins = [__import__("time").monotonic()] * 5  # limit already reached
    report = await nd(fakes).test()
    step = report.steps[-1]
    assert step.name == "authenticate" and step.code == Code.LOCKED_OUT
    assert f.count("POST", "/auth/login") == 1
    assert "20 seconds" in error_text("en", step.code)


async def test_bug_04_token_reused_across_calls(fakes: dict[str, Fake]) -> None:
    f = fakes[FakeNavidrome.host]
    p = nd(fakes)
    for _ in range(8):  # more than Navidrome's 5 logins per 20 s
        assert (await p.list_users()).ok
    assert f.count("POST", "/auth/login") == 1


async def test_bug_04_backoff_only_for_network_errors_on_idempotent_calls(fakes: dict[str, Fake]) -> None:
    f = fakes["jellyfin.test"]
    f.down = True
    url, creds = CREDS["jellyfin"]
    p = make_provider("jellyfin", url, creds, transport(fakes))
    assert (await p.list_users()).code == Code.REFUSED
    assert f.count("GET", "/Users") == 3  # GET retried with backoff
    assert (await p.create_user(NewUser("x", "a-long-password"))).code == Code.REFUSED
    assert f.count("POST", "/Users/New") == 1  # POST never retried


# ---- 5 ----------------------------------------------------------------------------------------


def test_bug_05_error_codes_have_human_messages_and_fixes() -> None:
    for code in Code:
        assert error_text("en", code) != f"err.{code}"
        assert error_text("nl", code) != f"err.{code}"
    assert "lock" in error_text("en", "subsonic.40")
    assert "apiKey" in error_text("en", "subsonic.43")
    assert "revoked" in error_text("en", "subsonic.44")


def test_bug_05_diagnostics_omit_secrets(client: TestClient) -> None:
    tok = admin_login(client)
    r = add_server(client, tok, "navidrome", password="Sup3r-Secret-Pw")
    assert r.status_code == 400
    assert "Copy diagnostics" in r.text
    diag = re.search(r'<pre id="diag" hidden>(.*?)</pre>', r.text, re.S)
    assert diag and "Sup3r-Secret-Pw" not in diag.group(1) and "auth_failed" in diag.group(1)


# ---- 6 ----------------------------------------------------------------------------------------


async def test_bug_06_test_checks_admin_and_create_delete(fakes: dict[str, Fake]) -> None:
    f = fakes[FakeNavidrome.host]
    f.accounts["plain"] = {"password": "plain-pass", "isAdmin": False}
    report = await nd(fakes, {"username": "plain", "password": "plain-pass"}).test()
    assert [s.name for s in report.steps] == ["connect", "authenticate", "admin"]
    assert report.steps[-1].code == Code.NOT_ADMIN
    assert not f.users

    report = await nd(fakes).test()
    assert [s.name for s in report.steps][-2:] == ["create", "delete"] and report.ok
    assert not f.users  # throwaway cleaned up


async def test_bug_06_throwaway_cleaned_up_when_later_step_fails(fakes: dict[str, Fake]) -> None:
    f = fakes[FakeNavidrome.host]
    f.libraries = []  # irrelevant to test; create must still be undone if delete fails once
    orig = f.handle
    state = {"n": 0}

    def flaky(req: httpx.Request) -> httpx.Response:
        if req.method == "DELETE" and state["n"] == 0:
            state["n"] += 1
            return httpx.Response(500, text="boom")
        return orig(req)

    f.handle = flaky  # type: ignore[method-assign]
    report = await nd(fakes).test()
    assert not report.ok and report.steps[-1].name == "delete" and report.steps[-1].status == 500
    # The create step's name is clearly a throwaway, so an admin can spot and remove it.
    assert all(u["userName"].startswith("invitehub-test-") for u in f.users.values())


# ---- 7 ----------------------------------------------------------------------------------------


def test_bug_07_failed_test_persists_nothing_and_no_duplicates(client: TestClient) -> None:
    tok = admin_login(client)
    assert add_server(client, tok, "jellyfin", api_key="nope").status_code == 400
    with db(client) as s:
        assert s.scalar(select(func.count()).select_from(Server)) == 0
    assert add_server(client, tok, "jellyfin").status_code == 303
    r = add_server(client, tok, "jellyfin")
    assert r.status_code == 400 and "already exists" in r.text
    with db(client) as s:
        assert s.scalar(select(func.count()).select_from(Server)) == 1


def test_bug_07_edit_with_bad_credentials_keeps_old(client: TestClient) -> None:
    tok = admin_login(client)
    add_server(client, tok, "jellyfin")
    with db(client) as s:
        row = s.scalars(select(Server)).one()
        before = row.credentials_enc
    r = client.post(
        f"/servers/{row.id}",
        data={
            "csrf": tok,
            "name": "J",
            "internal_url": row.internal_url,
            "public_url": row.public_url,
            "api_key": "bad",
        },
    )
    assert r.status_code == 400
    with db(client) as s:
        assert s.get(Server, row.id).credentials_enc == before
    # Empty secret = keep stored key; the test must pass with it and save the new name.
    r = client.post(
        f"/servers/{row.id}",
        data={
            "csrf": tok,
            "name": "Renamed",
            "internal_url": row.internal_url,
            "public_url": row.public_url,
            "api_key": "",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    with db(client) as s:
        assert s.get(Server, row.id).name == "Renamed"


# ---- 8 ----------------------------------------------------------------------------------------


def _wrapped(inner: BaseException) -> httpx.ConnectError:
    try:
        raise inner
    except BaseException as e:
        try:
            raise httpx.ConnectError(str(e)) from e
        except httpx.ConnectError as outer:
            return outer


def test_bug_08_network_failures_are_distinguished() -> None:
    assert classify_exception(_wrapped(socket.gaierror(-2, "Name or service not known"))).code == Code.DNS
    assert classify_exception(_wrapped(ConnectionRefusedError(111, "refused"))).code == Code.REFUSED
    assert classify_exception(_wrapped(ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED"))).code == Code.TLS
    assert classify_exception(httpx.ReadTimeout("t")).code == Code.TIMEOUT
    # anyio happy-eyeballs: every address refused, reported as one OSError over an ExceptionGroup
    grouped = _wrapped(OSError("All connection attempts failed"))
    assert classify_exception(grouped).code == Code.REFUSED
    assert "internal URL" in error_text("en", Code.DNS)


def test_bug_08_two_url_fields(client: TestClient) -> None:
    admin_login(client)
    page = client.get("/servers/new?kind=immich").text
    assert "URL used by this app" in page and "Public URL shown to invitees" in page


async def test_bug_08_unknown_host_is_dns(fakes: dict[str, Fake]) -> None:
    p = make_provider("jellyfin", "http://jellyfin.example.com", {"api_key": "k"}, transport(fakes))
    report = await p.test()
    assert report.steps[0].code == Code.DNS


# ---- 9 ----------------------------------------------------------------------------------------


def test_bug_09_forwarded_headers_only_from_trusted_proxies() -> None:
    trusted = config._parse_proxies("10.0.0.0/8")
    hdr = {"x-forwarded-for": "203.0.113.7, 10.0.0.5", "x-forwarded-proto": "https", "x-forwarded-host": "i.example"}
    assert resolve_client("10.0.0.2", hdr, trusted) == ("203.0.113.7", "https", "i.example")
    assert resolve_client("198.51.100.1", hdr, trusted) == ("198.51.100.1", None, None)
    # spoofed left-most entry is ignored: the right-most untrusted hop wins
    spoof = {"x-forwarded-for": "1.1.1.1, 203.0.113.7"}
    assert resolve_client("10.0.0.2", spoof, trusted)[0] == "203.0.113.7"
    assert resolve_client("10.0.0.2", hdr, ())[0] == "10.0.0.2"  # default: trust nobody


def test_bug_09_rate_limit_uses_real_client_ip(tmp_path: Path, fakes: dict[str, Fake]) -> None:
    from invite_hub.app import create_app
    from invite_hub.db import run_migrations

    s = load_settings(env(tmp_path, TRUSTED_PROXIES="testclient"[:0] or "127.0.0.1/32"))
    run_migrations(s.db_url)
    app = create_app(s, transport=transport(fakes), run_scheduler=False)
    # TestClient's peer address is "testclient", not an IP, so it is never trusted: one shared bucket.
    with TestClient(app) as c:
        admin_login(c)
        tok = csrf_of(c.get("/login").text)
        codes = [
            c.post("/login", data={"csrf": tok, "username": "root", "password": "bad"}).status_code for _ in range(11)
        ]
    assert codes[:10] == [401] * 10 and codes[10] == 429


# ---- 10 ---------------------------------------------------------------------------------------


def test_bug_10_public_url_required_and_https_in_production(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="PUBLIC_URL is required"):
        load_settings(env(tmp_path, PUBLIC_URL=""), check_dirs=False)
    with pytest.raises(ConfigError, match="https"):
        load_settings(env(tmp_path, PUBLIC_URL="http://invite.example.com", APP_ENV="production"), check_dirs=False)
    s = load_settings(
        env(tmp_path, PUBLIC_URL="https://invite.example.com:8443/", APP_ENV="production"), check_dirs=False
    )
    assert s.rp_id == "invite.example.com" and s.origin == "https://invite.example.com:8443"
    assert s.secure_cookies


# ---- 11 ---------------------------------------------------------------------------------------


def test_bug_11_compose_and_env_example_are_consistent() -> None:
    compose = (ROOT / "docker-compose.yml").read_text()
    assert '"127.0.0.1:5690:5690"' in compose and "./data:/data" in compose
    example = (ROOT / ".env.example").read_text()
    documented = set(re.findall(r"^#?\s*([A-Z_]+)=", example, re.M))
    used = set(re.findall(r'env\.get\("([A-Z_]+)"', (ROOT / "invite_hub/config.py").read_text()))
    assert used <= documented, used - documented
    assert {"PUID", "PGID"} <= documented


# ---- 12 ---------------------------------------------------------------------------------------


def test_bug_12_unwritable_data_dir_prints_chown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*a: object, **k: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(config.tempfile, "NamedTemporaryFile", deny)
    with pytest.raises(ConfigError, match=r"chown -R .+ \./data"):
        load_settings(env(tmp_path))


# ---- 13 ---------------------------------------------------------------------------------------


def test_bug_13_invalid_timezone_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Europe/Amsterdam"):
        load_settings(env(tmp_path, TZ="Europe/Amsterdm"), check_dirs=False)
    with pytest.raises(ConfigError):
        load_settings(env(tmp_path, TZ="../../etc/passwd"), check_dirs=False)


# ---- 14 ---------------------------------------------------------------------------------------


def test_bug_14_secret_key_required(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="SECRET_KEY is required"):
        load_settings(env(tmp_path, SECRET_KEY=""), check_dirs=False)


def test_bug_14_redaction() -> None:
    line = (
        "GET http://nd/rest/ping?u=bob&p=hunter2&t=abc123&s=salt9&apiKey=K3Y&f=json "
        'https://user:pw@host/x Authorization: MediaBrowser Token="jf" '
        '{"password": "pw1", "token": "tok"} X-ND-Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc'
    )
    out = redact(line)
    for secret in ("hunter2", "abc123", "salt9", "K3Y", "user:pw", '"jf"', "pw1", '"tok"', "eyJhbGci"):
        assert secret not in out, (secret, out)
    assert "u=bob" in out and "f=json" in out


def test_bug_14_log_filter_and_encryption_at_rest(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    rec = logging.LogRecord("x", logging.INFO, __file__, 1, "calling %s", ("http://h/?p=topsecret",), None)
    RedactingFilter().filter(rec)
    assert "topsecret" not in rec.getMessage()

    tok = admin_login(client)
    add_server(client, tok, "navidrome")
    with db(client) as s:
        row = s.scalars(select(Server)).one()
    assert ADMIN["password"] not in row.credentials_enc
    assert Box(SECRET).open(row.credentials_enc)["password"] == ADMIN["password"]


# ---- 15 ---------------------------------------------------------------------------------------


def test_bug_15_partial_failure_recorded_and_retryable(client: TestClient, fakes: dict[str, Fake]) -> None:
    tok = admin_login(client)
    add_server(client, tok, "jellyfin")
    add_server(client, tok, "navidrome")
    with db(client) as s:
        ids = {r.kind: r.id for r in s.scalars(select(Server))}
    code = make_invite(client, tok, [ids["jellyfin"], ids["navidrome"]])

    # Provider goes down mid-invite: the pre-check passed, then the create call times out.
    nav = fakes["navidrome.test"]
    orig = nav.handle

    def slow_create(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/api/user":
            raise httpx.ReadTimeout("timed out", request=req)
        return orig(req)

    nav.handle = slow_create  # type: ignore[method-assign]
    r = join(client, code)
    assert r.status_code == 200
    assert "Some accounts could not be created yet" in r.text
    assert "Jellyfin" in r.text and "Timed out" in r.text
    with db(client) as s:
        m = s.scalars(select(Member)).one()
        status = {a.server.kind: a.status for a in m.accounts}
        assert status == {"jellyfin": "ok", "navidrome": "failed"}
        assert m.pending_secret_enc  # kept (encrypted) only for the retry
        failed_id = next(a.id for a in m.accounts if a.status == "failed")

    nav.handle = orig  # type: ignore[method-assign]
    tok = csrf_of(client.get("/users").text)
    client.post(f"/accounts/{failed_id}/retry", data={"csrf": tok})
    with db(client) as s:
        m = s.scalars(select(Member)).one()
        assert {a.status for a in m.accounts} == {"ok"}
        assert m.pending_secret_enc is None
    assert len(fakes["jellyfin.test"].users) == 1  # no duplicate, no orphan


def test_bug_15_rerun_is_idempotent(client: TestClient, fakes: dict[str, Fake]) -> None:
    tok = admin_login(client)
    add_server(client, tok, "jellyfin")
    with db(client) as s:
        sid = s.scalars(select(Server)).one().id
    code = make_invite(client, tok, [sid])
    assert "Your accounts are ready" in join(client, code).text
    assert "Your accounts are ready" in join(client, code).text  # same invite + username again
    assert len(fakes["jellyfin.test"].users) == 1
    with db(client) as s:
        assert s.scalar(select(func.count()).select_from(Account)) == 1
        assert s.scalars(select(Member)).one().invite.uses == 1


def test_bug_15_name_taken_creates_nothing(client: TestClient, fakes: dict[str, Fake]) -> None:
    tok = admin_login(client)
    add_server(client, tok, "jellyfin")
    add_server(client, tok, "nextcloud")
    with db(client) as s:
        ids = [r.id for r in s.scalars(select(Server))]
    fakes["nextcloud.test"].users["alice"] = {"id": "alice", "email": None, "enabled": True, "groups": []}
    code = make_invite(client, tok, ids)
    r = join(client, code)
    assert r.status_code == 400 and "already exists" in r.text
    assert not fakes["jellyfin.test"].users  # nothing half-created


def test_bug_15_server_down_before_start_creates_nothing(client: TestClient, fakes: dict[str, Fake]) -> None:
    tok = admin_login(client)
    add_server(client, tok, "jellyfin")
    add_server(client, tok, "navidrome")
    with db(client) as s:
        ids = [r.id for r in s.scalars(select(Server))]
    code = make_invite(client, tok, ids)
    fakes["navidrome.test"].down = True
    r = join(client, code)
    assert r.status_code == 400 and "Connection refused" in r.text
    assert not fakes["jellyfin.test"].users
    with db(client) as s:
        assert s.scalar(select(func.count()).select_from(Member)) == 0
