"""FastAPI app: admin UI, invite join flow, /health. Server-rendered Jinja2, plain forms."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from starlette.middleware.sessions import SessionMiddleware

from . import __version__
from .auth import (
    DUMMY_HASH,
    MIN_PASSWORD_LEN,
    csrf_ok,
    csrf_token,
    hash_password,
    new_invite_code,
    new_totp_secret,
    totp_uri,
    verify_password,
    verify_totp,
)
from .config import Settings
from .crypto import Box
from .db import (
    Account,
    Admin,
    AuditLog,
    Invite,
    InviteServer,
    Member,
    Server,
    Setting,
    make_engine,
    make_sessionmaker,
    utcnow,
)
from .i18n import LANGS, error_text, pick_lang, t
from .netutil import ProxyHeadersMiddleware
from .providers import PROVIDERS
from .ratelimit import RateLimiter
from .service import Service, invite_state

log = logging.getLogger("invite_hub")
HERE = Path(__file__).parent
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
EXPIRY_INTERVAL = 300  # seconds between scheduler runs

# Client apps per service and platform, checked against each project's own download page in Dec 2026.
# Empty platforms are hidden. Navidrome has no official app; these are clients listed on navidrome.org/apps.
_JF_DESKTOP = ("Jellyfin Desktop", "https://github.com/jellyfin/jellyfin-desktop/releases")
_SWIFTFIN = "https://apps.apple.com/app/swiftfin/id1604098728"
_FEISHIN = ("Feishin", "https://github.com/jeffvli/feishin/releases")
_SUPERSONIC = ("Supersonic", "https://github.com/supersonic-app/supersonic/releases")
_NC_DESKTOP = ("Nextcloud desktop", "https://nextcloud.com/install/#desktop-files")
APP_LINKS: dict[str, dict[str, list[tuple[str, str]]]] = {
    "jellyfin": {
        "tv": [
            ("Android TV / Google TV", "https://play.google.com/store/apps/details?id=org.jellyfin.androidtv"),
            ("Fire TV", "https://www.amazon.com/gp/aw/d/B07TX7Z725"),
            ("Apple TV (Swiftfin)", _SWIFTFIN),
            ("Samsung", "https://www.samsung.com/us/tvs/smart-tv/samsung-tv-apps-detail/?appId=3202007021208"),
            ("LG", "https://us.lgappstv.com/main/tvapp/detail?appId=1030579"),
            ("Roku", "https://channelstore.roku.com/details/592369/jellyfin"),
            ("Xbox", "https://apps.microsoft.com/detail/9P2DRTG62QF8"),
        ],
        "android": [
            ("Google Play", "https://play.google.com/store/apps/details?id=org.jellyfin.mobile"),
            ("F-Droid", "https://f-droid.org/packages/org.jellyfin.mobile/"),
        ],
        "ios": [
            ("Jellyfin", "https://apps.apple.com/app/jellyfin-mobile/id1480192618"),
            ("Swiftfin", _SWIFTFIN),
        ],
        "windows": [_JF_DESKTOP],
        "macos": [_JF_DESKTOP, ("Swiftfin (Apple Silicon)", _SWIFTFIN)],
        "linux": [("Jellyfin Desktop (Flathub)", "https://flathub.org/apps/org.jellyfin.JellyfinDesktop")],
    },
    "navidrome": {
        "android": [
            ("Symfonium", "https://play.google.com/store/apps/details?id=app.symfonik.music.player"),
            ("Tempus", "https://f-droid.org/packages/com.eddyizm.degoogled.tempus"),
            ("Substreamer", "https://play.google.com/store/apps/details?id=com.ghenry22.substream2"),
        ],
        "ios": [
            ("Amperfy", "https://apps.apple.com/app/amperfy-music/id1530145038"),
            ("play:Sub", "https://apps.apple.com/app/id955329386"),
            ("Substreamer", "https://apps.apple.com/app/substreamer/id1012991665"),
        ],
        "windows": [_FEISHIN, _SUPERSONIC],
        "macos": [_FEISHIN, _SUPERSONIC],
        "linux": [
            ("Feishin (Flathub)", "https://flathub.org/apps/org.jeffvli.feishin"),
            ("Supersonic (Flathub)", "https://flathub.org/apps/io.github.dweymouth.supersonic"),
        ],
    },
    "nextcloud": {
        "android": [
            ("Google Play", "https://play.google.com/store/apps/details?id=com.nextcloud.client"),
            ("F-Droid", "https://f-droid.org/packages/com.nextcloud.client/"),
        ],
        "ios": [("App Store", "https://apps.apple.com/app/nextcloud/id1125420102")],
        "windows": [_NC_DESKTOP],
        "macos": [_NC_DESKTOP],
        "linux": [("Nextcloud desktop (Flathub)", "https://flathub.org/apps/com.nextcloud.desktopclient.nextcloud")],
    },
    "immich": {  # no desktop or TV app: the web address above works in any browser
        "android": [
            ("Google Play", "https://get.immich.app/android"),
            ("F-Droid", "https://f-droid.org/packages/app.alextran.immich/"),
        ],
        "ios": [("App Store", "https://get.immich.app/ios")],
    },
}


def avatar_colour(name: str) -> str:
    """Every person always gets the same avatar colour."""
    h = 7
    for ch in name.lower():
        h = (h * 31 + ord(ch)) & 0xFFFFFFFF
    return f"c{h % 8}"


def create_app(
    settings: Settings, transport: httpx.AsyncBaseTransport | None = None, run_scheduler: bool = True
) -> FastAPI:
    engine = make_engine(settings.db_url)
    sessions = make_sessionmaker(engine)
    box = Box(settings.secret_key)
    svc = Service(sessions, box, transport)
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    limits = {
        "login": RateLimiter(10, 300),
        "invite": RateLimiter(60, 60),
        "join": RateLimiter(10, 600),
        "reset": RateLimiter(20, 600),
    }

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(scheduler()) if run_scheduler else None
        yield
        if task:
            task.cancel()

    async def scheduler() -> None:
        while True:
            try:
                n = await svc.run_expiry()
                if n:
                    log.info("expiry: acted on %d member(s)", n)
            except Exception:  # keep the loop alive; the error is in the log
                log.exception("expiry job failed")
            await asyncio.sleep(EXPIRY_INTERVAL)

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.service = svc
    app.state.sessions = sessions
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    # ---- helpers ------------------------------------------------------------------------------

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def lang_of(request: Request) -> str:
        return pick_lang(request.cookies.get("lang"), request.headers.get("accept-language"))

    def render(request: Request, name: str, status: int = 200, **ctx: Any) -> HTMLResponse:
        lang = lang_of(request)
        ctx.update(
            request=request,
            lang=lang,
            langs=LANGS,
            _=lambda key, **kw: t(lang, key, **kw),
            err=lambda code, message="", status=None: error_text(lang, code, message, status),
            csrf=csrf_token(request.session),
            admin=request.session.get("admin"),
            flash=request.session.pop("flash", None),
            public_url=settings.public_url,
            version=__version__,
            path=request.url.path,
            colour=avatar_colour,
            failed_count=failed_accounts() if request.session.get("admin") else 0,
        )
        return templates.TemplateResponse(request, name, ctx, status_code=status)

    def failed_accounts() -> int:
        with sessions() as db:
            return db.scalar(select(func.count()).select_from(Account).where(Account.status == "failed")) or 0

    def limited(request: Request, bucket: str) -> None:
        if not limits[bucket].hit(client_ip(request)):
            raise HTTPException(429, t(lang_of(request), "rate_limited"))

    async def check_csrf(request: Request) -> None:
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return
        form = await request.form()
        submitted = form.get("csrf")
        if not csrf_ok(request.session, submitted if isinstance(submitted, str) else None):
            if "invitehub_session" not in request.cookies:
                # The browser dropped the cookie: usually a Secure cookie on a plain-http address.
                key = "csrf.no_cookie_https" if settings.secure_cookies else "csrf.no_cookie"
                raise HTTPException(403, t(lang_of(request), key, public_url=settings.public_url))
            raise HTTPException(403, t(lang_of(request), "csrf"))

    def require_admin(request: Request) -> str:
        name = request.session.get("admin")
        if not isinstance(name, str):
            raise HTTPException(303, headers={"Location": "/login"})
        return name

    def get_setting(key: str, default: str = "") -> str:
        with sessions() as db:
            row = db.get(Setting, key)
            return row.value if row else default

    def has_admin() -> bool:
        with sessions() as db:
            return bool(db.scalar(select(func.count()).select_from(Admin)))

    def parse_dt(v: str) -> datetime | None:
        return datetime.fromisoformat(v) if v.strip() else None

    def parse_int(v: str) -> int | None:
        return int(v) if v.strip() else None

    # ---- public -------------------------------------------------------------------------------

    @app.get("/health")
    def health() -> PlainTextResponse:
        return PlainTextResponse("ok")  # touches no session, so no cookie is set

    @app.get("/lang/{code}")
    def set_lang(code: str, request: Request) -> RedirectResponse:
        back = request.headers.get("referer", "/")
        if not back.startswith(settings.public_url) and not back.startswith("/"):
            back = "/"
        r = RedirectResponse(back, 303)
        if code in LANGS:
            r.set_cookie("lang", code, max_age=31536000, samesite="lax", secure=settings.secure_cookies)
        return r

    pub = APIRouter(dependencies=[Depends(check_csrf)])

    @pub.get("/setup", response_class=HTMLResponse)
    def setup_form(request: Request) -> Response:
        if has_admin():
            return RedirectResponse("/login", 303)
        return render(request, "setup.html", guest=True)

    @pub.post("/setup")
    def setup(request: Request, username: str = Form(), password: str = Form(), password2: str = Form()) -> Response:
        if has_admin():
            return RedirectResponse("/login", 303)
        error = None
        if not USERNAME_RE.match(username):
            error = "join.username_invalid"
        elif len(password) < MIN_PASSWORD_LEN:
            error = "join.password_short"
        elif password != password2:
            error = "join.password_mismatch"
        if error:
            return render(request, "setup.html", 400, guest=True, error=error, username=username)
        with sessions() as db, db.begin():
            if db.scalar(select(func.count()).select_from(Admin)):
                return RedirectResponse("/login", 303)
            db.add(Admin(username=username, password_hash=hash_password(password)))
        request.session.clear()
        request.session["admin"] = username
        return RedirectResponse("/", 303)

    @pub.get("/login", response_class=HTMLResponse)
    def login_form(request: Request) -> Response:
        if not has_admin():
            return RedirectResponse("/setup", 303)
        if request.session.get("admin"):
            return RedirectResponse("/", 303)
        return render(request, "login.html", guest=True)

    @pub.post("/login")
    def login(request: Request, username: str = Form(), password: str = Form(), totp: str = Form("")) -> Response:
        limited(request, "login")
        with sessions() as db:
            admin = db.scalar(select(Admin).where(Admin.username == username))
        ok = verify_password(admin.password_hash if admin else DUMMY_HASH, password) and admin is not None
        if ok and admin and admin.totp_secret_enc:
            ok = verify_totp(box.open(admin.totp_secret_enc)["secret"], totp)
        if not ok:
            return render(request, "login.html", 401, guest=True, error="login.bad", username=username)
        request.session.clear()  # new session id on login
        request.session["admin"] = username
        return RedirectResponse("/", 303)

    @pub.post("/logout")
    def logout(request: Request) -> RedirectResponse:
        request.session.clear()
        return RedirectResponse("/login", 303)

    @pub.get("/j/{code}", response_class=HTMLResponse)
    def join_form(code: str, request: Request) -> Response:
        limited(request, "invite")
        with sessions() as db:
            inv = db.scalar(select(Invite).where(Invite.code == code))
        if inv is None or invite_state(inv) != "active":
            return render(request, "join.html", 404, guest=True, invite=None)
        return render(request, "join.html", guest=True, invite=inv)

    @pub.post("/j/{code}", response_class=HTMLResponse)
    async def join(
        code: str,
        request: Request,
        username: str = Form(),
        password: str = Form(),
        password2: str = Form(),
        email: str = Form(""),
        passphrase: str = Form(""),
    ) -> Response:
        limited(request, "join")
        with sessions() as db:
            inv = db.scalar(select(Invite).where(Invite.code == code))
        if inv is None:
            return render(request, "join.html", 404, guest=True, invite=None)
        error = None
        if not USERNAME_RE.match(username.strip()):
            error = "join.username_invalid"
        elif len(password) < MIN_PASSWORD_LEN:
            error = "join.password_short"
        elif password != password2:
            error = "join.password_mismatch"
        form = {"username": username, "email": email}
        if error:
            return render(request, "join.html", 400, guest=True, invite=inv, error=error, form=form)
        out = await svc.join(code, username, email.strip() or None, password, passphrase)
        if out.error:
            return render(
                request, "join.html", 400, guest=True, invite=inv, error=out.error, detail=out.error_detail, form=form
            )
        return render(request, "joined.html", guest=True, outcome=out, seerr=get_setting("seerr_url"), apps=APP_LINKS)

    @pub.get("/reset/{token}", response_class=HTMLResponse)
    def reset_form(token: str, request: Request) -> Response:
        limited(request, "invite")
        found = svc.find_reset(token)
        if found is None:
            return render(request, "reset.html", 404, guest=True, member=None)
        return render(request, "reset.html", guest=True, member=found[1])

    @pub.post("/reset/{token}", response_class=HTMLResponse)
    async def reset(
        token: str, request: Request, pin: str = Form(), password: str = Form(), password2: str = Form()
    ) -> Response:
        limited(request, "reset")
        error = None
        if len(password) < MIN_PASSWORD_LEN:
            error = "join.password_short"
        elif password != password2:
            error = "join.password_mismatch"
        else:
            out = await svc.reset_password(token, pin, password)
            if not out.error:
                return render(request, "reset.html", guest=True, member=out.member, outcome=out)
            error = out.error
        found = svc.find_reset(token)  # gone after the last allowed wrong PIN
        return render(request, "reset.html", 400, guest=True, member=found[1] if found else None, error=error)

    app.include_router(pub)

    # ---- admin --------------------------------------------------------------------------------

    adm = APIRouter(dependencies=[Depends(check_csrf), Depends(require_admin)])

    def overview() -> dict[str, Any]:
        with sessions() as db:
            servers = db.scalars(select(Server).order_by(Server.name)).all()
            invites = db.scalars(select(Invite).order_by(Invite.created_at.desc())).all()
            members = db.scalar(select(func.count()).select_from(Member).where(Member.status != "deleted")) or 0
        return {
            "servers": servers,
            "invites": invites,
            "members": members,
            "active": sum(1 for i in invites if invite_state(i) == "active"),
            "kinds": PROVIDERS,
            "state": invite_state,
        }

    @adm.get("/", response_class=HTMLResponse)
    def dashboard(request: Request) -> Response:
        return render(request, "dashboard.html", **overview())

    @adm.get("/servers", response_class=HTMLResponse)
    def servers_page(request: Request) -> Response:
        return render(request, "servers.html", **overview())

    @adm.get("/invites", response_class=HTMLResponse)
    def invites_page(request: Request) -> Response:
        return render(request, "invites.html", **overview())

    def server_ctx(kind: str) -> dict[str, Any]:
        return {"kind": kind, "fields": PROVIDERS[kind].FIELDS}

    @adm.get("/servers/new", response_class=HTMLResponse)
    def server_new(request: Request, kind: str = "jellyfin") -> Response:
        if kind not in PROVIDERS:
            raise HTTPException(404)
        return render(request, "server_form.html", server=None, **server_ctx(kind))

    @adm.get("/servers/{sid}/edit", response_class=HTMLResponse)
    def server_edit(sid: int, request: Request) -> Response:
        with sessions() as db:
            server = db.get(Server, sid)
        if server is None:
            raise HTTPException(404)
        creds = box.open(server.credentials_enc)
        visible = {k: creds.get(k, "") for k, _, secret in PROVIDERS[server.kind].FIELDS if not secret}
        return render(request, "server_form.html", server=server, values=visible, **server_ctx(server.kind))

    async def _save(request: Request, actor: str, sid: int | None) -> Response:
        form = await request.form()
        f = {k: str(v) for k, v in form.items()}
        kind = f.get("kind", "")
        if sid is None and kind not in PROVIDERS:
            raise HTTPException(400)
        with sessions() as db:
            kind = db.get_one(Server, sid).kind if sid else kind
        creds = {name: f.get(name, "").strip() for name, _, _ in PROVIDERS[kind].FIELDS}
        report, row, error = await svc.save_server(
            actor,
            kind,
            f.get("name", "").strip() or kind,
            f.get("internal_url", "").strip(),
            f.get("public_url", "").strip(),
            creds,
            sid,
        )
        if row is not None:
            return RedirectResponse(f"/servers?saved={row.id}", 303)
        values = {k: v for k, v in f.items() if k in {n for n, _, s in PROVIDERS[kind].FIELDS if not s}}
        diag = diagnostics(kind, f.get("internal_url", ""), report)
        server = None
        if sid:
            with sessions() as db:
                server = db.get(Server, sid)
        return render(
            request,
            "server_form.html",
            400,
            server=server,
            report=report,
            error=error,
            form=f,
            values=values,
            diag=diag,
            **server_ctx(kind),
        )

    @adm.post("/servers")
    async def server_create(request: Request, actor: str = Depends(require_admin)) -> Response:
        return await _save(request, actor, None)

    @adm.post("/servers/{sid}")
    async def server_update(sid: int, request: Request, actor: str = Depends(require_admin)) -> Response:
        return await _save(request, actor, sid)

    @adm.post("/servers/{sid}/test", response_class=HTMLResponse)
    async def server_test(sid: int, request: Request) -> Response:
        with sessions() as db:
            server = db.get(Server, sid)
        if server is None:
            raise HTTPException(404)
        report = await svc.provider(server).test()
        return render(
            request,
            "server_test.html",
            server=server,
            report=report,
            diag=diagnostics(server.kind, server.internal_url, report),
        )

    @adm.post("/servers/{sid}/delete")
    def server_delete(sid: int, actor: str = Depends(require_admin)) -> Response:
        with sessions() as db, db.begin():
            server = db.get(Server, sid)
            if server:
                db.delete(server)
                svc.audit(db, actor, "server.delete", "ok", server.name, sid)
        return RedirectResponse("/servers", 303)

    def diagnostics(kind: str, url: str, report: Any) -> str:
        """Bug 5: everything useful for a bug report, nothing secret."""
        from urllib.parse import urlsplit

        u = urlsplit(url)
        return json.dumps(
            {
                "invite_hub": __version__,
                "provider": kind,
                "server_version": report.version,
                "url": f"{u.scheme}://{u.hostname}:{u.port or ''}{u.path}",
                "steps": [
                    {"step": s.name, "ok": s.ok, "code": str(s.code), "http": s.status, "message": s.message}
                    for s in report.steps
                ],
                "at": utcnow().isoformat(timespec="seconds") + "Z",
            },
            indent=2,
        )

    @adm.get("/servers/{sid}/libraries")
    async def server_libraries(sid: int) -> JSONResponse:
        with sessions() as db:
            server = db.get_one(Server, sid)
        res = await svc.provider(server).list_libraries()
        return JSONResponse([{"id": x.id, "name": x.name} for x in res.value or []])

    @adm.get("/invites/new", response_class=HTMLResponse)
    async def invite_new(request: Request) -> Response:
        with sessions() as db:
            servers = db.scalars(select(Server).order_by(Server.name)).all()
        libs = {}
        for s in servers:
            res = await svc.provider(s).list_libraries()
            libs[s.id] = res.value or []
        default_exp = (utcnow() + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M")
        return render(request, "invite_form.html", servers=servers, libs=libs, default_exp=default_exp, kinds=PROVIDERS)

    @adm.post("/invites")
    async def invite_create(request: Request, actor: str = Depends(require_admin)) -> Response:
        f = await request.form()
        g = lambda k: str(f.get(k, "") or "")  # noqa: E731
        server_ids = [int(str(x)) for x in f.getlist("server")]
        try:
            expires = parse_dt(g("expires_at"))
            max_uses, lifetime, delete_after = (
                parse_int(g("max_uses")),
                parse_int(g("lifetime_days")),
                parse_int(g("delete_after_days")),
            )
        except ValueError:
            raise HTTPException(400, "invalid number or date") from None
        if not server_ids or any(v is not None and v < 1 for v in (max_uses, lifetime)) or (delete_after or 0) < 0:
            raise HTTPException(400, "pick at least one server; numbers must be positive")
        with sessions() as db, db.begin():
            inv = Invite(
                code=new_invite_code(),
                label=g("label")[:100],
                expires_at=expires,
                max_uses=max_uses,
                lifetime_days=lifetime,
                delete_after_days=delete_after,
                passphrase_hash=hash_password(g("passphrase")) if g("passphrase") else None,
            )
            for sid in server_ids:
                if db.get(Server, sid) is None:
                    raise HTTPException(400, "unknown server")
                try:
                    quota_gb = float(g(f"quota_{sid}").replace(",", ".")) if g(f"quota_{sid}").strip() else None
                except ValueError:
                    raise HTTPException(400, "storage limit must be a number of GB") from None
                if quota_gb is not None and quota_gb <= 0:
                    raise HTTPException(400, "storage limit must be more than 0 GB")
                inv.targets.append(
                    InviteServer(
                        server_id=sid,
                        settings={
                            "libraries": [str(x) for x in f.getlist(f"lib_{sid}")],
                            "is_admin": g(f"admin_{sid}") == "on",
                            "remote_access": g(f"remote_{sid}") == "on",
                            "hidden": g(f"hidden_{sid}") == "on",
                            "quota_bytes": round(quota_gb * 1024**3) if quota_gb else None,
                        },
                    )
                )
            db.add(inv)
            db.flush()
            svc.audit(db, actor, "invite.create", "ok", inv.code[:6] + "…")
            iid = inv.id
        return RedirectResponse(f"/invites/{iid}", 303)

    @adm.get("/invites/{iid}", response_class=HTMLResponse)
    def invite_detail(iid: int, request: Request) -> Response:
        with sessions() as db:
            inv = db.get(Invite, iid)
            if inv is None:
                raise HTTPException(404)
            members = db.scalars(select(Member).where(Member.invite_id == iid).order_by(Member.created_at)).all()
        return render(
            request,
            "invite_detail.html",
            invite=inv,
            members=members,
            state=invite_state(inv),
            link=f"{settings.public_url}/j/{inv.code}",
        )

    @adm.post("/invites/{iid}/revoke")
    def invite_revoke(iid: int, actor: str = Depends(require_admin)) -> Response:
        with sessions() as db, db.begin():
            inv = db.get_one(Invite, iid)
            inv.revoked = True
            svc.audit(db, actor, "invite.revoke", "ok", inv.code[:6] + "…")
        return RedirectResponse(f"/invites/{iid}", 303)

    @adm.get("/users", response_class=HTMLResponse)
    async def users(request: Request, server: int | None = None) -> Response:
        with sessions() as db:
            members = db.scalars(select(Member).order_by(Member.created_at.desc())).all()
            servers = db.scalars(select(Server).order_by(Server.name)).all()
        remote = None
        if server is not None:
            s = next((x for x in servers if x.id == server), None)
            if s is not None:
                remote = await svc.provider(s).list_users()
        return render(request, "users.html", members=members, servers=servers, remote=remote, selected=server)

    @adm.post("/members/{mid}/{action}")
    async def member_action(mid: int, action: str, request: Request, actor: str = Depends(require_admin)) -> Response:
        if action == "extend":
            results = await svc.extend_member(actor, mid, 30)
        elif action in ("disable", "enable", "delete"):
            results = await svc.set_member_status(actor, mid, action)
        elif action == "reset":
            made = svc.start_reset(actor, mid)
            if made is None:
                raise HTTPException(400, t(lang_of(request), "reset.not_possible"))
            member, token, pin = made
            # Shown in this response only: neither the link nor the PIN can be read back later.
            page = render(
                request, "reset_link.html", member=member, link=f"{settings.public_url}/reset/{token}", pin=pin
            )
            page.headers["Cache-Control"] = "no-store"
            return page
        else:
            raise HTTPException(404)
        failed = [r for r in results if not r.ok]
        if failed:
            lang = lang_of(request)
            msg = "; ".join(f"{r.server_name}: {error_text(lang, r.code, r.message, r.status)}" for r in failed)
            request.session["flash"] = msg
        return RedirectResponse("/users", 303)

    @adm.post("/accounts/{aid}/retry")
    async def account_retry(aid: int, request: Request, actor: str = Depends(require_admin)) -> Response:
        out = await svc.retry_account(actor, aid)
        lang = lang_of(request)
        if isinstance(out, str):
            request.session["flash"] = t(
                lang,
                out,
                message="the invitee's password is no longer stored; ask them to open their invite link again",
            )
        elif not out.ok:
            request.session["flash"] = f"{out.server_name}: {error_text(lang, out.code, out.message, out.status)}"
        return RedirectResponse("/users", 303)

    @adm.get("/audit", response_class=HTMLResponse)
    def audit(request: Request) -> Response:
        with sessions() as db:
            rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(500)).all()
        return render(request, "audit.html", rows=rows)

    @adm.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request, actor: str = Depends(require_admin)) -> Response:
        with sessions() as db:
            admin = db.scalar(select(Admin).where(Admin.username == actor))
        pending = request.session.get("totp_pending")
        return render(
            request,
            "settings.html",
            seerr=get_setting("seerr_url"),
            totp_on=bool(admin and admin.totp_secret_enc),
            pending=pending,
            uri=totp_uri(pending, actor) if pending else None,
        )

    @adm.post("/settings")
    def settings_save(seerr_url: str = Form(""), actor: str = Depends(require_admin)) -> Response:
        seerr_url = seerr_url.strip()
        if seerr_url and not seerr_url.startswith(("http://", "https://")):
            raise HTTPException(400, "Seerr URL must start with http:// or https://")
        with sessions() as db, db.begin():
            db.merge(Setting(key="seerr_url", value=seerr_url))
            svc.audit(db, actor, "settings.save", "ok")
        return RedirectResponse("/settings", 303)

    @adm.post("/settings/totp")
    def totp_toggle(
        request: Request, action: str = Form(), code: str = Form(""), actor: str = Depends(require_admin)
    ) -> Response:
        with sessions() as db, db.begin():
            admin = db.scalar(select(Admin).where(Admin.username == actor))
            assert admin is not None
            if action == "start":
                request.session["totp_pending"] = new_totp_secret()
            elif action == "confirm":
                pending = request.session.get("totp_pending")
                if pending and verify_totp(pending, code):
                    admin.totp_secret_enc = box.seal({"secret": pending})
                    request.session.pop("totp_pending", None)
                    svc.audit(db, actor, "totp.enable", "ok")
            elif (
                action == "disable"
                and admin.totp_secret_enc
                and verify_totp(box.open(admin.totp_secret_enc)["secret"], code)
            ):
                admin.totp_secret_enc = None
                svc.audit(db, actor, "totp.disable", "ok")
        return RedirectResponse("/settings", 303)

    app.include_router(adm)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> Response:
        if exc.status_code == 303 and exc.headers:
            return RedirectResponse(exc.headers["Location"], 303)
        return render(request, "error.html", exc.status_code, message=str(exc.detail))

    # Order matters: proxy headers are resolved first, then the session cookie.
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        session_cookie="invitehub_session",
        same_site="lax",
        https_only=settings.secure_cookies,
        max_age=12 * 3600,
    )
    app.add_middleware(ProxyHeadersMiddleware, trusted=settings.trusted_proxies)

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        resp: Response = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp

    return app
