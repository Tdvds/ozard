"""Business logic: server test/save, invites, joining, retries, user lifecycle, expiry.

shortcut: SQLAlchemy is used synchronously inside async handlers; SQLite calls are sub-millisecond
for this app's size. Move to run_in_threadpool if the DB ever becomes remote.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from .auth import hash_password, new_invite_code, new_pin, verify_password
from .crypto import Box
from .db import Account, AuditLog, Invite, InviteServer, Member, PasswordReset, Server, utcnow
from .providers import Code, HttpProvider, NewUser, TestReport, make_provider
from .providers.base import trace

log = logging.getLogger("invite_hub")

RESET_LIFETIME = timedelta(hours=24)
MAX_PIN_ATTEMPTS = 5


# ---- invite state machine ---------------------------------------------------------------------


def invite_state(inv: Invite, now: datetime | None = None) -> str:
    now = now or utcnow()
    if inv.revoked:
        return "revoked"
    if inv.expires_at is not None and now >= inv.expires_at:
        return "expired"
    if inv.max_uses is not None and inv.uses >= inv.max_uses:
        return "exhausted"
    return "active"


@contextlib.contextmanager
def tracing() -> Iterator[list[str]]:
    lines: list[str] = []
    tok = trace.set(lines)
    try:
        yield lines
    finally:
        trace.reset(tok)


@dataclass
class ServerOutcome:
    server_id: int
    server_name: str
    kind: str
    public_url: str
    ok: bool
    code: str = "ok"
    message: str = ""
    status: int | None = None


@dataclass
class JoinOutcome:
    member: Member | None
    results: list[ServerOutcome] = field(default_factory=list)
    error: str | None = None  # an i18n key when the whole join was refused
    error_detail: str = ""

    @property
    def all_ok(self) -> bool:
        return self.error is None and all(r.ok for r in self.results)


class Service:
    def __init__(
        self, sessions: sessionmaker[Session], box: Box, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self.sessions = sessions
        self.box = box
        self.transport = transport  # tests inject fake provider servers here

    # ---- providers & audit ----------------------------------------------------------------

    def provider(self, server: Server) -> HttpProvider:
        return make_provider(server.kind, server.internal_url, self.box.open(server.credentials_enc), self.transport)

    @staticmethod
    def audit(
        db: Session,
        actor: str,
        action: str,
        outcome: str,
        target: str = "",
        server_id: int | None = None,
        lines: list[str] | None = None,
        note: str = "",
    ) -> None:
        summary = "; ".join(lines or [])
        if note:
            summary = f"{note} | {summary}" if summary else note
        db.add(
            AuditLog(
                actor=actor, action=action, outcome=outcome, target=target, server_id=server_id, summary=summary[:4000]
            )
        )

    # ---- servers (bug 7: persist only after the full test passes) ----------------------------

    async def test_server(self, kind: str, url: str, creds: dict[str, Any]) -> TestReport:
        return await make_provider(kind, url, creds, self.transport).test()

    async def save_server(
        self,
        actor: str,
        kind: str,
        name: str,
        internal_url: str,
        public_url: str,
        creds: dict[str, Any],
        server_id: int | None = None,
    ) -> tuple[TestReport, Server | None, str | None]:
        """Test first; only a fully passing test is written, in one transaction. Returns (report, row, error key)."""
        if server_id is not None:
            with self.sessions() as db:
                current = db.get(Server, server_id)
                if current is None:
                    return TestReport(), None, "err.not_found"
                # Empty secret fields mean "keep the stored value".
                creds = {**self.box.open(current.credentials_enc), **{k: v for k, v in creds.items() if v}}
                kind = current.kind
        with tracing() as lines:
            report = await self.test_server(kind, internal_url, creds)
        with self.sessions() as db, db.begin():
            if not report.ok:
                self.audit(db, actor, "server.test", "failed", name, server_id, lines)
                return report, None, None
            try:
                with db.begin_nested():
                    if server_id is None:
                        row = Server(
                            kind=kind,
                            name=name,
                            internal_url=internal_url.rstrip("/"),
                            public_url=public_url.rstrip("/"),
                            credentials_enc=self.box.seal(creds),
                        )
                        db.add(row)
                    else:
                        row = db.get_one(Server, server_id)
                        # One UPDATE: URL and credentials change together or not at all.
                        row.name, row.internal_url, row.public_url = (
                            name,
                            internal_url.rstrip("/"),
                            public_url.rstrip("/"),
                        )
                        row.credentials_enc = self.box.seal(creds)
                    db.flush()
            except IntegrityError:
                self.audit(db, actor, "server.save", "duplicate", name, server_id, lines)
                return report, None, "server.duplicate"
            self.audit(db, actor, "server.save", "ok", name, row.id, lines)
        return report, row, None

    # ---- joining ----------------------------------------------------------------------------

    async def join(
        self, code: str, username: str, email: str | None, password: str, passphrase: str | None = None
    ) -> JoinOutcome:
        username = username.strip()
        with self.sessions() as db:
            inv = db.scalar(select(Invite).where(Invite.code == code))
            if inv is None:
                return JoinOutcome(None, error="join.unavailable")
            if inv.passphrase_hash and not verify_password(inv.passphrase_hash, passphrase or ""):
                return JoinOutcome(None, error="join.bad_passphrase")
            targets = list(inv.targets)
            if any(t.server.kind == "immich" for t in targets) and not email:
                return JoinOutcome(None, error="join.email_required")
            member = db.scalar(select(Member).where(Member.invite_id == inv.id, Member.username == username))
            is_new = member is None
            if is_new and invite_state(inv) != "active":
                return JoinOutcome(None, error="join.unavailable")
            if not is_new and invite_state(inv) in ("revoked", "expired"):
                return JoinOutcome(None, error="join.unavailable")
            existing = {a.server_id: a for a in (member.accounts if member else [])}

        todo = [t for t in targets if not (existing.get(t.server_id) and existing[t.server_id].status == "ok")]

        # Pre-check every server before creating anything, so a taken name never causes a partial join.
        for t in todo:
            acct = existing.get(t.server_id)
            if acct is not None:
                continue  # we attempted before: adoption is handled in _provision
            with tracing() as lines:
                found = await self.provider(t.server).find_user(username, email)
            if not found.ok:
                with self.sessions() as db, db.begin():
                    self.audit(db, "invitee", "join.precheck", str(found.code), username, t.server_id, lines)
                return JoinOutcome(
                    None, error="err." + str(found.code), error_detail=f"{t.server.name}: {found.message}"
                )
            if found.value is not None:
                return JoinOutcome(None, error="err.conflict", error_detail=t.server.name)

        with self.sessions() as db, db.begin():
            if is_new:
                # Atomically reserve one use; loses the race cleanly if the invite just ran out.
                reserved = db.execute(
                    update(Invite)
                    .where(Invite.id == inv.id)
                    .where((Invite.max_uses.is_(None)) | (Invite.uses < Invite.max_uses))
                    .values(uses=Invite.uses + 1)
                ).rowcount
                if not reserved:
                    return JoinOutcome(None, error="join.unavailable")
                expires = utcnow() + timedelta(days=inv.lifetime_days) if inv.lifetime_days else None
                member = Member(invite_id=inv.id, username=username, email=email or None, expires_at=expires)
                db.add(member)
                db.flush()
            assert member is not None
            member_id = member.id

        outcome = JoinOutcome(None)
        for t in targets:
            if existing.get(t.server_id) and existing[t.server_id].status == "ok":
                outcome.results.append(
                    ServerOutcome(t.server_id, t.server.name, t.server.kind, t.server.public_url, True)
                )
                continue
            outcome.results.append(await self._provision(member_id, t, password, "invitee"))

        with self.sessions() as db, db.begin():
            m = db.get_one(Member, member_id)
            m.pending_secret_enc = None if outcome.all_ok else self.box.seal({"password": password})
            outcome.member = m
        return outcome

    async def _provision(self, member_id: int, target: InviteServer, password: str, actor: str) -> ServerOutcome:
        """Create (or adopt) one account. Idempotent: safe to run again for the same member and server."""
        with self.sessions() as db, db.begin():
            member = db.get_one(Member, member_id)
            server = db.get_one(Server, target.server_id)  # always the current row, never a cached copy
            acct = db.scalar(select(Account).where(Account.member_id == member_id, Account.server_id == server.id))
            if acct is None:
                acct = Account(member_id=member_id, server_id=server.id, status="pending")
                db.add(acct)
            acct.status = "pending"
            username, email = member.username, member.email
        prov = self.provider(server)
        out = ServerOutcome(server.id, server.name, server.kind, server.public_url, False)
        with tracing() as lines:
            remote_id: str | None = None
            # An earlier attempt may have created the user before failing (e.g. timeout): adopt it.
            found = await prov.find_user(username, email)
            if found.ok and found.value is not None:
                remote_id = found.value.id
            elif not found.ok:
                out.code, out.message, out.status = str(found.code), found.message, found.status
            if remote_id is None and found.ok:
                res = await prov.create_user(NewUser(username, password, email, dict(target.settings or {})))
                if res.ok:
                    remote_id = res.value
                else:
                    out.code, out.message, out.status = str(res.code), res.message, res.status
        out.ok = remote_id is not None
        if out.ok:
            out.code = "ok"
        with self.sessions() as db, db.begin():
            acct = db.scalar(select(Account).where(Account.member_id == member_id, Account.server_id == server.id))
            assert acct is not None
            acct.status = "ok" if out.ok else "failed"
            acct.remote_id = remote_id
            acct.last_error = None if out.ok else f"{out.code}: {out.message}"[:1000]
            self.audit(db, actor, "account.create", out.code, username, server.id, lines)
        return out

    async def retry_account(self, actor: str, account_id: int) -> ServerOutcome | str:
        """Admin one-click retry for a failed account (bug 15). Returns an outcome or an i18n error key."""
        with self.sessions() as db:
            acct = db.get(Account, account_id)
            if acct is None:
                return "err.not_found"
            member = db.get_one(Member, acct.member_id)
            if not member.pending_secret_enc:
                return "err.unsupported"
            password = self.box.open(member.pending_secret_enc)["password"]
            target = db.scalar(
                select(InviteServer).where(
                    InviteServer.invite_id == member.invite_id, InviteServer.server_id == acct.server_id
                )
            )
            if target is None:
                target = InviteServer(server_id=acct.server_id, settings={})
                target.server = acct.server
        out = await self._provision(member.id, target, password, actor)
        with self.sessions() as db, db.begin():
            m = db.get_one(Member, member.id)
            if all(a.status in ("ok", "disabled") for a in m.accounts):
                m.pending_secret_enc = None
        return out

    # ---- lifecycle --------------------------------------------------------------------------

    async def _each_account(self, actor: str, member_id: int, action: str, new_status: str) -> list[ServerOutcome]:
        with self.sessions() as db:
            member = db.get_one(Member, member_id)
            accounts = [a for a in member.accounts if a.remote_id and a.status != "deleted"]
            username = member.username
        results = []
        for a in accounts:
            with self.sessions() as db:
                server = db.get_one(Server, a.server_id)
            prov = self.provider(server)
            with tracing() as lines:
                fn = {"disable": prov.disable_user, "enable": prov.enable_user, "delete": prov.delete_user}[action]
                res = await fn(a.remote_id or "")
            ok = res.ok or (action == "delete" and res.code == Code.NOT_FOUND)
            results.append(
                ServerOutcome(
                    server.id, server.name, server.kind, server.public_url, ok, str(res.code), res.message, res.status
                )
            )
            with self.sessions() as db, db.begin():
                row = db.get_one(Account, a.id)
                if ok:
                    row.status = new_status
                row.last_error = None if ok else f"{res.code}: {res.message}"[:1000]
                self.audit(db, actor, f"account.{action}", "ok" if ok else str(res.code), username, server.id, lines)
        return results

    async def set_member_status(self, actor: str, member_id: int, action: str) -> list[ServerOutcome]:
        status = {"disable": "disabled", "enable": "ok", "delete": "deleted"}[action]
        results = await self._each_account(actor, member_id, action, status)
        with self.sessions() as db, db.begin():
            m = db.get_one(Member, member_id)
            if all(r.ok for r in results):
                m.status = {"disable": "disabled", "enable": "active", "delete": "deleted"}[action]
                if action == "delete":
                    m.pending_secret_enc = None
        return results

    # ---- password reset -----------------------------------------------------------------------

    def start_reset(self, actor: str, member_id: int) -> tuple[Member, str, str] | None:
        """New link and PIN for an active member, replacing any earlier link. Returns (member, token, pin)."""
        token, pin = new_invite_code(), new_pin()
        with self.sessions() as db, db.begin():
            m = db.get(Member, member_id)
            if m is None or m.status != "active" or not any(a.status == "ok" for a in m.accounts):
                return None
            db.merge(
                PasswordReset(
                    member_id=m.id,
                    token_hash=hashlib.sha256(token.encode()).hexdigest(),
                    pin_hash=hash_password(pin),
                    expires_at=utcnow() + RESET_LIFETIME,
                    attempts=0,
                )
            )
            self.audit(db, actor, "password.link", "ok", m.username)
        return m, token, pin

    def find_reset(self, token: str) -> tuple[PasswordReset, Member] | None:
        """The usable reset for this link, or None if it is unknown, used, expired or locked."""
        with self.sessions() as db:
            row = db.scalar(
                select(PasswordReset).where(
                    PasswordReset.token_hash == hashlib.sha256(token.encode()).hexdigest(),
                    PasswordReset.expires_at > utcnow(),
                    PasswordReset.attempts < MAX_PIN_ATTEMPTS,
                )
            )
            member = db.get_one(Member, row.member_id) if row else None
        return (row, member) if row and member and member.status == "active" else None

    async def reset_password(self, token: str, pin: str, password: str) -> JoinOutcome:
        """Set the new password on every working account. The link stays usable until all of them succeed."""
        found = self.find_reset(token)
        if found is None:
            return JoinOutcome(None, error="reset.unavailable")
        reset, member = found
        same_link = (PasswordReset.member_id == member.id) & (PasswordReset.token_hash == reset.token_hash)
        # Count the attempt before checking the PIN, so parallel guesses cannot get past the limit.
        with self.sessions() as db, db.begin():
            counted = db.execute(
                update(PasswordReset)
                .where(same_link, PasswordReset.attempts < MAX_PIN_ATTEMPTS)
                .values(attempts=PasswordReset.attempts + 1)
            ).rowcount
        if not counted:
            return JoinOutcome(None, error="reset.unavailable")
        if not verify_password(reset.pin_hash, pin.strip()):
            with self.sessions() as db, db.begin():
                self.audit(db, "invitee", "password.reset", "bad_pin", member.username)
            return JoinOutcome(None, error="reset.bad_pin")

        outcome = JoinOutcome(member)
        for a in member.accounts:
            if a.status != "ok" or not a.remote_id:
                continue
            with tracing() as lines:
                res = await self.provider(a.server).set_password(a.remote_id, password)
            s = a.server
            outcome.results.append(
                ServerOutcome(s.id, s.name, s.kind, s.public_url, res.ok, str(res.code), res.message, res.status)
            )
            with self.sessions() as db, db.begin():
                self.audit(db, "invitee", "password.reset", str(res.code), member.username, s.id, lines)
        with self.sessions() as db, db.begin():
            if outcome.all_ok:
                db.execute(delete(PasswordReset).where(same_link))
            else:
                db.execute(update(PasswordReset).where(same_link).values(attempts=0))
            m = db.get_one(Member, member.id)
            if m.pending_secret_enc:  # an account still waiting for a retry must get the new password too
                m.pending_secret_enc = self.box.seal({"password": password})
        return outcome

    async def extend_member(self, actor: str, member_id: int, days: int) -> list[ServerOutcome]:
        with self.sessions() as db, db.begin():
            m = db.get_one(Member, member_id)
            base = max(m.expires_at or utcnow(), utcnow())
            m.expires_at = base + timedelta(days=days)
            was_disabled = m.status == "disabled"
            self.audit(db, actor, "member.extend", "ok", m.username, note=f"until {m.expires_at:%Y-%m-%d}")
        return await self.set_member_status(actor, member_id, "enable") if was_disabled else []

    async def run_expiry(self, now: datetime | None = None) -> int:
        """Scheduler job: disable expired members, then delete after the invite's grace period."""
        now = now or utcnow()
        acted = 0
        with self.sessions() as db:
            expired = db.scalars(select(Member).where(Member.status == "active", Member.expires_at <= now)).all()
            to_delete = [
                m
                for m in db.scalars(select(Member).where(Member.status == "disabled", Member.expires_at <= now))
                if m.invite
                and m.invite.delete_after_days is not None
                and m.expires_at
                and m.expires_at + timedelta(days=m.invite.delete_after_days) <= now
            ]
            stale = db.scalars(select(Member).where(Member.pending_secret_enc.is_not(None))).all()
        for m in expired:
            await self.set_member_status("scheduler", m.id, "disable")
            acted += 1
        for m in to_delete:
            await self.set_member_status("scheduler", m.id, "delete")
            acted += 1
        with self.sessions() as db, db.begin():
            for m in stale:  # never keep an invitee's password longer than 7 days
                if m.created_at <= now - timedelta(days=7):
                    db.get_one(Member, m.id).pending_secret_enc = None
        return acted
