from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, ForeignKey, String, Text, UniqueConstraint, create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)  # stored as naive UTC


class Base(DeclarativeBase):
    pass


class Admin(Base):
    __tablename__ = "admin"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text, default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Server(Base):
    __tablename__ = "server"
    __table_args__ = (UniqueConstraint("kind", "internal_url", name="uq_server_kind_url"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(100))
    internal_url: Mapped[str] = mapped_column(String(500))  # used by this app
    public_url: Mapped[str] = mapped_column(String(500))  # shown to invitees
    credentials_enc: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class Invite(Base):
    __tablename__ = "invite"
    id: Mapped[int] = mapped_column(primary_key=True)
    code: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    label: Mapped[str] = mapped_column(String(100), default="")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(default=None)
    max_uses: Mapped[int | None] = mapped_column(default=None)
    uses: Mapped[int] = mapped_column(default=0)
    passphrase_hash: Mapped[str | None] = mapped_column(Text, default=None)
    revoked: Mapped[bool] = mapped_column(default=False)
    lifetime_days: Mapped[int | None] = mapped_column(default=None)  # membership expiry
    delete_after_days: Mapped[int | None] = mapped_column(default=None)  # after expiry; None = never
    targets: Mapped[list[InviteServer]] = relationship(cascade="all, delete-orphan", lazy="selectin")


class InviteServer(Base):
    __tablename__ = "invite_server"
    invite_id: Mapped[int] = mapped_column(ForeignKey("invite.id", ondelete="CASCADE"), primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("server.id", ondelete="CASCADE"), primary_key=True)
    # {"libraries": [...], "is_admin": bool, "remote_access": bool, "hidden": bool}
    settings: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    server: Mapped[Server] = relationship(lazy="joined")


class Member(Base):
    """A person who joined through an invite."""

    __tablename__ = "member"
    __table_args__ = (UniqueConstraint("invite_id", "username", name="uq_member_invite_username"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    invite_id: Mapped[int | None] = mapped_column(ForeignKey("invite.id", ondelete="SET NULL"))
    username: Mapped[str] = mapped_column(String(64), index=True)
    email: Mapped[str | None] = mapped_column(String(254), default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(default=None)
    status: Mapped[str] = mapped_column(String(16), default="active")  # active|disabled|deleted
    # Encrypted password kept ONLY while an account is waiting for retry (bug 15). Wiped on success.
    pending_secret_enc: Mapped[str | None] = mapped_column(Text, default=None)
    accounts: Mapped[list[Account]] = relationship(cascade="all, delete-orphan", lazy="selectin")
    invite: Mapped[Invite | None] = relationship(lazy="joined")


class Account(Base):
    """One member's account on one server: the ledger that makes provisioning idempotent."""

    __tablename__ = "account"
    __table_args__ = (UniqueConstraint("member_id", "server_id", name="uq_account_member_server"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    member_id: Mapped[int] = mapped_column(ForeignKey("member.id", ondelete="CASCADE"))
    server_id: Mapped[int] = mapped_column(ForeignKey("server.id", ondelete="CASCADE"))
    remote_id: Mapped[str | None] = mapped_column(String(100), default=None)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|ok|failed|disabled|deleted
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
    server: Mapped[Server] = relationship(lazy="joined")


class PasswordReset(Base):
    """The one open reset link of a member. Only hashes are stored; the row is deleted once used."""

    __tablename__ = "password_reset"
    member_id: Mapped[int] = mapped_column(ForeignKey("member.id", ondelete="CASCADE"), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    pin_hash: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column()
    attempts: Mapped[int] = mapped_column(default=0)  # wrong PINs; the link dies at MAX_PIN_ATTEMPTS


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(32))
    server_id: Mapped[int | None] = mapped_column(default=None)
    target: Mapped[str] = mapped_column(String(254), default="")
    outcome: Mapped[str] = mapped_column(String(32))
    summary: Mapped[str] = mapped_column(Text, default="")  # redacted request/response summary


class Setting(Base):
    __tablename__ = "setting"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


def make_engine(url: str) -> Engine:
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn: Any, _rec: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()

    return engine


def make_sessionmaker(engine: Engine) -> sessionmaker[Any]:
    return sessionmaker(engine, expire_on_commit=False)


def run_migrations(url: str) -> None:
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    here = Path(__file__).parent
    cfg = Config(str(here / "alembic.ini"))
    cfg.set_main_option("script_location", str(here / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")
