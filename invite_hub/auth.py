"""Admin password hashing (Argon2), TOTP, CSRF tokens and session helpers."""

from __future__ import annotations

import hmac
import secrets
from typing import Any

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_ph = PasswordHasher()

MIN_PASSWORD_LEN = 10


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(hashed: str, password: str) -> bool:
    try:
        return _ph.verify(hashed, password)
    except (VerificationError, InvalidHashError):
        return False


# Precomputed so a login for an unknown username costs the same time as a real one.
DUMMY_HASH = _ph.hash("invite-hub-dummy-password")


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, username: str, issuer: str = "invite-hub") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def verify_totp(secret: str, code: str) -> bool:
    code = code.strip().replace(" ", "")
    return code.isdigit() and pyotp.TOTP(secret).verify(code, valid_window=1)


def csrf_token(session: dict[str, Any]) -> str:
    tok = session.get("csrf")
    if not isinstance(tok, str):
        tok = secrets.token_urlsafe(32)
        session["csrf"] = tok
    return tok


def csrf_ok(session: dict[str, Any], submitted: str | None) -> bool:
    expected = session.get("csrf")
    return isinstance(expected, str) and isinstance(submitted, str) and hmac.compare_digest(expected, submitted)


def new_invite_code() -> str:
    return secrets.token_urlsafe(16)  # 128 bits, unguessable


def new_pin() -> str:
    return f"{secrets.randbelow(10**6):06d}"


def random_password(n: int = 32) -> str:
    return secrets.token_urlsafe(n)
