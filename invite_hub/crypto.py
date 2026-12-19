"""Provider credentials are encrypted at rest with a key derived from SECRET_KEY (bug 14)."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Box:
    def __init__(self, secret_key: str) -> None:
        raw = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"invite-hub", info=b"credentials-v1").derive(
            secret_key.encode()
        )
        self._f = Fernet(base64.urlsafe_b64encode(raw))

    def seal(self, data: dict[str, Any]) -> str:
        return self._f.encrypt(json.dumps(data).encode()).decode()

    def open(self, token: str) -> dict[str, Any]:
        try:
            out: dict[str, Any] = json.loads(self._f.decrypt(token.encode()))
            return out
        except InvalidToken as e:
            raise RuntimeError(
                "Cannot decrypt stored credentials: SECRET_KEY changed since they were saved. "
                "Restore the old SECRET_KEY or re-enter the server credentials."
            ) from e


def fingerprint(data: dict[str, Any]) -> str:
    """Stable, non-reversible id of a credential set, used to key in-memory token caches."""
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]
