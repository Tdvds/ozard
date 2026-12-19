"""Environment settings, validated once at startup. Every failure is a ConfigError with a fix."""

from __future__ import annotations

import ipaddress
import os
import tempfile
import zoneinfo
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Settings:
    secret_key: str
    public_url: str  # no trailing slash
    rp_id: str  # WebAuthn relying-party id, derived from PUBLIC_URL (bug 10)
    origin: str  # WebAuthn origin, derived from PUBLIC_URL
    production: bool
    data_dir: Path
    tz: str
    trusted_proxies: tuple[Network, ...]
    log_level: str
    host: str
    port: int

    @property
    def secure_cookies(self) -> bool:
        return self.public_url.startswith("https://")

    @property
    def db_url(self) -> str:
        return f"sqlite:///{self.data_dir / 'invite-hub.db'}"


def _parse_proxies(raw: str) -> tuple[Network, ...]:
    out = []
    for part in filter(None, (p.strip() for p in raw.split(","))):
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError as e:
            raise ConfigError(f"TRUSTED_PROXIES: '{part}' is not an IP address or CIDR (example: 172.18.0.0/16)") from e
    return tuple(out)


def check_data_dir(data_dir: Path) -> None:
    """Bug 12: fail with the exact chown command when the bind mount is not writable."""
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=data_dir):
            pass
    except OSError as e:
        uid = os.getuid() if hasattr(os, "getuid") else "PUID"
        gid = os.getgid() if hasattr(os, "getgid") else "PGID"
        raise ConfigError(
            f"{data_dir} is not writable by uid {uid} gid {gid} ({e.strerror}).\n"
            f"Fix it on the host, in the folder that holds docker-compose.yml:\n"
            f"    sudo chown -R {uid}:{gid} ./data\n"
            f"or set PUID/PGID in .env to the owner of ./data."
        ) from e


def load_settings(env: Mapping[str, str] | None = None, check_dirs: bool = True) -> Settings:
    env = os.environ if env is None else env
    errors: list[str] = []

    secret = env.get("SECRET_KEY", "")
    if not secret:
        errors.append(
            "SECRET_KEY is required (no default). Generate one with:\n"
            '    python3 -c "import secrets; print(secrets.token_urlsafe(48))"'
        )
    elif len(secret) < 32:
        errors.append("SECRET_KEY must be at least 32 characters.")

    mode = env.get("APP_ENV", "production").lower()
    if mode not in ("production", "development"):
        errors.append("APP_ENV must be 'production' or 'development'.")
    production = mode == "production"

    public_url = env.get("PUBLIC_URL", "").rstrip("/")
    parts = urlsplit(public_url)
    if not public_url:
        errors.append("PUBLIC_URL is required, e.g. https://invite.example.com")
    elif parts.scheme not in ("http", "https") or not parts.hostname:
        errors.append(f"PUBLIC_URL '{public_url}' is not an absolute http(s) URL.")
    elif production and parts.scheme != "https":
        errors.append("PUBLIC_URL must use https:// when APP_ENV=production (passkeys and Secure cookies).")
    elif parts.path not in ("",) or parts.query:
        errors.append("PUBLIC_URL must be the origin only (no path), e.g. https://invite.example.com")

    tz = env.get("TZ", "UTC")
    try:
        zoneinfo.ZoneInfo(tz)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        errors.append(f"TZ '{tz}' is not a tz database name. Use e.g. Europe/Amsterdam or UTC.")

    try:
        proxies = _parse_proxies(env.get("TRUSTED_PROXIES", ""))
    except ConfigError as e:
        errors.append(str(e))
        proxies = ()

    level = env.get("LOG_LEVEL", "INFO").upper()
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR"):
        errors.append("LOG_LEVEL must be DEBUG, INFO, WARNING or ERROR.")

    try:
        port = int(env.get("PORT", "5690"))
    except ValueError:
        errors.append("PORT must be a number.")
        port = 5690

    if errors:
        raise ConfigError("\n".join(f"- {e}" for e in errors))

    data_dir = Path(env.get("DATA_DIR", "/data"))
    if check_dirs:
        check_data_dir(data_dir)

    return Settings(
        secret_key=secret,
        public_url=public_url,
        rp_id=parts.hostname or "",
        origin=f"{parts.scheme}://{parts.netloc}",
        production=production,
        data_dir=data_dir,
        tz=tz,
        trusted_proxies=proxies,
        log_level=level,
        host=env.get("HOST", "0.0.0.0"),  # noqa: S104 - inside the container
        port=port,
    )
