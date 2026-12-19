"""Entry point: validate config (fail fast with a fix), migrate, serve."""

from __future__ import annotations

import logging
import sys

import uvicorn

from .config import ConfigError, load_settings
from .redact import install_log_redaction


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    install_log_redaction()
    try:
        settings = load_settings()
    except ConfigError as e:
        print(f"invite-hub cannot start:\n{e}", file=sys.stderr)
        sys.exit(2)
    logging.getLogger().setLevel(settings.log_level)

    from .app import create_app
    from .db import run_migrations

    run_migrations(settings.db_url)
    app = create_app(settings)
    # Proxy headers are handled by our own middleware against TRUSTED_PROXIES, never by uvicorn.
    uvicorn.run(app, host=settings.host, port=settings.port, proxy_headers=False, server_header=False, log_config=None)


if __name__ == "__main__":
    main()
