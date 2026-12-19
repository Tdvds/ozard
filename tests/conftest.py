from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from invite_hub.app import create_app
from invite_hub.config import load_settings
from invite_hub.db import run_migrations
from invite_hub.providers import base
from invite_hub.providers.navidrome import NavidromeProvider

from .fakes import Fake, make_fakes, transport

SECRET = "x" * 48


async def _no_sleep(_: float) -> None:
    return None


@pytest.fixture(autouse=True)
def _reset_globals(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    NavidromeProvider._tokens.clear()
    base.auth_failures._fails.clear()
    monkeypatch.setattr(base.asyncio, "sleep", _no_sleep)
    yield


@pytest.fixture
def fakes() -> dict[str, Fake]:
    return make_fakes()


def env(tmp_path: Path, **kw: str) -> dict[str, str]:
    return {
        "SECRET_KEY": SECRET,
        "PUBLIC_URL": "http://testserver",
        "APP_ENV": "development",
        "DATA_DIR": str(tmp_path),
        "TZ": "Europe/Amsterdam",
        **kw,
    }


@pytest.fixture
def client(tmp_path: Path, fakes: dict[str, Fake]) -> Iterator[TestClient]:
    settings = load_settings(env(tmp_path))
    run_migrations(settings.db_url)
    app = create_app(settings, transport=transport(fakes), run_scheduler=False)
    with TestClient(app) as c:
        yield c


def csrf_of(html: str) -> str:
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    assert m, "no csrf token in page"
    return m.group(1)


def admin_login(c: TestClient) -> str:
    """Create the first admin and return a CSRF token for the session."""
    tok = csrf_of(c.get("/setup").text)
    r = c.post(
        "/setup",
        data={"csrf": tok, "username": "root", "password": "correct horse 1", "password2": "correct horse 1"},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    return csrf_of(c.get("/").text)
