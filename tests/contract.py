"""Contract every provider must pass. Run against fakes (unit) and real containers (integration)."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from typing import Any

from invite_hub.providers import Code, HttpProvider, NewUser

Factory = Callable[[dict[str, Any] | None], HttpProvider]


def new_user(kind: str) -> NewUser:
    name = f"ct{secrets.token_hex(4)}"
    return NewUser(name, "Pw-" + secrets.token_urlsafe(16), f"{name}@example.com", {})


async def check_test_passes(make: Factory) -> None:
    report = await make(None).test()
    assert report.ok, [(s.name, s.code, s.message) for s in report.steps]
    assert [s.name for s in report.steps] == ["connect", "authenticate", "admin", "create", "delete"]
    users = (await make(None).list_users()).value or []
    assert not any(u.username.startswith("invitehub-test-") for u in users), "throwaway user left behind"


async def check_lifecycle(make: Factory, kind: str) -> None:
    p = make(None)
    u = new_user(kind)
    created = await p.create_user(u)
    assert created.ok and created.value, created
    try:
        found = await p.find_user(u.username, u.email)
        assert found.ok and found.value and found.value.id == created.value
        login_name = u.email if kind == "immich" else u.username
        assert (await p.verify_login(login_name or "", u.password)).ok
        old, u.password = u.password, "New-" + secrets.token_urlsafe(16)
        changed = await p.set_password(created.value, u.password)
        assert changed.ok, changed
        assert (await p.verify_login(login_name or "", u.password)).ok, "new password does not work"
        assert not (await p.verify_login(login_name or "", old)).ok, "old password still works"
        dup = await p.create_user(u)  # same name again
        assert not dup.ok and dup.code == Code.CONFLICT, dup
        assert (await p.disable_user(created.value)).ok
        assert not (await p.verify_login(login_name or "", u.password)).ok, "disabled user can still log in"
        enabled = await p.enable_user(created.value)
        assert enabled.ok or enabled.code == Code.UNSUPPORTED
    finally:
        assert (await p.delete_user(created.value)).ok
    gone = await p.find_user(u.username, u.email)
    # Immich hard-deletes in a background job, so the user may briefly still be listed as deleted.
    assert gone.ok and (gone.value is None or (kind == "immich" and gone.value.disabled)), gone


async def check_wrong_credentials(make: Factory, bad: dict[str, Any]) -> None:
    report = await make(bad).test()
    assert not report.ok
    failed = next(s for s in report.steps if not s.ok)
    assert failed.name == "authenticate" and failed.code == Code.AUTH_FAILED, failed
    assert "create" not in [s.name for s in report.steps]


async def check_list_libraries(make: Factory) -> None:
    res = await make(None).list_libraries()
    assert res.ok and isinstance(res.value, list)
