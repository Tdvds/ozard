from __future__ import annotations

from typing import Any

import pytest

from invite_hub.providers import make_provider

from . import contract
from .fakes import CREDS, Fake, transport

KINDS = list(CREDS)
BAD = {
    "navidrome": {"username": "nd-boss", "password": "wrong"},
    "jellyfin": {"api_key": "wrong"},
    "nextcloud": {"username": "nc-root", "password": "wrong"},
    "immich": {"api_key": "wrong"},
}


def factory(kind: str, fakes: dict[str, Fake]) -> contract.Factory:
    url, creds = CREDS[kind]

    def make(override: dict[str, Any] | None) -> Any:
        return make_provider(kind, url, override or creds, transport(fakes))

    return make


@pytest.mark.parametrize("kind", KINDS)
async def test_contract_test_passes(kind: str, fakes: dict[str, Fake]) -> None:
    await contract.check_test_passes(factory(kind, fakes))


@pytest.mark.parametrize("kind", KINDS)
async def test_contract_lifecycle(kind: str, fakes: dict[str, Fake]) -> None:
    await contract.check_lifecycle(factory(kind, fakes), kind)


@pytest.mark.parametrize("kind", KINDS)
async def test_contract_wrong_credentials(kind: str, fakes: dict[str, Fake]) -> None:
    await contract.check_wrong_credentials(factory(kind, fakes), BAD[kind])


@pytest.mark.parametrize("kind", KINDS)
async def test_contract_libraries(kind: str, fakes: dict[str, Fake]) -> None:
    await contract.check_list_libraries(factory(kind, fakes))
