from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI

from hindsight_ext_acl_tenant.http import AclHttpExtension
from hindsight_ext_acl_tenant.store import AclStore, Role

ADMIN = {"Authorization": "Bearer bootstrap-secret"}


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def client(store: AclStore) -> AsyncIterator[httpx.AsyncClient]:
    app = FastAPI()
    app.include_router(AclHttpExtension({}).get_router(None), prefix="/ext")  # type: ignore[arg-type]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _user_with_key(client: httpx.AsyncClient, user_id: str, is_admin: bool = False) -> str:
    created = await client.post("/ext/acl/users", json={"user_id": user_id, "is_admin": is_admin}, headers=ADMIN)
    assert created.status_code == 201
    key = await client.post(f"/ext/acl/users/{user_id}/keys", json={"label": "t"}, headers=ADMIN)
    assert key.status_code == 201
    return key.json()["api_key"]


async def test_routes_require_a_valid_key(client: httpx.AsyncClient):
    assert (await client.get("/ext/acl/users")).status_code == 401
    assert (await client.get("/ext/acl/users", headers=_bearer("wrong"))).status_code == 401


async def test_non_admin_cannot_use_the_admin_api(client: httpx.AsyncClient):
    token = await _user_with_key(client, "alice")
    for method, path in [("GET", "/ext/acl/users"), ("POST", "/ext/acl/teams")]:
        response = await client.request(method, path, headers=_bearer(token), json={"team_id": "t"})
        assert response.status_code == 403


async def test_key_is_shown_once_and_can_be_revoked(client: httpx.AsyncClient):
    token = await _user_with_key(client, "alice", is_admin=True)
    assert (await client.get("/ext/acl/users", headers=_bearer(token))).status_code == 200

    listed = (await client.get("/ext/acl/users/alice/keys", headers=ADMIN)).json()
    assert len(listed) == 1 and "api_key" not in listed[0]

    revoked = await client.delete(f"/ext/acl/users/alice/keys/{listed[0]['key_id']}", headers=ADMIN)
    assert revoked.status_code == 200 and revoked.json()["revoked_at"] is not None
    assert (await client.get("/ext/acl/users", headers=_bearer(token))).status_code == 401


async def test_disabling_a_user_blocks_their_keys(client: httpx.AsyncClient):
    token = await _user_with_key(client, "alice", is_admin=True)
    assert (await client.patch("/ext/acl/users/alice", json={"disabled": True}, headers=ADMIN)).status_code == 200
    assert (await client.get("/ext/acl/users", headers=_bearer(token))).status_code == 401


async def test_duplicate_and_unknown_resources(client: httpx.AsyncClient):
    await _user_with_key(client, "alice")
    assert (await client.post("/ext/acl/users", json={"user_id": "alice"}, headers=ADMIN)).status_code == 409
    assert (await client.post("/ext/acl/users", json={"user_id": "bad id"}, headers=ADMIN)).status_code == 400
    assert (await client.post("/ext/acl/users/ghost/keys", json={}, headers=ADMIN)).status_code == 404
    assert (await client.patch("/ext/acl/users/ghost", json={}, headers=ADMIN)).status_code == 404


async def test_team_membership_lifecycle(client: httpx.AsyncClient):
    await _user_with_key(client, "bob")
    assert (await client.post("/ext/acl/teams", json={"team_id": "eng"}, headers=ADMIN)).status_code == 201
    assert (await client.put("/ext/acl/teams/eng/members/bob", headers=ADMIN)).status_code == 204
    assert (await client.get("/ext/acl/teams/eng/members", headers=ADMIN)).json() == ["bob"]
    assert (await client.delete("/ext/acl/teams/eng/members/bob", headers=ADMIN)).status_code == 204
    assert (await client.get("/ext/acl/teams/eng/members", headers=ADMIN)).json() == []
    assert (await client.put("/ext/acl/teams/eng/members/ghost", headers=ADMIN)).status_code == 404
    assert (await client.delete("/ext/acl/teams/eng", headers=ADMIN)).status_code == 204
    assert (await client.get("/ext/acl/teams", headers=ADMIN)).json() == []


async def test_bank_admin_manages_grants_on_their_bank_only(client: httpx.AsyncClient, store: AclStore):
    alice = await _user_with_key(client, "alice")
    bob = await _user_with_key(client, "bob")
    await store.set_grant("notes", "user", "alice", Role.ADMIN)

    shared = await client.put(
        "/ext/acl/banks/notes/grants",
        json={"principal_type": "user", "principal_id": "bob", "role": "read"},
        headers=_bearer(alice),
    )
    assert shared.status_code == 200 and shared.json()["role"] == "read"
    assert await store.effective_role("bob", "notes") == Role.READ

    listing = await client.get("/ext/acl/banks/notes/grants", headers=_bearer(alice))
    assert {g["principal_id"] for g in listing.json()} == {"alice", "bob"}

    # bob only has read: he cannot manage grants, and cannot even see another bank exists
    assert (await client.get("/ext/acl/banks/notes/grants", headers=_bearer(bob))).status_code == 403
    assert (await client.get("/ext/acl/banks/other/grants", headers=_bearer(bob))).status_code == 404

    revoked = await client.delete("/ext/acl/banks/notes/grants/user/bob", headers=_bearer(alice))
    assert revoked.status_code == 204
    assert await store.effective_role("bob", "notes") is None


async def test_global_admin_can_reserve_a_bank_for_a_team(client: httpx.AsyncClient, store: AclStore):
    await _user_with_key(client, "bob")
    await client.post("/ext/acl/teams", json={"team_id": "eng"}, headers=ADMIN)
    await client.put("/ext/acl/teams/eng/members/bob", headers=ADMIN)

    reserved = await client.put(
        "/ext/acl/banks/eng-bank/grants",
        json={"principal_type": "team", "principal_id": "eng", "role": "admin"},
        headers=ADMIN,
    )
    assert reserved.status_code == 200
    assert await store.effective_role("bob", "eng-bank") == Role.ADMIN


async def test_grant_validation(client: httpx.AsyncClient):
    bad_role = await client.put(
        "/ext/acl/banks/b/grants",
        json={"principal_type": "user", "principal_id": "x", "role": "owner"},
        headers=ADMIN,
    )
    assert bad_role.status_code == 422
    unknown = await client.put(
        "/ext/acl/banks/b/grants",
        json={"principal_type": "user", "principal_id": "ghost", "role": "read"},
        headers=ADMIN,
    )
    assert unknown.status_code == 404
