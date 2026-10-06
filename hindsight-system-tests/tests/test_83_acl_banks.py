"""Users with their own keys keep personal banks, share them, and use a team bank.

The `acl-tenant` extension puts every user in one schema and decides per bank who may do
what. A bank's creator owns it; the owner can share it with a user (read or write) and a
global admin can reserve a bank for a team, whose members then reach it through their
membership. Keys can be revoked one at a time.

This is where the pieces meet: the bank a user creates by retaining into it becomes theirs
only because the validator's create hook runs on that implicit creation; a recall by someone
else must not be able to tell that bank from one that does not exist; revoking one of a
user's keys must not touch their other key or anybody else's; and deleting the bank must take
its grants with it so the id can be reused.
"""

from __future__ import annotations

import contextlib
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx
import pytest
from hindsight_client import Hindsight
from hindsight_client_api.exceptions import ApiException, ForbiddenException, NotFoundException, UnauthorizedException

from hindsight_system_tests.payloads import consolidation, extracted, fact
from hindsight_system_tests.waiting import wait_until_settled

pytestmark = pytest.mark.asyncio

BOOTSTRAP_KEY = "acl-bootstrap-key"

ALICE_NOTE = "Alice's launch codename is Bluebird."
TEAM_NOTE = "The engineering standup is at ten."


@dataclass
class People:
    """Three users, one team, and a client per person."""

    admin: httpx.AsyncClient
    url: str
    suffix: str
    clients: dict[str, Hindsight]
    keys: dict[str, str]

    def user(self, name: str) -> str:
        return f"{name}-{self.suffix}"

    def bank(self, label: str) -> str:
        return f"systest-acl-{label}-{self.suffix}"

    @property
    def team(self) -> str:
        return f"eng-{self.suffix}"


@pytest.fixture
async def people(acl_server, llm) -> AsyncIterator[People]:
    llm.on_step("extract_facts", contains="Bluebird").returns(
        extracted(fact("Alice's launch codename is Bluebird", who="Alice", entities=["Alice", "Bluebird"]))
    )
    llm.on_step("extract_facts", contains="standup").returns(
        extracted(fact("The engineering standup is at ten", who="Team", entities=["Team", "standup"]))
    )
    llm.on_step("consolidate").returns(consolidation())

    suffix = uuid.uuid4().hex[:8]
    admin = httpx.AsyncClient(base_url=acl_server.url, headers={"Authorization": f"Bearer {BOOTSTRAP_KEY}"})
    clients: dict[str, Hindsight] = {}
    keys: dict[str, str] = {}
    for name in ("alice", "bob", "carol"):
        user_id = f"{name}-{suffix}"
        assert (await admin.post("/ext/acl/users", json={"user_id": user_id})).status_code == 201
        created = await admin.post(f"/ext/acl/users/{user_id}/keys", json={"label": "primary"})
        assert created.status_code == 201
        keys[name] = created.json()["api_key"]
        clients[name] = Hindsight(base_url=acl_server.url, api_key=keys[name])

    team = f"eng-{suffix}"
    assert (await admin.post("/ext/acl/teams", json={"team_id": team})).status_code == 201
    for name in ("bob", "carol"):
        assert (await admin.put(f"/ext/acl/teams/{team}/members/{name}-{suffix}")).status_code == 204

    yield People(admin=admin, url=acl_server.url, suffix=suffix, clients=clients, keys=keys)

    for client in clients.values():
        with contextlib.suppress(ApiException):
            for bank in await _bank_ids(client):
                if bank.endswith(suffix):
                    await client.banks.delete_bank(bank)
    for client in clients.values():
        await client.aclose()
    await admin.aclose()


async def _bank_ids(client: Hindsight) -> set[str]:
    return {b.bank_id for b in (await client.banks.list_banks()).banks}


async def _alice_bank(people: People) -> str:
    bank = people.bank("alice")
    alice = people.clients["alice"]
    await alice.aretain(bank_id=bank, content=ALICE_NOTE, document_id="codename")
    await wait_until_settled(alice, bank)
    return bank


async def _grant(people: People, bank: str, principal_type: str, principal: str, role: str) -> None:
    response = await people.admin.put(
        f"/ext/acl/banks/{bank}/grants",
        json={"principal_type": principal_type, "principal_id": principal, "role": role},
    )
    assert response.status_code == 200


async def test_a_personal_bank_belongs_to_its_creator_alone(people: People):
    bank = await _alice_bank(people)
    alice, bob = people.clients["alice"], people.clients["bob"]

    assert bank in await _bank_ids(alice)
    assert bank not in await _bank_ids(bob)

    recalled = await alice.arecall(bank_id=bank, query="What is the launch codename?")
    assert any("Bluebird" in r.text for r in recalled.results)

    with pytest.raises(NotFoundException):
        await bob.arecall(bank_id=bank, query="What is the launch codename?")
    with pytest.raises(NotFoundException):
        await bob.documents.get_document(bank, "codename")
    with pytest.raises(NotFoundException):
        await bob.aretain(bank_id=bank, content="Bob was here.")
    with pytest.raises(NotFoundException):
        await bob.banks.delete_bank(bank)


async def test_sharing_read_access_lets_a_user_recall_but_not_write(people: People):
    bank = await _alice_bank(people)
    alice, bob = people.clients["alice"], people.clients["bob"]

    async with httpx.AsyncClient(
        base_url=people.url, headers={"Authorization": f"Bearer {people.keys['alice']}"}
    ) as alice_http:
        shared = await alice_http.put(
            f"/ext/acl/banks/{bank}/grants",
            json={"principal_type": "user", "principal_id": people.user("bob"), "role": "read"},
        )
    assert shared.status_code == 200, "the owner can share without being a global admin"

    assert bank in await _bank_ids(bob)
    recalled = await bob.arecall(bank_id=bank, query="What is the launch codename?")
    assert any("Bluebird" in r.text for r in recalled.results)
    with pytest.raises(ForbiddenException):
        await bob.aretain(bank_id=bank, content="Bob was here.")
    with pytest.raises(ForbiddenException):
        await bob.banks.delete_bank(bank)

    revoked = await people.admin.delete(f"/ext/acl/banks/{bank}/grants/user/{people.user('bob')}")
    assert revoked.status_code == 204
    with pytest.raises(NotFoundException):
        await bob.arecall(bank_id=bank, query="What is the launch codename?")
    assert bank in await _bank_ids(alice)


async def test_a_team_bank_is_available_to_members_only(people: People):
    bank = people.bank("team")
    alice, bob, carol = (people.clients[n] for n in ("alice", "bob", "carol"))
    await _grant(people, bank, "team", people.team, "admin")

    await bob.aretain(bank_id=bank, content=TEAM_NOTE, document_id="standup")
    await wait_until_settled(bob, bank)

    recalled = await carol.arecall(bank_id=bank, query="When is the standup?")
    assert any("standup" in r.text for r in recalled.results)
    assert bank in await _bank_ids(carol)

    with pytest.raises(NotFoundException):
        await alice.arecall(bank_id=bank, query="When is the standup?")
    with pytest.raises(ApiException):
        await alice.aretain(bank_id=bank, content="Alice sneaks in.")
    assert bank not in await _bank_ids(alice)

    removed = await people.admin.delete(f"/ext/acl/teams/{people.team}/members/{people.user('carol')}")
    assert removed.status_code == 204
    with pytest.raises(NotFoundException):
        await carol.arecall(bank_id=bank, query="When is the standup?")


async def test_revoking_one_key_leaves_the_users_other_key_and_everyone_else_working(people: People, acl_server):
    bank = await _alice_bank(people)
    alice, bob = people.clients["alice"], people.clients["bob"]

    second = await people.admin.post(f"/ext/acl/users/{people.user('alice')}/keys", json={"label": "ci"})
    second_client = Hindsight(base_url=acl_server.url, api_key=second.json()["api_key"])
    try:
        assert bank in await _bank_ids(second_client), "a second key is the same identity"

        first_key_id = next(
            k["key_id"]
            for k in (await people.admin.get(f"/ext/acl/users/{people.user('alice')}/keys")).json()
            if k["label"] == "primary"
        )
        assert (
            await people.admin.delete(f"/ext/acl/users/{people.user('alice')}/keys/{first_key_id}")
        ).status_code == 200

        with pytest.raises(UnauthorizedException):
            await alice.banks.list_banks()
        assert bank in await _bank_ids(second_client)
        await bob.banks.list_banks()
    finally:
        await second_client.aclose()


async def test_a_disabled_user_is_locked_out(people: People):
    bob = people.clients["bob"]
    await bob.banks.list_banks()

    disabled = await people.admin.patch(f"/ext/acl/users/{people.user('bob')}", json={"disabled": True})
    assert disabled.status_code == 200

    with pytest.raises(UnauthorizedException):
        await bob.banks.list_banks()


async def test_deleting_a_bank_frees_its_id_and_its_grants(people: People):
    bank = await _alice_bank(people)
    alice, bob = people.clients["alice"], people.clients["bob"]
    await _grant(people, bank, "user", people.user("bob"), "read")

    await alice.banks.delete_bank(bank)

    grants = await people.admin.get(f"/ext/acl/banks/{bank}/grants")
    assert grants.json() == []
    assert bank not in await _bank_ids(bob)

    await bob.aretain(bank_id=bank, content=ALICE_NOTE, document_id="codename")
    assert bank in await _bank_ids(bob)
    with pytest.raises(NotFoundException):
        await alice.arecall(bank_id=bank, query="What is the launch codename?")


async def test_clearing_a_banks_memories_keeps_its_owner_and_shares(people: People):
    bank = await _alice_bank(people)
    alice, bob = people.clients["alice"], people.clients["bob"]
    await _grant(people, bank, "user", people.user("bob"), "read")

    await alice.memory.clear_bank_memories(bank)

    assert bank in await _bank_ids(alice)
    assert bank in await _bank_ids(bob)
    assert (await alice.arecall(bank_id=bank, query="What is the launch codename?")).results == []


async def test_requests_without_a_valid_key_are_refused(acl_server, people: People):
    anonymous = Hindsight(base_url=acl_server.url)
    wrong = Hindsight(base_url=acl_server.url, api_key="hsk_nope.nope")
    try:
        with pytest.raises(UnauthorizedException):
            await anonymous.banks.list_banks()
        with pytest.raises(UnauthorizedException):
            await wrong.banks.list_banks()
    finally:
        await anonymous.aclose()
        await wrong.aclose()
