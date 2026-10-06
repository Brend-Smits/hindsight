import asyncio
import uuid
import asyncpg
import pytest

from hindsight_ext_acl_tenant.store import AclStore, AuthFailed, Conflict, InvalidInput, NotFound, Role


async def test_provision_is_idempotent(store: AclStore, pool: asyncpg.Pool):
    async with pool.acquire() as conn:
        await AclStore.provision(conn, store.schema)
        await AclStore.provision(conn, store.schema)


async def test_key_is_returned_once_and_stored_hashed(store: AclStore, pool: asyncpg.Pool):
    await store.create_user("alice")
    token, info = await store.create_key("alice", "laptop")

    secret = token.split(".", 1)[1]
    async with pool.acquire() as conn:
        rows = await conn.fetch(f'SELECT * FROM "{store.schema}".acl_api_keys')
    assert [r["key_id"] for r in rows] == [info.key_id]
    assert secret.encode() not in bytes(rows[0]["key_hash"])
    assert all(secret not in str(v) for v in rows[0].values())

    principal = await store.authenticate(token)
    assert (principal.user_id, principal.key_id, principal.is_admin) == ("alice", info.key_id, False)


@pytest.mark.parametrize("token", [None, "", "garbage", "hsk_nope.secret", "hsk_.x"])
async def test_unknown_tokens_are_rejected(store: AclStore, token: str | None):
    with pytest.raises(AuthFailed):
        await store.authenticate(token)


async def test_wrong_secret_is_rejected(store: AclStore):
    await store.create_user("alice")
    token, _ = await store.create_key("alice")
    with pytest.raises(AuthFailed):
        await store.authenticate(token.rsplit(".", 1)[0] + ".wrong")


async def test_revoking_one_of_two_keys_leaves_the_other_working(store: AclStore):
    await store.create_user("alice")
    first, first_info = await store.create_key("alice")
    second, _ = await store.create_key("alice")
    assert (await store.authenticate(first)).user_id == (await store.authenticate(second)).user_id == "alice"

    await store.revoke_key("alice", first_info.key_id)

    with pytest.raises(AuthFailed):
        await store.authenticate(first)
    assert (await store.authenticate(second)).user_id == "alice"


async def test_disabled_user_is_rejected_immediately_despite_the_cache(store: AclStore):
    await store.create_user("alice")
    token, _ = await store.create_key("alice")
    await store.authenticate(token)

    await store.update_user("alice", disabled=True)
    with pytest.raises(AuthFailed):
        await store.authenticate(token)

    await store.update_user("alice", disabled=False)
    assert (await store.authenticate(token)).user_id == "alice"


async def test_bootstrap_key_authenticates_as_admin(store: AclStore):
    principal = await store.authenticate("bootstrap-secret")
    assert principal.is_admin


async def test_has_admin_needs_an_enabled_admin_with_an_active_key(store: AclStore):
    assert not await store.has_admin()
    await store.create_user("root", is_admin=True)
    assert not await store.has_admin()
    _, info = await store.create_key("root")
    assert await store.has_admin()
    await store.revoke_key("root", info.key_id)
    assert not await store.has_admin()


async def test_user_ids_are_validated_and_unique(store: AclStore):
    with pytest.raises(InvalidInput):
        await store.create_user("bad id")
    await store.create_user("alice")
    with pytest.raises(Conflict):
        await store.create_user("alice")
    with pytest.raises(Conflict):
        await store.create_user("bootstrap-admin")


async def test_key_for_unknown_user_is_not_found(store: AclStore):
    with pytest.raises(NotFound):
        await store.create_key("ghost")


async def test_effective_role_is_the_highest_of_direct_and_team_grants(store: AclStore):
    for user in ("alice", "bob"):
        await store.create_user(user)
    await store.create_team("eng")
    await store.add_member("eng", "bob")

    await store.set_grant("b1", "user", "bob", Role.READ)
    await store.set_grant("b1", "team", "eng", Role.WRITE)
    await store.set_grant("b2", "team", "eng", Role.READ)

    assert await store.effective_role("bob", "b1") == Role.WRITE
    assert await store.effective_role("bob", "b2") == Role.READ
    assert await store.effective_role("alice", "b1") is None
    assert sorted(await store.readable_banks("bob")) == ["b1", "b2"]
    assert await store.readable_banks("alice") == []


async def test_removed_member_loses_team_access(store: AclStore):
    await store.create_user("bob")
    await store.create_team("eng")
    await store.add_member("eng", "bob")
    await store.set_grant("b1", "team", "eng", Role.WRITE)

    await store.remove_member("eng", "bob")

    assert await store.effective_role("bob", "b1") is None


async def test_deleting_a_team_removes_its_grants(store: AclStore):
    await store.create_team("eng")
    await store.set_grant("b1", "team", "eng", Role.READ)
    await store.delete_team("eng")
    assert await store.list_grants("b1") == []


async def test_grant_requires_an_existing_principal(store: AclStore):
    with pytest.raises(NotFound):
        await store.set_grant("b1", "user", "ghost", Role.READ)
    with pytest.raises(InvalidInput):
        await store.set_grant("b1", "group", "x", Role.READ)


async def test_grant_can_be_changed_and_removed(store: AclStore):
    await store.create_user("bob")
    await store.set_grant("b1", "user", "bob", Role.READ)
    await store.set_grant("b1", "user", "bob", Role.ADMIN)
    assert await store.effective_role("bob", "b1") == Role.ADMIN
    await store.remove_grant("b1", "user", "bob")
    assert await store.effective_role("bob", "b1") is None
    with pytest.raises(NotFound):
        await store.remove_grant("b1", "user", "bob")


async def test_claim_makes_the_first_caller_owner_and_blocks_others(store: AclStore):
    await store.create_user("alice")
    await store.create_user("bob")

    assert await store.claim_bank("alice", "notes")
    assert await store.effective_role("alice", "notes") == Role.ADMIN
    assert await store.claim_bank("alice", "notes")
    assert not await store.claim_bank("bob", "notes")


async def test_claim_honours_a_team_reservation_without_adding_an_owner(store: AclStore):
    await store.create_user("bob")
    await store.create_team("eng")
    await store.add_member("eng", "bob")
    await store.set_grant("shared", "team", "eng", Role.ADMIN)

    assert await store.claim_bank("bob", "shared")
    assert [(g.principal_type, g.principal_id) for g in await store.list_grants("shared")] == [("team", "eng")]


async def test_bank_known_covers_existing_banks_and_reservations(store: AclStore, pool: asyncpg.Pool):
    assert not await store.bank_known("fresh")
    async with pool.acquire() as conn:
        await conn.execute(f'INSERT INTO "{store.schema}".banks (bank_id) VALUES ($1)', "legacy")
    assert await store.bank_known("legacy")
    await store.create_user("alice")
    await store.set_grant("reserved", "user", "alice", Role.READ)
    assert await store.bank_known("reserved")


async def test_deleting_the_bank_row_drops_its_grants_and_only_its_grants(store: AclStore, pool: asyncpg.Pool):
    await store.create_user("alice")
    async with pool.acquire() as conn:
        await conn.execute(f'INSERT INTO "{store.schema}".banks (bank_id) VALUES ($1), ($2)', "gone", "kept")
    await store.set_grant("gone", "user", "alice", Role.ADMIN)
    await store.set_grant("kept", "user", "alice", Role.ADMIN)
    await store.set_grant("reserved", "user", "alice", Role.ADMIN)

    async with pool.acquire() as conn:
        await conn.execute(f'DELETE FROM "{store.schema}".banks WHERE bank_id = $1', "gone")

    assert await store.list_grants("gone") == []
    assert len(await store.list_grants("kept")) == 1
    assert len(await store.list_grants("reserved")) == 1


async def test_reprovisioning_keeps_the_cleanup_trigger_working(store: AclStore, pool: asyncpg.Pool):
    await store.create_user("alice")
    async with pool.acquire() as conn:
        await AclStore.provision(conn, store.schema)
        await conn.execute(f'INSERT INTO "{store.schema}".banks (bank_id) VALUES ($1)', "b")
    await store.set_grant("b", "user", "alice", Role.READ)
    async with pool.acquire() as conn:
        await conn.execute(f'DELETE FROM "{store.schema}".banks')
    assert await store.list_grants("b") == []


async def test_simultaneous_first_writers_resolve_to_one_owner(store: AclStore):
    users = [f"user{i}" for i in range(6)]
    for user in users:
        await store.create_user(user)

    outcomes = await asyncio.gather(*(store.claim_bank(user, "contested") for user in users))

    assert outcomes.count(True) == 1
    owners = [g for g in await store.list_grants("contested") if g.role == Role.ADMIN]
    assert len(owners) == 1


async def test_concurrent_provisioning_of_a_fresh_schema_succeeds(pool: asyncpg.Pool):
    schema = f"acl_t_{uuid.uuid4().hex[:10]}"
    async with pool.acquire() as conn:
        await conn.execute(f'CREATE SCHEMA "{schema}"')
        await conn.execute(f'CREATE TABLE "{schema}".banks (bank_id TEXT PRIMARY KEY)')
    try:

        async def provision() -> None:
            async with pool.acquire() as conn:
                await AclStore.provision(conn, schema)

        await asyncio.gather(*(provision() for _ in range(4)))
    finally:
        async with pool.acquire() as conn:
            await conn.execute(f'DROP SCHEMA "{schema}" CASCADE')
