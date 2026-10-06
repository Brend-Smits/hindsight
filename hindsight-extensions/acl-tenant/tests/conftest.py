import asyncio
import os
import uuid
from collections.abc import AsyncIterator

import asyncpg
import pytest
from hindsight_api.pg0 import EmbeddedPostgres

from hindsight_ext_acl_tenant import store as store_module
from hindsight_ext_acl_tenant.store import AclStore


@pytest.fixture(scope="session")
def pg_url() -> str:
    url = os.getenv("HINDSIGHT_API_DATABASE_URL")
    if url and url.startswith("postgres"):
        return url
    pg0 = EmbeddedPostgres(name="acl-ext-tests", port=5544)
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(pg0.ensure_running())
    finally:
        loop.close()


@pytest.fixture
async def pool(pg_url: str) -> AsyncIterator[asyncpg.Pool]:
    pool = await asyncpg.create_pool(pg_url, min_size=1, max_size=5)
    try:
        yield pool
    finally:
        await pool.close()


@pytest.fixture
async def store(pool: asyncpg.Pool, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[AclStore]:
    schema = f"acl_t_{uuid.uuid4().hex[:10]}"
    async with pool.acquire() as conn:
        await conn.execute(f'CREATE SCHEMA "{schema}"')
        await conn.execute(f'CREATE TABLE "{schema}".banks (bank_id TEXT PRIMARY KEY)')

    async def pool_getter() -> asyncpg.Pool:
        return pool

    acl_store = AclStore(pool_getter, schema, cache_ttl=60, admin_key="bootstrap-secret")
    await acl_store.ensure_provisioned()
    monkeypatch.setitem(store_module._stores, schema, acl_store)
    monkeypatch.setenv("HINDSIGHT_API_TENANT_SCHEMA", schema)
    try:
        yield acl_store
    finally:
        async with pool.acquire() as conn:
            await conn.execute(f'DROP SCHEMA "{schema}" CASCADE')
