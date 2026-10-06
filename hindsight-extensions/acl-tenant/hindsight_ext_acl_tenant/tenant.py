"""Tenant slot: DB-stored, revocable API keys authenticated into one shared schema."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from hindsight_api.extensions.bank_tables import BankScopedTable
from hindsight_api.extensions.base import Extension
from hindsight_api.extensions.tenant import AuthenticationError, Tenant, TenantContext, TenantExtension
from hindsight_api.models import RequestContext

from .store import AclStore, AuthFailed, get_store, validate_schema

if TYPE_CHECKING:
    import asyncpg

logger = logging.getLogger(__name__)


def store_for(extension: Extension) -> AclStore:
    """The shared store, wired to the server's connection pool through ``extension.context``."""

    async def pool_getter() -> "asyncpg.Pool":
        engine = extension.context.get_memory_engine()
        return await engine._get_pool()  # type: ignore[attr-defined]

    return get_store(pool_getter)


class AclTenantExtension(TenantExtension):
    """
    Authenticates ``hsk_<id>.<secret>`` keys stored (hashed) in the database.

    All users share one schema; per-bank access is enforced by
    ``AclOperationValidator``. Environment:

        HINDSIGHT_API_TENANT_EXTENSION=hindsight_ext_acl_tenant:AclTenantExtension
        HINDSIGHT_API_TENANT_ADMIN_KEY=...            # bootstrap key, used to create the first admin
        HINDSIGHT_API_TENANT_SCHEMA=shared            # optional
        HINDSIGHT_API_TENANT_CACHE_TTL_SECONDS=30     # optional, bounds cross-node revocation delay
    """

    def __init__(self, config: dict[str, str]) -> None:
        super().__init__(config)
        self.schema = validate_schema(config.get("schema", "shared"))
        try:
            ttl = float(config.get("cache_ttl_seconds", "30"))
        except ValueError:
            raise ValueError("HINDSIGHT_API_TENANT_CACHE_TTL_SECONDS must be a number.") from None
        if ttl < 0:
            raise ValueError("HINDSIGHT_API_TENANT_CACHE_TTL_SECONDS must not be negative.")
        if config.get("mcp_auth_disabled", "").lower() in ("true", "1", "yes"):
            raise ValueError(
                "HINDSIGHT_API_TENANT_MCP_AUTH_DISABLED is not supported by AclTenantExtension: "
                "MCP clients authenticate with their own key."
            )

    @property
    def store(self) -> AclStore:
        return store_for(self)

    async def on_startup(self) -> None:
        store = self.store
        await store.ensure_provisioned()
        if not store.has_bootstrap_key and not await store.has_admin():
            raise RuntimeError(
                "No admin exists and HINDSIGHT_API_TENANT_ADMIN_KEY is not set. "
                "Set a bootstrap key so the first admin can be created."
            )

    async def authenticate(self, context: RequestContext) -> TenantContext:
        try:
            principal = await self.store.authenticate(context.api_key)
        except AuthFailed as e:
            raise AuthenticationError(str(e)) from None
        context.tenant_id = principal.user_id
        context.api_key_id = principal.key_id
        return TenantContext(schema_name=self.schema)

    async def list_tenants(self) -> list[Tenant]:
        return [Tenant(schema=self.schema)]

    def extra_bank_tables(self) -> list[BankScopedTable]:
        return [BankScopedTable("acl_bank_grants", delete_with_bank=False)]

    async def provision_bank_tables(self, conn: "asyncpg.Connection", schema: str) -> None:
        if schema == self.schema:
            await AclStore.provision(conn, schema)
