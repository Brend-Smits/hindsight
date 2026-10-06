import pytest
from hindsight_api.extensions.bank_tables import BankScopedTable
from hindsight_api.extensions.tenant import AuthenticationError
from hindsight_api.models import RequestContext

from hindsight_ext_acl_tenant import store as store_module
from hindsight_ext_acl_tenant.store import AclStore
from hindsight_ext_acl_tenant.tenant import AclTenantExtension


def _extension(store: AclStore) -> AclTenantExtension:
    return AclTenantExtension({"schema": store.schema})


async def test_valid_key_authenticates_into_the_shared_schema_and_sets_metering_fields(store: AclStore):
    await store.create_user("alice")
    token, info = await store.create_key("alice")
    context = RequestContext(api_key=token)

    tenant = await _extension(store).authenticate(context)

    assert tenant.schema_name == store.schema
    assert context.tenant_id == "alice"
    assert context.api_key_id == info.key_id


async def test_two_users_share_the_schema_but_have_distinct_identities(store: AclStore):
    await store.create_user("alice")
    await store.create_user("bob")
    a_token, _ = await store.create_key("alice")
    b_token, _ = await store.create_key("bob")
    ext = _extension(store)
    a, b = RequestContext(api_key=a_token), RequestContext(api_key=b_token)

    assert (await ext.authenticate(a)).schema_name == (await ext.authenticate(b)).schema_name
    assert (a.tenant_id, b.tenant_id) == ("alice", "bob")


@pytest.mark.parametrize("token", [None, "nope", "hsk_abc.def"])
async def test_bad_keys_fail_authentication(store: AclStore, token: str | None):
    with pytest.raises(AuthenticationError):
        await _extension(store).authenticate(RequestContext(api_key=token))


async def test_revoked_key_fails_authentication(store: AclStore):
    await store.create_user("alice")
    token, info = await store.create_key("alice")
    ext = _extension(store)
    await ext.authenticate(RequestContext(api_key=token))

    await store.revoke_key("alice", info.key_id)

    with pytest.raises(AuthenticationError):
        await ext.authenticate(RequestContext(api_key=token))


async def test_bootstrap_key_authenticates(store: AclStore):
    context = RequestContext(api_key="bootstrap-secret")
    await _extension(store).authenticate(context)
    assert context.tenant_id == "bootstrap-admin"


async def test_workers_discover_the_shared_schema(store: AclStore):
    tenants = await _extension(store).list_tenants()
    assert [t.schema for t in tenants] == [store.schema]


async def test_grants_table_is_declared_for_backup_but_not_swept_by_memory_clears(store: AclStore):
    assert _extension(store).extra_bank_tables() == [BankScopedTable("acl_bank_grants", delete_with_bank=False)]


async def test_startup_fails_without_an_admin_or_bootstrap_key(store: AclStore, monkeypatch: pytest.MonkeyPatch):
    keyless = AclStore(store._pool_getter, store.schema)
    monkeypatch.setitem(store_module._stores, store.schema, keyless)
    ext = _extension(store)

    with pytest.raises(RuntimeError, match="ADMIN_KEY"):
        await ext.on_startup()

    await keyless.create_user("root", is_admin=True)
    await keyless.create_key("root")
    await ext.on_startup()


async def test_startup_accepts_a_bootstrap_key_with_no_admin_yet(store: AclStore):
    await _extension(store).on_startup()


def test_mcp_auth_disable_flag_is_refused():
    with pytest.raises(ValueError, match="MCP_AUTH_DISABLED"):
        AclTenantExtension({"mcp_auth_disabled": "true"})


@pytest.mark.parametrize(
    "config", [{"schema": "Bad-Schema"}, {"cache_ttl_seconds": "abc"}, {"cache_ttl_seconds": "-1"}]
)
def test_invalid_config_fails_at_construction(config: dict[str, str]):
    with pytest.raises(ValueError):
        AclTenantExtension(config)
