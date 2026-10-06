import pytest
from hindsight_api.extensions.operation_validator import (
    BankReadContext,
    BankReadOperation,
    BankWriteContext,
    BankWriteOperation,
    CreateBankContext,
    PrecheckContext,
    PrecheckOperation,
    RecallContext,
    RetainContext,
    ValidationResult,
)
from hindsight_api.models import RequestContext

from hindsight_ext_acl_tenant.store import AclStore, Role
from hindsight_ext_acl_tenant.validator import AclOperationValidator


def _rc(user: str | None, internal: bool = False) -> RequestContext:
    return RequestContext(tenant_id=user, internal=internal)


async def _retain(v: AclOperationValidator, user: str, bank: str) -> ValidationResult:
    return await v.validate_retain(RetainContext(bank_id=bank, contents=[], request_context=_rc(user)))


async def _recall(v: AclOperationValidator, user: str, bank: str) -> ValidationResult:
    return await v.validate_recall(RecallContext(bank_id=bank, query="q", request_context=_rc(user)))


async def _create(v: AclOperationValidator, user: str, bank: str) -> ValidationResult:
    return await v.validate_create_bank(CreateBankContext(bank_id=bank, request_context=_rc(user)))


@pytest.fixture
async def validator(store: AclStore) -> AclOperationValidator:
    for user in ("alice", "bob", "carol"):
        await store.create_user(user)
    return AclOperationValidator({})


async def test_creator_owns_a_new_bank_and_others_are_told_it_is_missing(
    validator: AclOperationValidator, store: AclStore
):
    assert (await _retain(validator, "alice", "notes")).allowed
    assert (await _create(validator, "alice", "notes")).allowed

    assert (await _retain(validator, "alice", "notes")).allowed
    denied = await _recall(validator, "bob", "notes")
    assert not denied.allowed and denied.status_code == 404


async def test_creating_a_bank_someone_else_owns_is_a_conflict(validator: AclOperationValidator):
    await _create(validator, "alice", "notes")
    result = await _create(validator, "bob", "notes")
    assert not result.allowed and result.status_code == 409


async def test_read_grant_allows_recall_but_not_retain(validator: AclOperationValidator, store: AclStore):
    await _create(validator, "alice", "notes")
    await store.set_grant("notes", "user", "bob", Role.READ)

    assert (await _recall(validator, "bob", "notes")).allowed
    denied = await _retain(validator, "bob", "notes")
    assert not denied.allowed and denied.status_code == 403


async def test_shared_bank_roles_gate_bank_level_operations(validator: AclOperationValidator, store: AclStore):
    await _create(validator, "alice", "notes")
    await store.set_grant("notes", "user", "bob", Role.WRITE)

    async def write(user: str, op: BankWriteOperation) -> ValidationResult:
        return await validator.validate_bank_write(
            BankWriteContext(bank_id="notes", operation=op, request_context=_rc(user))
        )

    assert (await write("bob", BankWriteOperation.UPDATE_DOCUMENT)).allowed
    assert not (await write("bob", BankWriteOperation.UPDATE_BANK_CONFIG)).allowed
    assert not (await write("bob", BankWriteOperation.DELETE_BANK)).allowed
    assert (await write("alice", BankWriteOperation.DELETE_BANK)).allowed


async def test_bank_reads_need_read_access(validator: AclOperationValidator, store: AclStore):
    await _create(validator, "alice", "notes")

    async def read(user: str) -> ValidationResult:
        return await validator.validate_bank_read(
            BankReadContext(bank_id="notes", operation=BankReadOperation.LIST_DOCUMENTS, request_context=_rc(user))
        )

    assert (await read("alice")).allowed
    assert not (await read("bob")).allowed


async def test_team_grant_applies_to_members_until_removed(validator: AclOperationValidator, store: AclStore):
    await _create(validator, "alice", "team-notes")
    await store.create_team("eng")
    await store.add_member("eng", "bob")
    await store.set_grant("team-notes", "team", "eng", Role.WRITE)

    assert (await _retain(validator, "bob", "team-notes")).allowed
    assert not (await _retain(validator, "carol", "team-notes")).allowed

    await store.remove_member("eng", "bob")
    assert not (await _retain(validator, "bob", "team-notes")).allowed


async def test_team_reservation_lets_members_create_the_bank(validator: AclOperationValidator, store: AclStore):
    await store.create_team("eng")
    await store.add_member("eng", "bob")
    await store.set_grant("eng-bank", "team", "eng", Role.ADMIN)

    assert (await _create(validator, "bob", "eng-bank")).allowed
    assert not (await _create(validator, "carol", "eng-bank")).allowed
    assert await store.effective_role("carol", "eng-bank") is None


async def test_unauthenticated_and_internal_requests(validator: AclOperationValidator):
    anonymous = await validator.validate_recall(RecallContext(bank_id="x", query="q", request_context=_rc(None)))
    assert not anonymous.allowed and anonymous.status_code == 401

    internal = await validator.validate_recall(
        RecallContext(bank_id="x", query="q", request_context=_rc(None, internal=True))
    )
    assert internal.allowed


async def test_precheck_applies_the_same_rules(validator: AclOperationValidator, store: AclStore):
    await _create(validator, "alice", "notes")
    await store.set_grant("notes", "user", "bob", Role.READ)

    def ctx(user: str, op: PrecheckOperation) -> PrecheckContext:
        return PrecheckContext(operation=op, bank_id="notes", request_context=_rc(user))

    assert (await validator.precheck(ctx("bob", PrecheckOperation.RECALL))).allowed
    assert not (await validator.precheck(ctx("bob", PrecheckOperation.RETAIN))).allowed
    assert not (await validator.precheck(ctx("carol", PrecheckOperation.RECALL))).allowed


async def test_bank_list_only_shows_banks_the_caller_can_read(validator: AclOperationValidator, store: AclStore):
    await _create(validator, "alice", "a-notes")
    await _create(validator, "bob", "b-notes")
    await store.set_grant("a-notes", "user", "bob", Role.READ)

    assert sorted((await validator.bank_list_scope(_rc("bob"))).bank_ids) == ["a-notes", "b-notes"]
    assert (await validator.bank_list_scope(_rc("carol"))).bank_ids == []
    assert (await validator.bank_list_scope(_rc(None, internal=True))).bank_ids is None


async def test_mcp_tools_are_narrowed_by_role(validator: AclOperationValidator, store: AclStore):
    await _create(validator, "alice", "notes")
    await store.set_grant("notes", "user", "bob", Role.READ)
    await store.set_grant("notes", "user", "carol", Role.WRITE)
    tools = frozenset({"recall", "retain", "delete_bank", "update_bank", "get_document"})

    assert await validator.filter_mcp_tools("notes", _rc("bob"), tools) == {"recall", "get_document"}
    assert await validator.filter_mcp_tools("notes", _rc("carol"), tools) == {"recall", "retain", "get_document"}
    assert await validator.filter_mcp_tools("notes", _rc("alice"), tools) == tools
    # No access to an existing bank: nothing to list. A bank not created yet keeps its tools so the first write can create it.
    assert await validator.filter_mcp_tools("notes", _rc("bob2"), tools) == frozenset()
    assert await validator.filter_mcp_tools("brand-new", _rc("bob2"), tools) == tools
