"""Operation-validator slot: per-bank access control for every bank-scoped operation."""

from __future__ import annotations

from hindsight_api.extensions.operation_validator import (
    BankListScope,
    BankReadContext,
    BankWriteContext,
    ConsolidateContext,
    CreateBankContext,
    MemoryUpdateContext,
    MentalModelGetContext,
    MentalModelRefreshContext,
    OperationValidatorExtension,
    PrecheckContext,
    RecallContext,
    ReflectContext,
    RetainContext,
    ValidationResult,
)
from hindsight_api.models import RequestContext

from .ops import ADMIN_TOOLS, PRECHECK_ROLES, READ_TOOLS, role_for_read, role_for_write
from .store import AclStore, Role
from .tenant import store_for


class AclOperationValidator(OperationValidatorExtension):
    """
    Allows an operation when the caller's effective role on the bank (direct
    grants plus grants to the caller's teams) is high enough. A bank that does
    not exist yet is allowed through; ``validate_create_bank`` then makes the
    caller its owner. A bank the caller has no grant on is reported as not found.
    """

    @property
    def store(self) -> AclStore:
        return store_for(self)

    async def _check(self, request_context: RequestContext, bank_id: str, required: Role) -> ValidationResult:
        if request_context.internal:
            return ValidationResult.accept()
        user_id = request_context.tenant_id
        if not user_id:
            return ValidationResult.reject("Authentication required", status_code=401)
        role = await self.store.effective_role(user_id, bank_id)
        if role is not None and role >= required:
            return ValidationResult.accept()
        if role is None:
            if not await self.store.bank_known(bank_id):
                return ValidationResult.accept()
            return ValidationResult.reject("Bank not found", status_code=404)
        return ValidationResult.reject(f"Requires {required.label} access on this bank", status_code=403)

    async def precheck(self, ctx: PrecheckContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, PRECHECK_ROLES.get(ctx.operation, Role.ADMIN))

    async def validate_retain(self, ctx: RetainContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITE)

    async def validate_recall(self, ctx: RecallContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.READ)

    async def validate_reflect(self, ctx: ReflectContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.READ)

    async def validate_consolidate(self, ctx: ConsolidateContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITE)

    async def validate_mental_model_get(self, ctx: MentalModelGetContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.READ)

    async def validate_mental_model_refresh(self, ctx: MentalModelRefreshContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITE)

    async def validate_memory_update(self, ctx: MemoryUpdateContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITE)

    async def validate_bank_read(self, ctx: BankReadContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, role_for_read(ctx.operation))

    async def validate_bank_write(self, ctx: BankWriteContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, role_for_write(ctx.operation))

    async def validate_create_bank(self, ctx: CreateBankContext) -> ValidationResult:
        request_context = ctx.request_context
        if request_context.internal:
            return ValidationResult.accept()
        if not request_context.tenant_id:
            return ValidationResult.reject("Authentication required", status_code=401)
        if not await self.store.claim_bank(request_context.tenant_id, ctx.bank_id):
            return ValidationResult.reject("Bank id is already in use", status_code=409)
        return ValidationResult.accept()

    async def bank_list_scope(self, request_context: RequestContext) -> BankListScope | None:
        if request_context.internal:
            return BankListScope()
        if not request_context.tenant_id:
            return BankListScope(bank_ids=[])
        return BankListScope(bank_ids=await self.store.readable_banks(request_context.tenant_id))

    async def filter_mcp_tools(
        self, bank_id: str, request_context: RequestContext, tools: frozenset[str]
    ) -> frozenset[str]:
        if request_context.internal:
            return tools
        role = await self.store.effective_role(request_context.tenant_id or "", bank_id)
        if role is None:
            return frozenset() if await self.store.bank_known(bank_id) else tools
        if role == Role.READ:
            return tools & READ_TOOLS
        if role == Role.WRITE:
            return tools - ADMIN_TOOLS
        return tools
