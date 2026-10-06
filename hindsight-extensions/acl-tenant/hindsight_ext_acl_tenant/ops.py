"""Which role each bank-scoped operation requires.

The lists are explicit so that an operation added to the server is unclassified
until someone decides what it needs; unclassified operations require ``admin``.
``tests/test_operation_coverage.py`` fails when the server grows an operation
that is not listed here.
"""

from __future__ import annotations

from hindsight_api.extensions.operation_validator import BankReadOperation as R
from hindsight_api.extensions.operation_validator import BankWriteOperation as W
from hindsight_api.extensions.operation_validator import PrecheckOperation as P

from .store import Role

READ_OPS: frozenset[R] = frozenset(
    {
        R.EXPORT_KNOWLEDGE_BASE,
        R.GET_BANK_CONFIG,
        R.GET_BANK_PROFILE,
        R.GET_BANK_STATS,
        R.GET_CHUNK,
        R.GET_DIRECTIVE,
        R.GET_DOCUMENT,
        R.GET_ENTITY,
        R.GET_ENTITY_GRAPH,
        R.GET_ENTITY_STATE,
        R.GET_GRAPH_DATA,
        R.GET_KNOWLEDGE_BASE_TREE,
        R.GET_KNOWLEDGE_PAGE,
        R.GET_MEMORIES_TIMESERIES,
        R.GET_MEMORY_UNIT,
        R.GET_MENTAL_MODEL_HISTORY,
        R.GET_OBSERVATION_HISTORY,
        R.GET_OPERATION_STATUS,
        R.LIST_BANK_ALIASES,
        R.LIST_DIRECTIVES,
        R.LIST_DOCUMENT_CHUNKS,
        R.LIST_DOCUMENTS,
        R.LIST_ENTITIES,
        R.LIST_MEMORY_UNITS,
        R.LIST_MENTAL_MODEL_TAGS,
        R.LIST_MENTAL_MODELS,
        R.LIST_OBSERVATION_SCOPES,
        R.LIST_OPERATIONS,
        R.LIST_TAGS,
        R.LIST_WEBHOOK_DELIVERIES,
        R.LIST_WEBHOOKS,
        R.SEARCH_KNOWLEDGE_BASE,
    }
)

WRITE_OPS: frozenset[W] = frozenset(
    {
        W.CANCEL_OPERATION,
        W.CLEAR_MENTAL_MODEL,
        W.CLEAR_OBSERVATIONS_FOR_MEMORY,
        W.CREATE_DIRECTIVE,
        W.CREATE_KNOWLEDGE_FOLDER,
        W.CREATE_KNOWLEDGE_PAGE,
        W.CREATE_MENTAL_MODEL,
        W.DELETE_DIRECTIVE,
        W.DELETE_DOCUMENT,
        W.DELETE_KNOWLEDGE_NODE,
        W.DELETE_MENTAL_MODEL,
        W.DELETE_OPERATION,
        W.IMPORT_DOCUMENTS,
        W.MOVE_KNOWLEDGE_NODE,
        W.RENAME_KNOWLEDGE_NODE,
        W.REPROCESS_DOCUMENT,
        W.RETRY_FAILED_CONSOLIDATION,
        W.RETRY_OPERATION,
        W.RUN_CONSOLIDATION,
        W.SUBMIT_ASYNC_CONSOLIDATION,
        W.UPDATE_DIRECTIVE,
        W.UPDATE_DOCUMENT,
        W.UPDATE_KNOWLEDGE_PAGE,
        W.UPDATE_MEMORY_UNIT,
        W.UPDATE_MENTAL_MODEL,
    }
)

ADMIN_OPS: frozenset[W] = frozenset(
    {
        W.CLEAR_OBSERVATIONS,
        W.CREATE_BANK_ALIAS,
        W.CREATE_WEBHOOK,
        W.DELETE_BANK,
        W.DELETE_BANK_ALIAS,
        W.DELETE_WEBHOOK,
        W.MERGE_BANK_MISSION,
        W.RESET_BANK_CONFIG,
        W.SET_BANK_MISSION,
        W.SUBMIT_ASYNC_GRAPH_MAINTENANCE,
        W.SUBMIT_ASYNC_VECTOR_INDEX_MAINTENANCE,
        W.UPDATE_BANK,
        W.UPDATE_BANK_CONFIG,
        W.UPDATE_BANK_DISPOSITION,
        W.UPDATE_WEBHOOK,
    }
)

PRECHECK_ROLES: dict[P, Role] = {
    P.DRY_RUN_EXTRACT: Role.READ,
    P.FILES_RETAIN: Role.WRITE,
    P.MENTAL_MODEL_CREATE: Role.WRITE,
    P.MENTAL_MODEL_REFRESH: Role.WRITE,
    P.RECALL: Role.READ,
    P.REFLECT: Role.READ,
    P.RETAIN: Role.WRITE,
}

READ_TOOLS: frozenset[str] = frozenset(
    {
        "recall",
        "reflect",
        "list_banks",
        "list_mental_models",
        "get_mental_model",
        "list_directives",
        "list_memories",
        "get_memory",
        "list_documents",
        "get_document",
        "list_operations",
        "get_operation",
        "list_tags",
        "get_bank",
        "get_bank_stats",
        "get_knowledge_base_tree",
        "search_knowledge_base",
        "get_knowledge_page",
    }
)

ADMIN_TOOLS: frozenset[str] = frozenset({"update_bank", "delete_bank", "clear_memories"})


def role_for_read(op: R) -> Role:
    return Role.READ if op in READ_OPS else Role.ADMIN


def role_for_write(op: W) -> Role:
    if op in WRITE_OPS:
        return Role.WRITE
    return Role.ADMIN
