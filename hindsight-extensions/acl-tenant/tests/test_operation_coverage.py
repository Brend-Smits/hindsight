"""The validator must classify every operation the server exposes.

An operation the server adds that is not listed in ``ops`` would default to
requiring ``admin`` — safe but surprising — so this fails loudly instead.
"""

import ast
from pathlib import Path

import hindsight_api
import pytest
from hindsight_api.extensions.operation_validator import BankReadOperation, BankWriteOperation, PrecheckOperation
from hindsight_api.mcp_tools import _ALL_TOOLS

from hindsight_ext_acl_tenant import ops
from hindsight_ext_acl_tenant.store import Role


def test_every_bank_read_operation_is_classified():
    assert set(BankReadOperation) == set(ops.READ_OPS)


def test_every_bank_write_operation_is_classified_exactly_once():
    assert not ops.WRITE_OPS & ops.ADMIN_OPS
    assert set(BankWriteOperation) == set(ops.WRITE_OPS | ops.ADMIN_OPS)


def test_every_precheck_operation_has_a_role():
    assert set(PrecheckOperation) == set(ops.PRECHECK_ROLES)


def test_unclassified_operations_require_admin():
    assert ops.role_for_read("not_an_operation") is Role.ADMIN  # type: ignore[arg-type]
    assert ops.role_for_write("not_an_operation") is Role.ADMIN  # type: ignore[arg-type]


def test_mcp_tool_lists_only_name_real_tools():
    assert ops.READ_TOOLS <= _ALL_TOOLS
    assert ops.ADMIN_TOOLS <= _ALL_TOOLS
    assert not ops.READ_TOOLS & ops.ADMIN_TOOLS


def _bank_route_handlers() -> dict[str, ast.AsyncFunctionDef]:
    source = Path(hindsight_api.__file__).parent / "api" / "http.py"
    handlers: dict[str, ast.AsyncFunctionDef] = {}
    for node in ast.walk(ast.parse(source.read_text())):
        if not isinstance(node, ast.AsyncFunctionDef):
            continue
        for decorator in node.decorator_list:
            if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)):
                continue
            if decorator.func.attr not in {"get", "post", "put", "patch", "delete"} or not decorator.args:
                continue
            path = decorator.args[0]
            if isinstance(path, ast.Constant) and isinstance(path.value, str) and "{bank_id}" in path.value:
                handlers[f"{decorator.func.attr.upper()} {path.value}"] = node
    return handlers


def test_every_bank_route_hands_the_caller_to_the_engine():
    """A bank route that never passes the request context cannot be access-checked."""
    handlers = _bank_route_handlers()
    assert len(handlers) > 50
    missing = [
        route
        for route, node in handlers.items()
        if "request_context" not in {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
        and "request_context" not in {n.arg for n in ast.walk(node) if isinstance(n, ast.arg)}
    ]
    assert missing == [], f"bank routes that never see the caller: {missing}"


@pytest.mark.parametrize("op", sorted(ops.ADMIN_OPS))
def test_admin_operations_require_admin(op: BankWriteOperation):
    assert ops.role_for_write(op) is Role.ADMIN
