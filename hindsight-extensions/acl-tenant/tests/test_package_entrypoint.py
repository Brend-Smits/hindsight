"""The import paths documented in the README and Dockerfile must resolve through the loader."""

import os
from unittest.mock import patch

import pytest
from hindsight_api.extensions.http import HttpExtension
from hindsight_api.extensions.loader import load_extension
from hindsight_api.extensions.operation_validator import OperationValidatorExtension
from hindsight_api.extensions.tenant import TenantExtension

from hindsight_ext_acl_tenant import AclHttpExtension, AclOperationValidator, AclTenantExtension


@pytest.mark.parametrize(
    ("prefix", "base", "cls"),
    [
        ("TENANT", TenantExtension, AclTenantExtension),
        ("OPERATION_VALIDATOR", OperationValidatorExtension, AclOperationValidator),
        ("HTTP", HttpExtension, AclHttpExtension),
    ],
)
def test_documented_env_value_loads_each_slot(prefix, base, cls):
    env = {f"HINDSIGHT_API_{prefix}_EXTENSION": f"hindsight_ext_acl_tenant:{cls.__name__}"}
    with patch.dict(os.environ, env, clear=False):
        assert isinstance(load_extension(prefix, base), cls)
