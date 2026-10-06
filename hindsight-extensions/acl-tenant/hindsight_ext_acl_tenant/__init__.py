"""ACL tenant extension: revocable multi-user keys, teams and per-bank sharing.

Three classes, one per extension slot, sharing state through ``store.get_store``:

    HINDSIGHT_API_TENANT_EXTENSION=hindsight_ext_acl_tenant:AclTenantExtension
    HINDSIGHT_API_OPERATION_VALIDATOR_EXTENSION=hindsight_ext_acl_tenant:AclOperationValidator
    HINDSIGHT_API_HTTP_EXTENSION=hindsight_ext_acl_tenant:AclHttpExtension
"""

from hindsight_ext_acl_tenant.http import AclHttpExtension
from hindsight_ext_acl_tenant.tenant import AclTenantExtension
from hindsight_ext_acl_tenant.validator import AclOperationValidator

__all__ = ["AclHttpExtension", "AclOperationValidator", "AclTenantExtension"]
