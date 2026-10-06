# A Hindsight image with the ACL tenant extension in it.
#
# Build from the repository root so the extension sources are in context:
#   docker build -f hindsight-extensions/acl-tenant/Dockerfile \
#     -t hindsight-with-acl .
#
# Run:
#   docker run -p 8888:8888 \
#     -e HINDSIGHT_API_TENANT_EXTENSION=hindsight_ext_acl_tenant:AclTenantExtension \
#     -e HINDSIGHT_API_OPERATION_VALIDATOR_EXTENSION=hindsight_ext_acl_tenant:AclOperationValidator \
#     -e HINDSIGHT_API_HTTP_EXTENSION=hindsight_ext_acl_tenant:AclHttpExtension \
#     -e HINDSIGHT_API_TENANT_ADMIN_KEY=change-me \
#     hindsight-with-acl
ARG HINDSIGHT_IMAGE=ghcr.io/vectorize-io/hindsight:latest
FROM ${HINDSIGHT_IMAGE}

COPY hindsight-extensions/acl-tenant/hindsight_ext_acl_tenant \
     /app/extensions/hindsight_ext_acl_tenant
ENV PYTHONPATH=/app/extensions

RUN /app/api/.venv/bin/python -c "import hindsight_ext_acl_tenant"
