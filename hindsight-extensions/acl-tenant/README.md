# ACL tenant extension

Multi-user Hindsight with revocable API keys, personal banks that can be shared, and
team banks. Users, keys, teams and grants live in the database and are managed through an
admin API, so adding a user or revoking a key needs no restart.

- **Many users, many keys each**: any number of keys per user; every key is the same identity.
  Keys are stored hashed and shown once, at creation.
- **Revocable**: revoke one key, or disable a user, and it takes effect immediately on the node
  that handled the change, and within the cache TTL elsewhere.
- **Personal banks**: whoever first writes to a bank id creates it and owns it. Nobody else can
  see it, and to them it looks like it does not exist.
- **Sharing**: the owner (or any bank admin) grants another user `read`, `write` or `admin`.
- **Teams**: a team is a named group of users. Granting a team a role gives it to every
  current member; a user's role on a bank is the highest of their direct and team grants.

> **Isolation is enforced in application code, not by the database.** Every user shares one
> schema, and `AclOperationValidator` decides per bank who may do what. This is what makes
> sharing possible. If you need database-level isolation between users, use
> [`static-keys-tenant`](../static-keys-tenant) (one schema per user) instead; it cannot share
> banks.

## How it fits together

One package, three extension slots, one shared store:

| Slot | Class | Does |
| --- | --- | --- |
| `TENANT` | `AclTenantExtension` | Authenticates keys into the shared schema, provisions the tables |
| `OPERATION_VALIDATOR` | `AclOperationValidator` | Checks the caller's role on every bank-scoped operation, scopes the bank list |
| `HTTP` | `AclHttpExtension` | The admin API under `/ext/acl` |

Run all three. The validator and the admin API do nothing useful without the tenant slot, and the
tenant slot without the validator authenticates users but lets any of them into any bank.

## Install

Extensions are not published to PyPI. Build an image with this one in it, from the repository
root:

```bash
docker build -f hindsight-extensions/acl-tenant/Dockerfile -t hindsight-with-acl .
```

To run outside Docker, put `hindsight-extensions/acl-tenant` on the `PYTHONPATH` of the
environment Hindsight runs in. There are no extra dependencies.

## Configure

```bash
PYTHONPATH=/path/to/hindsight-extensions/acl-tenant
HINDSIGHT_API_TENANT_EXTENSION=hindsight_ext_acl_tenant:AclTenantExtension
HINDSIGHT_API_OPERATION_VALIDATOR_EXTENSION=hindsight_ext_acl_tenant:AclOperationValidator
HINDSIGHT_API_HTTP_EXTENSION=hindsight_ext_acl_tenant:AclHttpExtension
HINDSIGHT_API_TENANT_ADMIN_KEY=choose-a-long-random-string
```

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `HINDSIGHT_API_TENANT_ADMIN_KEY` | until an admin user has a key | none | Bootstrap key. Authenticates as `bootstrap-admin` with admin rights, to create the first real admin |
| `HINDSIGHT_API_TENANT_SCHEMA` | no | `shared` | Schema every user shares |
| `HINDSIGHT_API_TENANT_CACHE_TTL_SECONDS` | no | `30` | How long an authenticated key is cached; bounds how long a revocation takes on other nodes |

The server refuses to start if no admin user has an active key and no bootstrap key is set.
`HINDSIGHT_API_TENANT_MCP_AUTH_DISABLED` is not supported.

Give the API and the worker the **same** variables.

## Use

Keys look like `hsk_<id>.<secret>`; clients send them as a bearer token. The admin API is under
`/ext/acl`. Start with the bootstrap key:

```bash
BASE=http://localhost:8888
BOOT="Authorization: Bearer $HINDSIGHT_API_TENANT_ADMIN_KEY"

# An admin, and a key for them (the key is only returned here)
curl -X POST $BASE/ext/acl/users -H "$BOOT" -H 'Content-Type: application/json' \
  -d '{"user_id": "root", "is_admin": true}'
curl -X POST $BASE/ext/acl/users/root/keys -H "$BOOT" -H 'Content-Type: application/json' \
  -d '{"label": "laptop"}'

# Ordinary users and a team
curl -X POST $BASE/ext/acl/users -H "$BOOT" -H 'Content-Type: application/json' -d '{"user_id": "alice"}'
curl -X POST $BASE/ext/acl/users/alice/keys -H "$BOOT" -H 'Content-Type: application/json' -d '{}'
curl -X POST $BASE/ext/acl/teams -H "$BOOT" -H 'Content-Type: application/json' -d '{"team_id": "eng"}'
curl -X PUT  $BASE/ext/acl/teams/eng/members/alice -H "$BOOT"
```

Once real admins exist, remove `HINDSIGHT_API_TENANT_ADMIN_KEY` and use their keys instead.

### Endpoints

| Method and path | Who | Does |
| --- | --- | --- |
| `POST /ext/acl/users` `{user_id, is_admin}` | admin | Create a user |
| `GET /ext/acl/users` | admin | List users |
| `PATCH /ext/acl/users/{user}` `{disabled, is_admin}` | admin | Disable or promote |
| `POST /ext/acl/users/{user}/keys` `{label}` | admin | Create a key; the plaintext is in this response only |
| `GET /ext/acl/users/{user}/keys` | admin | List keys (metadata only) |
| `DELETE /ext/acl/users/{user}/keys/{key_id}` | admin | Revoke a key |
| `POST /ext/acl/teams` `{team_id}` | admin | Create a team |
| `GET /ext/acl/teams` | admin | List teams |
| `DELETE /ext/acl/teams/{team}` | admin | Delete a team and its grants |
| `GET /ext/acl/teams/{team}/members` | admin | List members |
| `PUT /ext/acl/teams/{team}/members/{user}` | admin | Add a member |
| `DELETE /ext/acl/teams/{team}/members/{user}` | admin | Remove a member |
| `GET /ext/acl/banks/{bank}/grants` | bank admin or admin | List grants |
| `PUT /ext/acl/banks/{bank}/grants` `{principal_type, principal_id, role}` | bank admin or admin | Grant or change a role |
| `DELETE /ext/acl/banks/{bank}/grants/{user\|team}/{id}` | bank admin or admin | Revoke a grant |

### Banks, roles and sharing

```bash
ALICE="Authorization: Bearer hsk_..."   # alice's key

# Alice creates a bank by writing to it, and owns it from then on
curl -X POST $BASE/v1/default/banks/alice-notes/memories -H "$ALICE" \
  -H 'Content-Type: application/json' -d '{"items": [{"content": "Launch codename is Bluebird."}]}'

# She shares it read-only with another user
curl -X PUT $BASE/ext/acl/banks/alice-notes/grants -H "$ALICE" -H 'Content-Type: application/json' \
  -d '{"principal_type": "user", "principal_id": "bob", "role": "read"}'
```

| Role | Allows |
| --- | --- |
| `read` | recall, reflect, and every read of the bank's data |
| `write` | plus retain, documents, memories, mental models, directives, consolidation |
| `admin` | plus changing the bank (config, mission, delete), webhooks, aliases and sharing |

**A team bank.** An admin reserves the bank id for the team before anyone writes to it:

```bash
curl -X PUT $BASE/ext/acl/banks/eng-notes/grants -H "$BOOT" -H 'Content-Type: application/json' \
  -d '{"principal_type": "team", "principal_id": "eng", "role": "admin"}'
```

Any member can then write to `eng-notes`, which creates it without making that member its personal
owner. Removing someone from the team removes their access.

Details worth knowing:

- Someone with no grant on an existing bank gets 404, as if it did not exist. Someone with a grant
  that is too low gets 403.
- Writing to a bank id that someone else owns is refused (409) when the bank is created.
- Admins manage users, keys, teams and any bank's grants but have no implicit access to memories:
  grant yourself a role to read or write a bank.
- Deleting a bank removes its grants. Clearing a bank's memories keeps them.
- Existing banks that predate the extension have no grants, so nobody can reach them until an admin
  grants access.
- The bank list shows only banks the caller can read. MCP connections are checked the same way.

## Develop

```bash
uv sync
uv run pytest tests -v
```

The store tests start their own embedded Postgres on port 5544 unless
`HINDSIGHT_API_DATABASE_URL` points at one. `hindsight-system-tests/tests/test_83_acl_banks.py`
runs the whole thing against a real server.

## License

MIT.
