"""Postgres-backed store for users, API keys, teams and bank grants.

One store instance per schema is shared by the tenant, validator and HTTP
extensions of this package (see :func:`get_store`), so a revocation made through
the admin API invalidates the auth cache the tenant extension reads from.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum
from typing import Any, NamedTuple

import asyncpg

KEY_PREFIX = "hsk_"
BOOTSTRAP_USER = "bootstrap-admin"
BOOTSTRAP_KEY_ID = "bootstrap"

_SCHEMA_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}$")
_DUMMY_HASH = hashlib.sha256(b"no-such-key").digest()
_PROVISION_ATTEMPTS = 3
_CONCURRENT_DDL_ERRORS = (
    asyncpg.UniqueViolationError,
    asyncpg.DuplicateObjectError,
    asyncpg.DuplicateTableError,
    asyncpg.DuplicateFunctionError,
    asyncpg.InternalServerError,
)

PoolGetter = Callable[[], Awaitable["asyncpg.Pool"]]


class Role(IntEnum):
    READ = 1
    WRITE = 2
    ADMIN = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Role:
        try:
            return cls[value.upper()]
        except KeyError:
            raise InvalidInput(f"Unknown role '{value}'. Expected one of: read, write, admin.") from None


class AclError(Exception):
    """Base for errors the admin API maps to an HTTP status."""

    status_code = 400


class InvalidInput(AclError):
    status_code = 400


class NotFound(AclError):
    status_code = 404


class Conflict(AclError):
    status_code = 409


class AuthFailed(AclError):
    status_code = 401


@dataclass(frozen=True)
class Principal:
    """An authenticated caller."""

    user_id: str
    key_id: str
    is_admin: bool


@dataclass(frozen=True)
class UserRecord:
    user_id: str
    is_admin: bool
    disabled: bool
    created_at: datetime


@dataclass(frozen=True)
class KeyInfo:
    key_id: str
    user_id: str
    label: str | None
    created_at: datetime
    revoked_at: datetime | None


class CreatedKey(NamedTuple):
    """A new key: the plaintext (shown once, never stored) and its stored metadata."""

    api_key: str
    info: KeyInfo


@dataclass(frozen=True)
class Grant:
    bank_id: str
    principal_type: str
    principal_id: str
    role: Role


@dataclass(frozen=True)
class _KeyRecord:
    key_id: str
    user_id: str
    key_hash: bytes
    revoked: bool
    disabled: bool
    is_admin: bool


def validate_schema(schema: str) -> str:
    if not _SCHEMA_RE.match(schema):
        raise ValueError(
            f"Invalid schema '{schema}'. Use lowercase letters, digits and underscores, starting with a letter or underscore."
        )
    return schema


def validate_id(kind: str, value: str) -> str:
    if not _ID_RE.match(value):
        raise InvalidInput(
            f"Invalid {kind} id. Use 1-128 characters: letters, digits, '_', '.', '@' or '-', not starting with punctuation."
        )
    return value


def _hash_secret(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("utf-8", "surrogateescape")).digest()


_ROLE_RANK_SQL = "CASE g.role WHEN 'admin' THEN 3 WHEN 'write' THEN 2 ELSE 1 END"


class AclStore:
    def __init__(self, pool_getter: PoolGetter, schema: str, cache_ttl: float = 30.0, admin_key: str | None = None):
        self._pool_getter = pool_getter
        self.schema = validate_schema(schema)
        self._cache_ttl = cache_ttl
        self._admin_key = admin_key.encode("utf-8", "surrogateescape") if admin_key else None
        self._cache: dict[str, tuple[float, _KeyRecord]] = {}

    def _t(self, table: str) -> str:
        return f'"{self.schema}".{table}'

    @property
    def has_bootstrap_key(self) -> bool:
        return self._admin_key is not None

    # ------------------------------------------------------------------
    # Provisioning
    # ------------------------------------------------------------------

    @staticmethod
    async def provision(conn: asyncpg.Connection, schema: str) -> None:
        """Create or evolve the extension's tables.

        Idempotent. Concurrent callers (several workers booting together) can still
        collide inside Postgres's catalog, so a collision is retried: the second
        attempt finds everything in place.
        """
        for attempt in range(_PROVISION_ATTEMPTS):
            try:
                await AclStore._provision_once(conn, schema)
                return
            except _CONCURRENT_DDL_ERRORS:
                if attempt == _PROVISION_ATTEMPTS - 1:
                    raise
                await asyncio.sleep(0.1 * (attempt + 1))

    @staticmethod
    async def _provision_once(conn: asyncpg.Connection, schema: str) -> None:
        s = f'"{validate_schema(schema)}"'
        async with conn.transaction():
            await conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {s}.acl_users (
                    user_id TEXT PRIMARY KEY,
                    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
                    disabled BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                );
                CREATE TABLE IF NOT EXISTS {s}.acl_api_keys (
                    key_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES {s}.acl_users(user_id) ON DELETE CASCADE,
                    key_hash BYTEA NOT NULL,
                    label TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    revoked_at TIMESTAMPTZ
                );
                CREATE INDEX IF NOT EXISTS acl_api_keys_user_idx ON {s}.acl_api_keys (user_id);
                CREATE TABLE IF NOT EXISTS {s}.acl_teams (
                    team_id TEXT PRIMARY KEY,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                );
                CREATE TABLE IF NOT EXISTS {s}.acl_team_members (
                    team_id TEXT NOT NULL REFERENCES {s}.acl_teams(team_id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL REFERENCES {s}.acl_users(user_id) ON DELETE CASCADE,
                    PRIMARY KEY (team_id, user_id)
                );
                CREATE INDEX IF NOT EXISTS acl_team_members_user_idx ON {s}.acl_team_members (user_id);
                CREATE TABLE IF NOT EXISTS {s}.acl_bank_grants (
                    bank_id TEXT NOT NULL,
                    principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'team')),
                    principal_id TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    PRIMARY KEY (bank_id, principal_type, principal_id)
                );
                ALTER TABLE {s}.acl_bank_grants ADD COLUMN IF NOT EXISTS is_owner BOOLEAN NOT NULL DEFAULT FALSE;
                CREATE INDEX IF NOT EXISTS acl_bank_grants_principal_idx
                    ON {s}.acl_bank_grants (principal_type, principal_id);
                -- At most one implicit owner per bank: this is what makes two simultaneous
                -- first writers to a new bank resolve to one winner without a lock.
                CREATE UNIQUE INDEX IF NOT EXISTS acl_bank_grants_one_owner_idx
                    ON {s}.acl_bank_grants (bank_id) WHERE is_owner;
                """
            )
            # Core's bank teardown sweeps extension tables on a memory clear as well as on a
            # real delete, which would strip the owner's access, so grants are dropped by a
            # trigger on the bank row itself instead.
            if await conn.fetchval("SELECT to_regclass($1)", f"{s}.banks") is not None:
                await conn.execute(
                    f"""
                    CREATE OR REPLACE FUNCTION {s}.acl_drop_bank_grants() RETURNS trigger
                    LANGUAGE plpgsql AS $fn$
                    BEGIN
                        DELETE FROM {s}.acl_bank_grants WHERE bank_id = OLD.bank_id;
                        RETURN OLD;
                    END
                    $fn$;
                    DROP TRIGGER IF EXISTS acl_drop_bank_grants ON {s}.banks;
                    CREATE TRIGGER acl_drop_bank_grants AFTER DELETE ON {s}.banks
                        FOR EACH ROW EXECUTE FUNCTION {s}.acl_drop_bank_grants();
                    """
                )

    async def ensure_provisioned(self) -> None:
        pool = await self._pool_getter()
        async with pool.acquire() as conn:
            await self.provision(conn, self.schema)

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def invalidate(self) -> None:
        self._cache.clear()

    async def authenticate(self, token: str | None) -> Principal:
        if not token:
            raise AuthFailed("Missing Authorization header. Expected: Bearer <api_key>")

        token_bytes = token.encode("utf-8", "surrogateescape")
        if self._admin_key is not None and hmac.compare_digest(token_bytes, self._admin_key):
            return Principal(BOOTSTRAP_USER, BOOTSTRAP_KEY_ID, True)

        key_part, sep, secret = token.partition(".")
        if not sep or not key_part.startswith(KEY_PREFIX):
            raise AuthFailed("Invalid API key")

        record = await self._key_record(key_part[len(KEY_PREFIX) :])
        stored = record.key_hash if record is not None else _DUMMY_HASH
        matches = hmac.compare_digest(_hash_secret(secret), stored)
        if record is None or not matches or record.revoked or record.disabled:
            raise AuthFailed("Invalid API key")
        return Principal(record.user_id, record.key_id, record.is_admin)

    async def _key_record(self, key_id: str) -> _KeyRecord | None:
        cached = self._cache.get(key_id)
        now = time.monotonic()
        if cached is not None and cached[0] > now:
            return cached[1]
        pool = await self._pool_getter()
        row = await pool.fetchrow(
            f"""
            SELECT k.key_id, k.user_id, k.key_hash, k.revoked_at IS NOT NULL AS revoked, u.disabled, u.is_admin
            FROM {self._t("acl_api_keys")} k JOIN {self._t("acl_users")} u USING (user_id)
            WHERE k.key_id = $1
            """,
            key_id,
        )
        if row is None:
            self._cache.pop(key_id, None)
            return None
        record = _KeyRecord(
            key_id=row["key_id"],
            user_id=row["user_id"],
            key_hash=bytes(row["key_hash"]),
            revoked=row["revoked"],
            disabled=row["disabled"],
            is_admin=row["is_admin"],
        )
        self._cache[key_id] = (now + self._cache_ttl, record)
        return record

    async def has_admin(self) -> bool:
        pool = await self._pool_getter()
        return bool(
            await pool.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self._t("acl_users")} u
                    WHERE u.is_admin AND NOT u.disabled
                      AND EXISTS (SELECT 1 FROM {self._t("acl_api_keys")} k
                                  WHERE k.user_id = u.user_id AND k.revoked_at IS NULL)
                )
                """
            )
        )

    # ------------------------------------------------------------------
    # Users and keys
    # ------------------------------------------------------------------

    async def create_user(self, user_id: str, is_admin: bool = False) -> UserRecord:
        validate_id("user", user_id)
        if user_id == BOOTSTRAP_USER:
            raise Conflict(f"User id '{BOOTSTRAP_USER}' is reserved.")
        pool = await self._pool_getter()
        try:
            row = await pool.fetchrow(
                f"INSERT INTO {self._t('acl_users')} (user_id, is_admin) VALUES ($1, $2) "
                "RETURNING user_id, is_admin, disabled, created_at",
                user_id,
                is_admin,
            )
        except asyncpg.UniqueViolationError:
            raise Conflict(f"User '{user_id}' already exists.") from None
        return _user(row)

    async def list_users(self) -> list[UserRecord]:
        pool = await self._pool_getter()
        rows = await pool.fetch(
            f"SELECT user_id, is_admin, disabled, created_at FROM {self._t('acl_users')} ORDER BY user_id"
        )
        return [_user(r) for r in rows]

    async def update_user(self, user_id: str, disabled: bool | None = None, is_admin: bool | None = None) -> UserRecord:
        pool = await self._pool_getter()
        row = await pool.fetchrow(
            f"""
            UPDATE {self._t("acl_users")}
            SET disabled = COALESCE($2, disabled), is_admin = COALESCE($3, is_admin)
            WHERE user_id = $1
            RETURNING user_id, is_admin, disabled, created_at
            """,
            user_id,
            disabled,
            is_admin,
        )
        if row is None:
            raise NotFound(f"User '{user_id}' not found.")
        self.invalidate()
        return _user(row)

    async def create_key(self, user_id: str, label: str | None = None) -> CreatedKey:
        key_id = secrets.token_hex(8)
        secret = secrets.token_urlsafe(32)
        pool = await self._pool_getter()
        try:
            row = await pool.fetchrow(
                f"""
                INSERT INTO {self._t("acl_api_keys")} (key_id, user_id, key_hash, label)
                VALUES ($1, $2, $3, $4)
                RETURNING key_id, user_id, label, created_at, revoked_at
                """,
                key_id,
                user_id,
                _hash_secret(secret),
                label,
            )
        except asyncpg.ForeignKeyViolationError:
            raise NotFound(f"User '{user_id}' not found.") from None
        return CreatedKey(f"{KEY_PREFIX}{key_id}.{secret}", _key_info(row))

    async def list_keys(self, user_id: str) -> list[KeyInfo]:
        pool = await self._pool_getter()
        rows = await pool.fetch(
            f"""
            SELECT key_id, user_id, label, created_at, revoked_at
            FROM {self._t("acl_api_keys")} WHERE user_id = $1 ORDER BY created_at
            """,
            user_id,
        )
        return [_key_info(r) for r in rows]

    async def revoke_key(self, user_id: str, key_id: str) -> KeyInfo:
        pool = await self._pool_getter()
        row = await pool.fetchrow(
            f"""
            UPDATE {self._t("acl_api_keys")} SET revoked_at = COALESCE(revoked_at, now())
            WHERE key_id = $1 AND user_id = $2
            RETURNING key_id, user_id, label, created_at, revoked_at
            """,
            key_id,
            user_id,
        )
        if row is None:
            raise NotFound(f"Key '{key_id}' not found for user '{user_id}'.")
        self.invalidate()
        return _key_info(row)

    # ------------------------------------------------------------------
    # Teams
    # ------------------------------------------------------------------

    async def create_team(self, team_id: str) -> str:
        validate_id("team", team_id)
        pool = await self._pool_getter()
        try:
            await pool.execute(f"INSERT INTO {self._t('acl_teams')} (team_id) VALUES ($1)", team_id)
        except asyncpg.UniqueViolationError:
            raise Conflict(f"Team '{team_id}' already exists.") from None
        return team_id

    async def list_teams(self) -> list[str]:
        pool = await self._pool_getter()
        rows = await pool.fetch(f"SELECT team_id FROM {self._t('acl_teams')} ORDER BY team_id")
        return [r["team_id"] for r in rows]

    async def delete_team(self, team_id: str) -> None:
        pool = await self._pool_getter()
        async with pool.acquire() as conn, conn.transaction():
            await conn.execute(
                f"DELETE FROM {self._t('acl_bank_grants')} WHERE principal_type = 'team' AND principal_id = $1",
                team_id,
            )
            deleted = await conn.execute(f"DELETE FROM {self._t('acl_teams')} WHERE team_id = $1", team_id)
        if deleted == "DELETE 0":
            raise NotFound(f"Team '{team_id}' not found.")

    async def add_member(self, team_id: str, user_id: str) -> None:
        pool = await self._pool_getter()
        try:
            await pool.execute(
                f"INSERT INTO {self._t('acl_team_members')} (team_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                team_id,
                user_id,
            )
        except asyncpg.ForeignKeyViolationError:
            raise NotFound("Team or user not found.") from None

    async def remove_member(self, team_id: str, user_id: str) -> None:
        pool = await self._pool_getter()
        deleted = await pool.execute(
            f"DELETE FROM {self._t('acl_team_members')} WHERE team_id = $1 AND user_id = $2", team_id, user_id
        )
        if deleted == "DELETE 0":
            raise NotFound(f"User '{user_id}' is not a member of team '{team_id}'.")

    async def list_members(self, team_id: str) -> list[str]:
        pool = await self._pool_getter()
        if not await pool.fetchval(f"SELECT EXISTS (SELECT 1 FROM {self._t('acl_teams')} WHERE team_id = $1)", team_id):
            raise NotFound(f"Team '{team_id}' not found.")
        rows = await pool.fetch(
            f"SELECT user_id FROM {self._t('acl_team_members')} WHERE team_id = $1 ORDER BY user_id", team_id
        )
        return [r["user_id"] for r in rows]

    # ------------------------------------------------------------------
    # Bank grants
    # ------------------------------------------------------------------

    async def effective_role(self, user_id: str, bank_id: str) -> Role | None:
        pool = await self._pool_getter()
        rank = await pool.fetchval(
            f"""
            SELECT max({_ROLE_RANK_SQL}) FROM {self._t("acl_bank_grants")} g
            WHERE g.bank_id = $1 AND (
                (g.principal_type = 'user' AND g.principal_id = $2)
                OR (g.principal_type = 'team' AND g.principal_id IN
                    (SELECT team_id FROM {self._t("acl_team_members")} WHERE user_id = $2))
            )
            """,
            bank_id,
            user_id,
        )
        return Role(rank) if rank is not None else None

    async def bank_known(self, bank_id: str) -> bool:
        """True when the bank exists or someone holds a grant (or reservation) on it."""
        pool = await self._pool_getter()
        return bool(
            await pool.fetchval(
                f"""
                SELECT EXISTS (SELECT 1 FROM {self._t("banks")} WHERE bank_id = $1)
                    OR EXISTS (SELECT 1 FROM {self._t("acl_bank_grants")} WHERE bank_id = $1)
                """,
                bank_id,
            )
        )

    async def readable_banks(self, user_id: str) -> list[str]:
        pool = await self._pool_getter()
        rows = await pool.fetch(
            f"""
            SELECT DISTINCT g.bank_id FROM {self._t("acl_bank_grants")} g
            WHERE (g.principal_type = 'user' AND g.principal_id = $1)
               OR (g.principal_type = 'team' AND g.principal_id IN
                   (SELECT team_id FROM {self._t("acl_team_members")} WHERE user_id = $1))
            """,
            user_id,
        )
        return [r["bank_id"] for r in rows]

    async def claim_bank(self, user_id: str, bank_id: str) -> bool:
        """Make ``user_id`` the owner of a bank being created.

        Returns False when someone else already holds grants on the bank and the
        user cannot write to it. A user who already holds write access (for
        example through a team reservation) is let through without becoming owner.
        Two simultaneous first writers race on the one-owner unique index, so
        exactly one wins.
        """
        role = await self.effective_role(user_id, bank_id)
        if role is not None and role >= Role.WRITE:
            return True
        pool = await self._pool_getter()
        grants = self._t("acl_bank_grants")
        claimed = await pool.fetchval(
            f"""
            INSERT INTO {grants} (bank_id, principal_type, principal_id, role, is_owner)
            SELECT $1, 'user', $2, 'admin', TRUE
            WHERE NOT EXISTS (SELECT 1 FROM {grants} WHERE bank_id = $1)
            ON CONFLICT DO NOTHING
            RETURNING TRUE
            """,
            bank_id,
            user_id,
        )
        if claimed:
            return True
        role = await self.effective_role(user_id, bank_id)
        return role is not None and role >= Role.WRITE

    async def list_grants(self, bank_id: str) -> list[Grant]:
        pool = await self._pool_getter()
        rows = await pool.fetch(
            f"""
            SELECT bank_id, principal_type, principal_id, role FROM {self._t("acl_bank_grants")}
            WHERE bank_id = $1 ORDER BY principal_type, principal_id
            """,
            bank_id,
        )
        return [_grant(r) for r in rows]

    async def set_grant(self, bank_id: str, principal_type: str, principal_id: str, role: Role) -> Grant:
        if principal_type not in ("user", "team"):
            raise InvalidInput("principal_type must be 'user' or 'team'.")
        pool = await self._pool_getter()
        table = "acl_users" if principal_type == "user" else "acl_teams"
        column = "user_id" if principal_type == "user" else "team_id"
        if not await pool.fetchval(f"SELECT EXISTS (SELECT 1 FROM {self._t(table)} WHERE {column} = $1)", principal_id):
            raise NotFound(f"{principal_type.capitalize()} '{principal_id}' not found.")
        row = await pool.fetchrow(
            f"""
            INSERT INTO {self._t("acl_bank_grants")} (bank_id, principal_type, principal_id, role)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (bank_id, principal_type, principal_id) DO UPDATE SET role = EXCLUDED.role
            RETURNING bank_id, principal_type, principal_id, role
            """,
            bank_id,
            principal_type,
            principal_id,
            role.label,
        )
        return _grant(row)

    async def remove_grant(self, bank_id: str, principal_type: str, principal_id: str) -> None:
        pool = await self._pool_getter()
        deleted = await pool.execute(
            f"""
            DELETE FROM {self._t("acl_bank_grants")}
            WHERE bank_id = $1 AND principal_type = $2 AND principal_id = $3
            """,
            bank_id,
            principal_type,
            principal_id,
        )
        if deleted == "DELETE 0":
            raise NotFound("Grant not found.")


def _user(row: Any) -> UserRecord:
    return UserRecord(row["user_id"], row["is_admin"], row["disabled"], row["created_at"])


def _key_info(row: Any) -> KeyInfo:
    return KeyInfo(row["key_id"], row["user_id"], row["label"], row["created_at"], row["revoked_at"])


def _grant(row: Any) -> Grant:
    return Grant(row["bank_id"], row["principal_type"], row["principal_id"], Role.parse(row["role"]))


_stores: dict[str, AclStore] = {}
_stores_lock = threading.Lock()


def tenant_config() -> dict[str, str]:
    """The ``HINDSIGHT_API_TENANT_*`` settings, whichever slot is asking.

    The loader hands each slot only its own prefix's variables, but the store's
    settings (schema, bootstrap key, cache TTL) are one set shared by all three.
    """
    prefix = "HINDSIGHT_API_TENANT_"
    return {k[len(prefix) :].lower(): v for k, v in os.environ.items() if k.startswith(prefix)}


def get_store(pool_getter: PoolGetter) -> AclStore:
    """The process-wide store for the configured schema, created on first use.

    The three extensions of this package are separate instances built from
    separate env-var prefixes; they share state through this registry so an
    admin change invalidates the tenant extension's auth cache.
    """
    config = tenant_config()
    schema = validate_schema(config.get("schema", "shared"))
    with _stores_lock:
        store = _stores.get(schema)
        if store is None:
            store = AclStore(
                pool_getter,
                schema,
                cache_ttl=float(config.get("cache_ttl_seconds", "30")),
                admin_key=config.get("admin_key") or None,
            )
            _stores[schema] = store
        return store
