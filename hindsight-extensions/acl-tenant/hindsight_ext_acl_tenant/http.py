"""HTTP slot: admin API for users, keys, teams, memberships and bank grants, under /ext/acl."""

from collections.abc import Awaitable
from datetime import datetime
from typing import TYPE_CHECKING, Annotated, Literal, TypeVar

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from hindsight_api.extensions.http import HttpExtension
from pydantic import BaseModel

from .store import AclError, AclStore, AuthFailed, Grant, KeyInfo, Principal, Role, UserRecord, validate_id
from .tenant import store_for

if TYPE_CHECKING:
    from hindsight_api import MemoryEngine

T = TypeVar("T")


class UserOut(BaseModel):
    user_id: str
    is_admin: bool
    disabled: bool
    created_at: datetime


class UserCreate(BaseModel):
    user_id: str
    is_admin: bool = False


class UserUpdate(BaseModel):
    disabled: bool | None = None
    is_admin: bool | None = None


class KeyOut(BaseModel):
    key_id: str
    user_id: str
    label: str | None
    created_at: datetime
    revoked_at: datetime | None


class KeyCreate(BaseModel):
    label: str | None = None


class KeyCreated(KeyOut):
    api_key: str


class TeamCreate(BaseModel):
    team_id: str


class TeamOut(BaseModel):
    team_id: str


class GrantOut(BaseModel):
    bank_id: str
    principal_type: Literal["user", "team"]
    principal_id: str
    role: Literal["read", "write", "admin"]


class GrantSet(BaseModel):
    principal_type: Literal["user", "team"]
    principal_id: str
    role: Literal["read", "write", "admin"]


def _user(u: UserRecord) -> UserOut:
    return UserOut(user_id=u.user_id, is_admin=u.is_admin, disabled=u.disabled, created_at=u.created_at)


def _key(k: KeyInfo) -> KeyOut:
    return KeyOut(key_id=k.key_id, user_id=k.user_id, label=k.label, created_at=k.created_at, revoked_at=k.revoked_at)


def _grant(g: Grant) -> GrantOut:
    return GrantOut(
        bank_id=g.bank_id,
        principal_type=g.principal_type,  # type: ignore[arg-type]
        principal_id=g.principal_id,
        role=g.role.label,  # type: ignore[arg-type]
    )


async def _guard(call: Awaitable[T]) -> T:
    try:
        return await call
    except AclError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e)) from None


class AclHttpExtension(HttpExtension):
    """Mounts the admin API at ``/ext/acl``. Every route needs a valid key; most need an admin."""

    @property
    def store(self) -> AclStore:
        return store_for(self)

    def get_router(self, memory: "MemoryEngine") -> APIRouter:
        router = APIRouter(prefix="/acl", tags=["ACL"])
        store = self.store

        async def authenticated(authorization: Annotated[str | None, Header()] = None) -> Principal:
            token = (
                authorization[7:].strip() if authorization and authorization.startswith("Bearer ") else authorization
            )
            try:
                return await store.authenticate(token)
            except AuthFailed as e:
                raise HTTPException(status_code=401, detail=str(e)) from None

        async def admin(principal: Annotated[Principal, Depends(authenticated)]) -> Principal:
            if not principal.is_admin:
                raise HTTPException(status_code=403, detail="Admin access required")
            return principal

        async def require_bank_admin(principal: Principal, bank_id: str) -> None:
            if principal.is_admin:
                return
            role = await store.effective_role(principal.user_id, bank_id)
            if role is None:
                raise HTTPException(status_code=404, detail="Bank not found")
            if role < Role.ADMIN:
                raise HTTPException(status_code=403, detail="Requires admin access on this bank")

        # ---- users and keys -------------------------------------------------

        @router.post("/users", response_model=UserOut, status_code=201)
        async def create_user(body: UserCreate, _: Annotated[Principal, Depends(admin)]) -> UserOut:
            return _user(await _guard(store.create_user(body.user_id, body.is_admin)))

        @router.get("/users", response_model=list[UserOut])
        async def list_users(_: Annotated[Principal, Depends(admin)]) -> list[UserOut]:
            return [_user(u) for u in await store.list_users()]

        @router.patch("/users/{user_id}", response_model=UserOut)
        async def update_user(user_id: str, body: UserUpdate, _: Annotated[Principal, Depends(admin)]) -> UserOut:
            return _user(await _guard(store.update_user(user_id, body.disabled, body.is_admin)))

        @router.post("/users/{user_id}/keys", response_model=KeyCreated, status_code=201)
        async def create_key(user_id: str, body: KeyCreate, _: Annotated[Principal, Depends(admin)]) -> KeyCreated:
            created = await _guard(store.create_key(user_id, body.label))
            return KeyCreated(**_key(created.info).model_dump(), api_key=created.api_key)

        @router.get("/users/{user_id}/keys", response_model=list[KeyOut])
        async def list_keys(user_id: str, _: Annotated[Principal, Depends(admin)]) -> list[KeyOut]:
            return [_key(k) for k in await store.list_keys(user_id)]

        @router.delete("/users/{user_id}/keys/{key_id}", response_model=KeyOut)
        async def revoke_key(user_id: str, key_id: str, _: Annotated[Principal, Depends(admin)]) -> KeyOut:
            return _key(await _guard(store.revoke_key(user_id, key_id)))

        # ---- teams ----------------------------------------------------------

        @router.post("/teams", response_model=TeamOut, status_code=201)
        async def create_team(body: TeamCreate, _: Annotated[Principal, Depends(admin)]) -> TeamOut:
            return TeamOut(team_id=await _guard(store.create_team(body.team_id)))

        @router.get("/teams", response_model=list[TeamOut])
        async def list_teams(_: Annotated[Principal, Depends(admin)]) -> list[TeamOut]:
            return [TeamOut(team_id=t) for t in await store.list_teams()]

        @router.delete("/teams/{team_id}", status_code=204)
        async def delete_team(team_id: str, _: Annotated[Principal, Depends(admin)]) -> Response:
            await _guard(store.delete_team(team_id))
            return Response(status_code=204)

        @router.get("/teams/{team_id}/members", response_model=list[str])
        async def list_members(team_id: str, _: Annotated[Principal, Depends(admin)]) -> list[str]:
            return await _guard(store.list_members(team_id))

        @router.put("/teams/{team_id}/members/{user_id}", status_code=204)
        async def add_member(team_id: str, user_id: str, _: Annotated[Principal, Depends(admin)]) -> Response:
            await _guard(store.add_member(team_id, user_id))
            return Response(status_code=204)

        @router.delete("/teams/{team_id}/members/{user_id}", status_code=204)
        async def remove_member(team_id: str, user_id: str, _: Annotated[Principal, Depends(admin)]) -> Response:
            await _guard(store.remove_member(team_id, user_id))
            return Response(status_code=204)

        # ---- bank grants ----------------------------------------------------

        @router.get("/banks/{bank_id}/grants", response_model=list[GrantOut])
        async def list_grants(bank_id: str, principal: Annotated[Principal, Depends(authenticated)]) -> list[GrantOut]:
            await require_bank_admin(principal, bank_id)
            return [_grant(g) for g in await store.list_grants(bank_id)]

        @router.put("/banks/{bank_id}/grants", response_model=GrantOut)
        async def set_grant(
            bank_id: str, body: GrantSet, principal: Annotated[Principal, Depends(authenticated)]
        ) -> GrantOut:
            validate_id(body.principal_type, body.principal_id)
            await require_bank_admin(principal, bank_id)
            return _grant(
                await _guard(store.set_grant(bank_id, body.principal_type, body.principal_id, Role.parse(body.role)))
            )

        @router.delete("/banks/{bank_id}/grants/{principal_type}/{principal_id}", status_code=204)
        async def remove_grant(
            bank_id: str,
            principal_type: Literal["user", "team"],
            principal_id: str,
            principal: Annotated[Principal, Depends(authenticated)],
        ) -> Response:
            await require_bank_admin(principal, bank_id)
            await _guard(store.remove_grant(bank_id, principal_type, principal_id))
            return Response(status_code=204)

        return router
