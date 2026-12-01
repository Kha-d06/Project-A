"""End-to-end encrypted password vault.

The browser derives a key from the master password (Argon2id; vaults made
before that use PBKDF2-SHA256 until they are re-wrapped at the next unlock),
uses it to wrap a random vault key, and encrypts the vault with that key (AES-256-GCM).
This API only stores and returns the ciphertext, so neither Qalaa nor
anyone with database access can read a vault. That also means a forgotten
master password cannot be recovered.
"""

import base64
import binascii
import re
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.exc import IntegrityError

from app.api.auth import record_event
from app.api.deps import Db, SessionUser
from app.core import rate_limit
from app.core.config import get_settings
from app.core.errors import ApiError
from app.core.rate_limit import RateLimit
from app.core.security import verify_password
from app.models import Vault
from app.models.base import utcnow

router = APIRouter(prefix="/vault", tags=["Password vault"])

READ_LIMIT = RateLimit("vault-read", max_requests=600, window_seconds=3600)
WRITE_LIMIT = RateLimit("vault-write", max_requests=300, window_seconds=3600)
DELETE_LIMIT = RateLimit("vault-delete", max_requests=10, window_seconds=3600)

MAX_DATA_CHARS = 4 * 1024 * 1024  # about 3 MB of ciphertext: tens of thousands of entries
MIN_ITERATIONS = 310_000
MAX_ITERATIONS = 10_000_000
_BASE64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _decoded_length(value: str) -> int:
    if not _BASE64.fullmatch(value) or len(value) % 4:
        raise ValueError("must be base64")
    try:
        return len(base64.b64decode(value, validate=True))
    except binascii.Error as exc:
        raise ValueError("must be base64") from exc


def _check_salt(value: str) -> str:
    if not 16 <= _decoded_length(value) <= 64:
        raise ValueError("salt must be 16 to 64 bytes")
    return value


class Pbkdf2Kdf(BaseModel):
    """Vaults made before Argon2id; still accepted so they keep opening and saving."""

    name: Literal["PBKDF2-SHA256"]
    iterations: int = Field(ge=MIN_ITERATIONS, le=MAX_ITERATIONS)
    salt: str = Field(max_length=100)

    _salt = field_validator("salt")(_check_salt)


class Argon2idKdf(BaseModel):
    """The same bounds the client enforces (apps/web/src/lib/vault.ts)."""

    name: Literal["Argon2id"]
    memory_kib: int = Field(ge=19_456, le=1_048_576)
    passes: int = Field(ge=2, le=10)
    parallelism: Literal[1]
    salt: str = Field(max_length=100)

    _salt = field_validator("salt")(_check_salt)


Kdf = Annotated[Pbkdf2Kdf | Argon2idKdf, Field(discriminator="name")]


class RecoveryIn(BaseModel):
    """The vault key wrapped under a recovery kit. The server can't open it."""

    model_config = {"extra": "forbid"}
    wrapped_key: str = Field(max_length=200)
    kit_id: str = Field(max_length=20)
    created_at: datetime

    @field_validator("wrapped_key")
    @classmethod
    def wrapped_key_size(cls, value: str) -> str:
        if _decoded_length(value) != 60:
            raise ValueError("recovery.wrapped_key has the wrong size")
        return value

    @field_validator("kit_id")
    @classmethod
    def kit_id_size(cls, value: str) -> str:
        if _decoded_length(value) != 8:
            raise ValueError("recovery.kit_id has the wrong size")
        return value


def _recovery_json(recovery: "RecoveryIn | None") -> dict[str, Any] | None:
    if recovery is None:
        return None
    return {
        "wrapped_key": recovery.wrapped_key,
        "kit_id": recovery.kit_id,
        "created_at": recovery.created_at.isoformat(),
    }


class VaultIn(BaseModel):
    kdf: Kdf
    # Left out: the stored kit stays as it is (ordinary saves, older clients).
    # null: the kit is removed (new master password, or the person removed it).
    recovery: RecoveryIn | None = None
    wrapped_key: str = Field(max_length=200)
    data: str = Field(max_length=MAX_DATA_CHARS)
    # The version this save is based on; null when creating the vault.
    expected_version: int | None = None

    @field_validator("wrapped_key")
    @classmethod
    def wrapped_key_size(cls, value: str) -> str:
        # 12-byte IV + 32-byte key + 16-byte tag
        if _decoded_length(value) != 60:
            raise ValueError("wrapped_key has the wrong size")
        return value

    @field_validator("data")
    @classmethod
    def data_size(cls, value: str) -> str:
        if _decoded_length(value) < 12 + 16:
            raise ValueError("data is too short to be ciphertext")
        return value


class VaultOut(BaseModel):
    kdf: dict[str, Any]
    recovery: dict[str, Any] | None = None
    wrapped_key: str
    data: str
    version: int
    updated_at: Any
    # Whether this server accepts moving the vault from PBKDF2 to Argon2id now.
    kdf_migration: bool


class VaultSaved(BaseModel):
    version: int
    updated_at: Any


class VaultDelete(BaseModel):
    password: Annotated[str, Field(min_length=1, max_length=1024)]


@router.get("", response_model=VaultOut)
def get_vault(db: Db, user: SessionUser) -> VaultOut:
    rate_limit.enforce(READ_LIMIT, f"user:{user.id}")
    vault = db.get(Vault, user.id)
    if vault is None:
        raise ApiError(404, "vault_not_found", "You have not created a password vault yet.")
    return VaultOut(
        kdf=vault.kdf,
        wrapped_key=vault.wrapped_key,
        data=vault.data,
        version=vault.version,
        updated_at=vault.updated_at,
        kdf_migration=get_settings().vault_kdf_migration_enabled,
        recovery=vault.recovery,
    )


@router.put("", response_model=VaultSaved)
def save_vault(body: VaultIn, request: Request, db: Db, user: SessionUser) -> VaultSaved:
    rate_limit.enforce(WRITE_LIMIT, f"user:{user.id}")
    # Lock the row so two tabs saving at once cannot both pass the version check.
    vault = db.get(Vault, user.id, with_for_update=True)
    if vault is None:
        if body.expected_version is not None:
            raise ApiError(409, "vault_conflict", "This vault was deleted on another device.")
        vault = Vault(
            user_id=user.id,
            kdf=body.kdf.model_dump(),
            wrapped_key=body.wrapped_key,
            data=body.data,
            version=1,
            recovery=_recovery_json(body.recovery),
        )
        db.add(vault)
        record_event(db, request, user, "vault_created")
    else:
        if body.expected_version != vault.version:
            raise ApiError(
                409,
                "vault_conflict",
                "Your vault was changed on another device. Reload it, then make your change again.",
                details={"version": vault.version},
            )
        # A vault that has moved to Argon2id is never saved back under PBKDF2: a
        # stale or tampered client can't quietly weaken it.
        if vault.kdf.get("name") == "Argon2id" and body.kdf.name != "Argon2id":
            raise ApiError(
                422,
                "vault_kdf_downgrade",
                "This vault is protected with Argon2id and can't be saved with a weaker setting. "
                "Update the app or extension.",
            )
        if (
            vault.kdf.get("name") == "PBKDF2-SHA256"
            and body.kdf.name == "Argon2id"
            and not get_settings().vault_kdf_migration_enabled
        ):
            raise ApiError(
                422,
                "vault_migration_disabled",
                "Moving vaults to Argon2id is turned off on this server for now. "
                "Your vault is unchanged.",
            )
        if body.kdf.model_dump() != vault.kdf or body.wrapped_key != vault.wrapped_key:
            record_event(db, request, user, "vault_master_password_changed")
        vault.kdf = body.kdf.model_dump()
        vault.wrapped_key = body.wrapped_key
        vault.data = body.data
        if "recovery" in body.model_fields_set:
            if (body.recovery is None) != (vault.recovery is None) or (
                body.recovery is not None and _recovery_json(body.recovery) != vault.recovery
            ):
                record_event(
                    db,
                    request,
                    user,
                    "vault_recovery_kit_removed"
                    if body.recovery is None
                    else "vault_recovery_kit_created",
                )
            vault.recovery = _recovery_json(body.recovery)
        vault.version += 1
        vault.updated_at = utcnow()
    try:
        db.commit()
    except IntegrityError as exc:
        # Two devices created the first vault at the same moment: FOR UPDATE has
        # no row to lock yet, so the loser lands here instead of a 500.
        db.rollback()
        raise ApiError(
            409, "vault_conflict", "Your vault was just created on another device. Reload it."
        ) from exc
    return VaultSaved(version=vault.version, updated_at=vault.updated_at)


@router.post("/delete", status_code=204)
def delete_vault(body: VaultDelete, request: Request, db: Db, user: SessionUser) -> None:
    """Deleting needs the account password: a stolen session alone cannot wipe the vault."""
    rate_limit.enforce(DELETE_LIMIT, f"user:{user.id}")
    if not verify_password(body.password, user.password_hash):
        raise ApiError(403, "wrong_password", "That password is not correct.")
    vault = db.get(Vault, user.id)
    if vault is not None:
        db.delete(vault)
        record_event(db, request, user, "vault_deleted")
    db.commit()
