import base64
import os

import pytest
from sqlalchemy.orm import Session

from app.models import Vault
from tests.conftest import PASSWORD
from tests.test_sharing_groups import API, account


def b64(size: int) -> str:
    return base64.b64encode(os.urandom(size)).decode()


def body(expected: int | None, **changes: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "kdf": {"name": "PBKDF2-SHA256", "iterations": 600_000, "salt": b64(16)},
        "wrapped_key": b64(60),
        "data": b64(500),
        "expected_version": expected,
    }
    payload.update(changes)
    return payload


def test_vault_round_trip_and_version_conflicts(db: Session) -> None:
    owner, _ = account(db, "vault1@example.com")
    assert owner.get(f"{API}/vault").json()["error"]["code"] == "vault_not_found"

    first = body(None)
    created = owner.put(f"{API}/vault", json=first)
    assert created.status_code == 200, created.text
    assert created.json()["version"] == 1
    stored = owner.get(f"{API}/vault").json()
    assert stored["data"] == first["data"] and stored["wrapped_key"] == first["wrapped_key"]

    # A second "create" from another tab must not overwrite the first vault.
    assert owner.put(f"{API}/vault", json=body(None)).json()["error"]["code"] == "vault_conflict"
    updated = owner.put(f"{API}/vault", json={**first, "data": b64(800), "expected_version": 1})
    assert updated.json()["version"] == 2
    stale = owner.put(f"{API}/vault", json={**first, "expected_version": 1})
    assert stale.status_code == 409 and stale.json()["error"]["details"]["version"] == 2

    # Other accounts never see it.
    other, _ = account(db, "vault2@example.com")
    assert other.get(f"{API}/vault").status_code == 404


def test_vault_rejects_weak_settings_and_non_ciphertext(db: Session) -> None:
    owner, _ = account(db, "vault3@example.com")
    weak = body(None, kdf={"name": "PBKDF2-SHA256", "iterations": 1000, "salt": b64(16)})
    assert owner.put(f"{API}/vault", json=weak).status_code == 422
    short_salt = body(None, kdf={"name": "PBKDF2-SHA256", "iterations": 600_000, "salt": b64(4)})
    assert owner.put(f"{API}/vault", json=short_salt).status_code == 422
    assert owner.put(f"{API}/vault", json=body(None, wrapped_key=b64(32))).status_code == 422
    assert owner.put(f"{API}/vault", json=body(None, data="not base64!")).status_code == 422
    assert owner.put(f"{API}/vault", json=body(None, data=b64(8))).status_code == 422
    unknown = body(None, kdf={"name": "MD5", "iterations": 600_000, "salt": b64(16)})
    assert owner.put(f"{API}/vault", json=unknown).status_code == 422


def test_vault_delete_needs_the_account_password(db: Session) -> None:
    owner, _ = account(db, "vault4@example.com")
    owner.put(f"{API}/vault", json=body(None))
    wrong = owner.post(f"{API}/vault/delete", json={"password": "guess"})
    assert wrong.status_code == 403
    assert owner.post(f"{API}/vault/delete", json={"password": PASSWORD}).status_code == 204
    assert owner.get(f"{API}/vault").status_code == 404
    assert db.query(Vault).count() == 0


def test_vault_needs_a_session(db: Session) -> None:
    owner, _ = account(db, "vault5@example.com")
    owner.headers.pop("x-csrf-token", None)
    owner.headers.pop("X-CSRF-Token", None)
    assert owner.put(f"{API}/vault", json=body(None)).status_code in (401, 403)


ARGON2ID = {"name": "Argon2id", "memory_kib": 65_536, "passes": 3, "parallelism": 1}


def test_argon2id_vaults_are_accepted_within_bounds(db: Session) -> None:
    owner, _ = account(db, "vault-argon@example.com")
    assert (
        owner.put(f"{API}/vault", json=body(None, kdf={**ARGON2ID, "salt": b64(16)})).status_code
        == 200
    )
    assert owner.get(f"{API}/vault").json()["kdf"]["name"] == "Argon2id"
    for weaker in (
        {**ARGON2ID, "memory_kib": 1024},
        {**ARGON2ID, "passes": 1},
        {**ARGON2ID, "parallelism": 4},
        {**ARGON2ID, "salt": b64(4)},
        {"name": "scrypt", "salt": b64(16)},
    ):
        response = owner.put(
            f"{API}/vault", json=body(1, kdf={**weaker, "salt": weaker.get("salt", b64(16))})
        )
        assert response.status_code == 422, weaker


def test_a_pbkdf2_vault_moves_to_argon2id_and_never_back(db: Session) -> None:
    owner, _ = account(db, "vault-move@example.com")
    legacy = body(None)
    assert owner.put(f"{API}/vault", json=legacy).status_code == 200
    # Old vaults keep saving as they are.
    assert owner.put(f"{API}/vault", json={**legacy, "expected_version": 1}).status_code == 200
    # The move: same contents, new wrapping under Argon2id.
    moved = {
        **legacy,
        "kdf": {**ARGON2ID, "salt": b64(16)},
        "wrapped_key": b64(60),
        "expected_version": 2,
    }
    assert owner.put(f"{API}/vault", json=moved).json()["version"] == 3
    # A stale or tampered client can't put PBKDF2 back.
    back = owner.put(f"{API}/vault", json={**legacy, "expected_version": 3})
    assert back.status_code == 422
    assert back.json()["error"]["code"] == "vault_kdf_downgrade"
    assert owner.get(f"{API}/vault").json()["kdf"]["name"] == "Argon2id"


def test_the_migration_kill_switch_stops_new_moves_only(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.config import get_settings

    owner, _ = account(db, "vault-switch@example.com")
    legacy = body(None)
    assert owner.put(f"{API}/vault", json=legacy).status_code == 200
    monkeypatch.setattr(get_settings(), "vault_kdf_migration_enabled", False)
    assert owner.get(f"{API}/vault").json()["kdf_migration"] is False
    moved = {
        **legacy,
        "kdf": {**ARGON2ID, "salt": b64(16)},
        "wrapped_key": b64(60),
        "expected_version": 1,
    }
    refused = owner.put(f"{API}/vault", json=moved)
    assert refused.status_code == 422
    assert refused.json()["error"]["code"] == "vault_migration_disabled"
    # Nothing changed, and ordinary saves still work.
    assert owner.get(f"{API}/vault").json()["kdf"]["name"] == "PBKDF2-SHA256"
    assert owner.put(f"{API}/vault", json={**legacy, "expected_version": 1}).status_code == 200
    # A brand-new vault is still created with Argon2id.
    other, _ = account(db, "vault-switch-new@example.com")
    fresh = {**legacy, "kdf": {**ARGON2ID, "salt": b64(16)}}
    assert other.put(f"{API}/vault", json=fresh).status_code == 200


def recovery(kit_bytes: int = 8) -> dict[str, str]:
    return {
        "wrapped_key": b64(60),
        "kit_id": b64(kit_bytes),
        "created_at": "2026-12-01T10:00:00+00:00",
    }


def test_recovery_kit_is_kept_unless_the_save_names_it(db: Session) -> None:
    owner, _ = account(db, "vault-kit@example.com")
    assert owner.put(f"{API}/vault", json=body(None)).status_code == 200
    assert owner.get(f"{API}/vault").json()["recovery"] is None
    kit = recovery()
    assert owner.put(f"{API}/vault", json={**body(1), "recovery": kit}).status_code == 200
    assert owner.get(f"{API}/vault").json()["recovery"]["kit_id"] == kit["kit_id"]
    # An ordinary save (an older client, the extension) leaves the kit alone.
    assert owner.put(f"{API}/vault", json=body(2)).status_code == 200
    assert owner.get(f"{API}/vault").json()["recovery"]["wrapped_key"] == kit["wrapped_key"]
    # An explicit null removes it (new master password, or removed by the person).
    assert owner.put(f"{API}/vault", json={**body(3), "recovery": None}).status_code == 200
    assert owner.get(f"{API}/vault").json()["recovery"] is None


def test_recovery_kit_shape_is_checked(db: Session) -> None:
    owner, _ = account(db, "vault-kit-bad@example.com")
    assert owner.put(f"{API}/vault", json=body(None)).status_code == 200
    for bad in (
        {**recovery(), "wrapped_key": b64(59)},
        recovery(kit_bytes=7),
        {**recovery(), "created_at": "yesterday"},
        {**recovery(), "plaintext_key": "oops"},
    ):
        assert owner.put(f"{API}/vault", json={**body(1), "recovery": bad}).status_code == 422, bad
    assert owner.get(f"{API}/vault").json()["recovery"] is None
