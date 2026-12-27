import re
import uuid

from sqlalchemy import select

from .crypto import decrypt_value, encrypt_value, get_kms
from .models import VaultToken


def mask_value(kind: str, value: str) -> str:
    if kind == "phone":
        digits = re.sub(r"\D", "", value)
        if len(digits) >= 7:
            return digits[:3] + "****" + digits[-4:]
        return "***"
    if kind == "name":
        if not value:
            return "**"
        return value[0] + "**"
    if kind == "id_card":
        if len(value) >= 8:
            return value[:3] + "********" + value[-4:]
        return "***"
    if kind == "bank_card":
        digits = re.sub(r"\D", "", value)
        if len(digits) >= 8:
            return digits[:4] + " **** **** " + digits[-4:]
        return "***"
    if kind == "address":
        if len(value) >= 4:
            return value[:2] + "****"
        return "**"
    return "***"


def tokenize_value(db, kind: str, value: str, city: str | None = None,
                   station_id: str | None = None, candidate_id: str | None = None) -> VaultToken:
    token = "tok_" + uuid.uuid4().hex[:16]
    key_id, nonce_b64, ct_b64 = encrypt_value(kind, value, f"{kind}|{token}")
    row = VaultToken(
        token=token, kind=kind, city=city, station_id=station_id,
        candidate_id=candidate_id, key_id=key_id, nonce_b64=nonce_b64, ct_b64=ct_b64,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def detokenize_row(row: VaultToken) -> str:
    if row.revoked_at is not None:
        raise KeyError("token revoked")
    return decrypt_value(row.key_id, row.nonce_b64, row.ct_b64, f"{row.kind}|{row.token}")


def get_token(db, token: str):
    return db.execute(select(VaultToken).where(VaultToken.token == token)).scalar_one_or_none()


def active_key_id() -> str:
    return get_kms().active_key_id
