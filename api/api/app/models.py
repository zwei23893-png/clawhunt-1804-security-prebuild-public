from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def utcnow() -> datetime:
    """Naive UTC timestamp (compatible across SQLite and PostgreSQL)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="microseconds")


def parse_dt(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


class User(Base):
    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(32))
    city: Mapped[str] = mapped_column(String(64), nullable=True)
    stations_csv: Mapped[str] = mapped_column(Text, default="")
    display_name: Mapped[str] = mapped_column(String(64), default="")

    @property
    def stations(self):
        return [s for s in (self.stations_csv or "").split(",") if s]


class VaultToken(Base):
    __tablename__ = "vault_tokens"

    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))
    city: Mapped[str] = mapped_column(String(64), nullable=True)
    station_id: Mapped[str] = mapped_column(String(64), nullable=True)
    candidate_id: Mapped[str] = mapped_column(String(64), nullable=True, index=True)
    key_id: Mapped[str] = mapped_column(String(64))
    nonce_b64: Mapped[str] = mapped_column(String(64))
    ct_b64: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    revoked_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    prev_id: Mapped[int] = mapped_column(Integer, default=0)
    ts: Mapped[str] = mapped_column(String(40))
    actor: Mapped[str] = mapped_column(String(64))
    role: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str] = mapped_column(String(128), default="")
    outcome: Mapped[str] = mapped_column(String(16), default="success")
    detail: Mapped[str] = mapped_column(Text, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))


class AuditHead(Base):
    """Single-row lock/anchor for the audit hash chain (prevents concurrent forks; detects tail deletion)."""
    __tablename__ = "audit_head"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    last_hash: Mapped[str] = mapped_column(String(64))
    last_id: Mapped[int] = mapped_column(Integer, default=0)


class Consent(Base):
    __tablename__ = "consents"

    candidate_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    consent_version: Mapped[str] = mapped_column(String(32))
    consent_at: Mapped[str] = mapped_column(String(40))
    source_channel: Mapped[str] = mapped_column(String(64), default="")
    withdrawn_at: Mapped[str] = mapped_column(String(40), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Candidate(Base):
    __tablename__ = "candidates"

    candidate_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name_token: Mapped[str] = mapped_column(String(64), nullable=True)
    phone_token: Mapped[str] = mapped_column(String(64), nullable=True)
    area_token: Mapped[str] = mapped_column(String(64), nullable=True)
    birth_ym: Mapped[str] = mapped_column(String(16), nullable=True)
    job_type: Mapped[str] = mapped_column(String(16), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="new")
    city: Mapped[str] = mapped_column(String(64))
    station_id: Mapped[str] = mapped_column(String(64), nullable=True)
    is_minor: Mapped[bool] = mapped_column(Boolean, default=False)
    consent_version: Mapped[str] = mapped_column(String(32), nullable=True)
    consent_at: Mapped[str] = mapped_column(String(40), nullable=True)
    retention_until: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    anonymized_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)


class RawMessage(Base):
    __tablename__ = "raw_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[str] = mapped_column(String(64), index=True)
    row_token: Mapped[str] = mapped_column(String(64))
    key_id: Mapped[str] = mapped_column(String(64))
    nonce_b64: Mapped[str] = mapped_column(String(64))
    ct_b64: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RightsRequest(Base):
    __tablename__ = "rights_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[str] = mapped_column(String(64), index=True)
    city: Mapped[str] = mapped_column(String(64))
    station_id: Mapped[str] = mapped_column(String(64), nullable=True)
    request_type: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="received")
    detail_token: Mapped[str] = mapped_column(String(64))
    detail_key_id: Mapped[str] = mapped_column(String(64))
    detail_nonce_b64: Mapped[str] = mapped_column(String(64))
    detail_ct_b64: Mapped[str] = mapped_column(Text)
    detail_length: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    due_at: Mapped[datetime] = mapped_column(DateTime)
    completed_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)


class ApprovalRequest(Base):
    """Second-person approval for viewing full information (detokenize) or exporting a copy."""
    __tablename__ = "approval_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action: Mapped[str] = mapped_column(String(16))
    target: Mapped[str] = mapped_column(String(128))
    target_city: Mapped[str] = mapped_column(String(64), nullable=True)
    target_station_id: Mapped[str] = mapped_column(String(64), nullable=True)
    requester: Mapped[str] = mapped_column(String(64))
    requester_role: Mapped[str] = mapped_column(String(32))
    reason_token: Mapped[str] = mapped_column(String(64))
    reason_key_id: Mapped[str] = mapped_column(String(64))
    reason_nonce_b64: Mapped[str] = mapped_column(String(64))
    reason_ct_b64: Mapped[str] = mapped_column(Text)
    reason_length: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    decided_by: Mapped[str] = mapped_column(String(64), nullable=True)
    decided_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    used_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)


class DeletionRecord(Base):
    __tablename__ = "deletion_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    candidate_id: Mapped[str] = mapped_column(String(64), nullable=True, index=True)
    reason: Mapped[str] = mapped_column(String(64))
    source_table: Mapped[str] = mapped_column(String(64))
    row_id: Mapped[str] = mapped_column(String(128))
    fields_deleted: Mapped[str] = mapped_column(Text)
    deleted_at: Mapped[str] = mapped_column(String(40))
    detail: Mapped[str] = mapped_column(Text, default="{}")
