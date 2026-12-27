import json
import re
from datetime import timedelta

from sqlalchemy import select

from .audit import append_audit
from .auth import user_stations  # noqa: F401  (re-exported utility for callers)
from .config import (
    MINOR_RETENTION_HOURS, RETENTION_NON_HIRED_DAYS, RETENTION_RAW_MESSAGE_DAYS,
    RETENTION_SCHEDULER_INTERVAL_SECONDS,
)
from .models import (
    Candidate, Consent, DeletionRecord, RawMessage, VaultToken,
    iso, parse_dt, utcnow,
)


def calculate_is_minor(birth_ym: str | None, now=None) -> bool:
    """Fail-closed: missing/invalid birth_ym is treated as minor for stricter 24h retention."""
    if not birth_ym or not isinstance(birth_ym, str):
        return True
    text = birth_ym.strip()
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", text):
        return True
    year, month = int(text[:4]), int(text[5:7])
    if not (1900 <= year <= 2200 and 1 <= month <= 12):
        return True
    now = now or utcnow()
    age = now.year - year - (1 if now.month < month else 0)
    return age < 18


def _record(db, candidate_id, reason, source_table, row_id, fields_deleted, now, detail=None):
    rec = DeletionRecord(
        candidate_id=candidate_id, reason=reason, source_table=source_table,
        row_id=str(row_id), fields_deleted=fields_deleted,
        deleted_at=iso(now) + "Z", detail=json.dumps(detail or {}, ensure_ascii=False),
    )
    db.add(rec)
    return rec


def delete_candidate_data(db, candidate_id: str, reason: str, now=None,
                          actor: str = "system", role: str = "system", write_audit: bool = True) -> dict:
    """Delete a candidate, their encrypted tokens and raw conversations, writing deletion records."""
    now = now or utcnow()
    tokens = db.execute(select(VaultToken).where(VaultToken.candidate_id == candidate_id)).scalars().all()
    messages = db.execute(select(RawMessage).where(RawMessage.candidate_id == candidate_id)).scalars().all()
    candidate = db.execute(select(Candidate).where(Candidate.candidate_id == candidate_id)).scalar_one_or_none()
    records = []
    for token in tokens:
        records.append(_record(db, candidate_id, reason, "vault_tokens", token.token,
                               "kind,city,station_id,candidate_id,key_id,nonce_b64,ct_b64", now, {"kind": token.kind}))
        db.delete(token)
    for msg in messages:
        records.append(_record(db, candidate_id, reason, "raw_messages", msg.id,
                               "row_token,key_id,nonce_b64,ct_b64,created_at", now))
        db.delete(msg)
    if candidate is not None:
        records.append(_record(
            db, candidate_id, reason, "candidates", candidate_id,
            "name_token,phone_token,area_token,birth_ym,job_type,status,consent_version,consent_at",
            now, {"city": candidate.city, "station_id": candidate.station_id},
        ))
        db.delete(candidate)
    db.commit()
    result = {
        "candidate_id": candidate_id,
        "reason": reason,
        "tokens_deleted": len(tokens),
        "raw_messages_deleted": len(messages),
        "candidate_deleted": candidate is not None,
        "deletion_record_ids": [r.id for r in records],
    }
    if write_audit:
        append_audit(db, actor, role, "data.delete", resource=f"candidate:{candidate_id}", outcome="success",
                     detail={"reason": reason, "tokens": len(tokens), "messages": len(messages),
                             "candidate_deleted": candidate is not None})
    return result


def withdraw_consent(db, candidate_id: str, now=None, actor: str = "system", role: str = "system") -> dict:
    now = now or utcnow()
    consent = db.execute(select(Consent).where(Consent.candidate_id == candidate_id)).scalar_one_or_none()
    if consent is not None:
        consent.withdrawn_at = iso(now) + "Z"
        db.commit()
    result = delete_candidate_data(db, candidate_id, "consent_withdrawn", now, actor, role)
    if consent is not None:
        result["consent_withdrawn_at"] = consent.withdrawn_at
    else:
        result["consent_withdrawn_at"] = None
    return result


def run_cleanup(db, now=None, actor: str = "system", role: str = "system") -> dict:
    """Time-fast-forwardable retention cleanup.

    * minors: deleted within 24h of creation
    * non-hired candidates: deleted once retention_until <= now (default 90 days)
    * raw conversations: deleted after 30 days
    """
    now = now or utcnow()
    summary = {
        "now": iso(now) + "Z",
        "minor_24h_deleted": 0,
        "retention_expired_deleted": 0,
        "raw_messages_deleted": 0,
        "tokens_deleted": 0,
        "deletion_record_ids": [],
    }
    # 1) minors: delete once age >= (24h - scheduler interval) so deletion happens within 24h
    slack_seconds = min(max(RETENTION_SCHEDULER_INTERVAL_SECONDS, 0), MINOR_RETENTION_HOURS * 3600)
    minor_cutoff = now - timedelta(hours=MINOR_RETENTION_HOURS) + timedelta(seconds=slack_seconds)
    minors = db.execute(
        select(Candidate).where(Candidate.is_minor.is_(True), Candidate.created_at <= minor_cutoff)
    ).scalars().all()
    for cand in list(minors):
        res = delete_candidate_data(db, cand.candidate_id, "minor_24h", now, actor, role, write_audit=False)
        summary["minor_24h_deleted"] += 1
        summary["deletion_record_ids"].extend(res["deletion_record_ids"])

    # 2) expired non-hired candidates (retention_until <= now)
    expired = db.execute(
        select(Candidate).where(
            Candidate.status != "hired",
            Candidate.retention_until.is_not(None),
            Candidate.retention_until <= now,
        )
    ).scalars().all()
    for cand in list(expired):
        res = delete_candidate_data(db, cand.candidate_id, "retention_expired", now, actor, role, write_audit=False)
        summary["retention_expired_deleted"] += 1
        summary["deletion_record_ids"].extend(res["deletion_record_ids"])

    # 3) raw conversations older than 30 days
    msg_cutoff = now - timedelta(days=RETENTION_RAW_MESSAGE_DAYS)
    old_messages = db.execute(select(RawMessage).where(RawMessage.created_at <= msg_cutoff)).scalars().all()
    for msg in list(old_messages):
        rec = _record(db, msg.candidate_id, "retention_expired_raw_conversation", "raw_messages", msg.id,
                      "row_token,key_id,nonce_b64,ct_b64,created_at", now)
        db.flush()
        db.delete(msg)
        summary["raw_messages_deleted"] += 1
        summary["deletion_record_ids"].append(rec.id)

    # 4) orphan tokens (linked candidate no longer exists) and stale standalone/revoked tokens
    candidate_ids = set(db.execute(select(Candidate.candidate_id)).scalars().all())
    token_cutoff = now - timedelta(days=RETENTION_NON_HIRED_DAYS)
    all_tokens = db.execute(select(VaultToken)).scalars().all()
    for token in all_tokens:
        orphan = token.candidate_id is not None and token.candidate_id not in candidate_ids
        stale = (token.candidate_id is None or token.revoked_at is not None) and token.created_at <= token_cutoff
        if not (orphan or stale):
            continue
        reason = "orphan_token" if orphan else "retention_expired_token"
        rec = _record(db, token.candidate_id, reason, "vault_tokens", token.token,
                      "kind,city,station_id,candidate_id,key_id,nonce_b64,ct_b64", now, {"kind": token.kind})
        db.flush()
        db.delete(token)
        summary["tokens_deleted"] += 1
        summary["deletion_record_ids"].append(rec.id)
    db.commit()
    append_audit(db, actor, role, "retention.cleanup", resource="system", outcome="success", detail=summary)
    return summary
