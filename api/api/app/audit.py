import hashlib
import json
from datetime import timedelta

from sqlalchemy import select

from .models import AuditHead, AuditLog, iso, utcnow

GENESIS = "0" * 64


def _canonical(entry_id, prev_id, ts, actor, role, action, resource, outcome, detail_json):
    return json.dumps(
        {
            "id": entry_id,
            "prev_id": prev_id,
            "action": action,
            "actor": actor,
            "detail": json.loads(detail_json),
            "outcome": outcome,
            "resource": resource,
            "role": role,
            "ts": ts,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _entry_hash(prev_hash: str, payload: str) -> str:
    return hashlib.sha256((prev_hash + "|" + payload).encode("utf-8")).hexdigest()


def ensure_audit_head(db):
    head = db.execute(select(AuditHead).where(AuditHead.id == 1)).scalar_one_or_none()
    if head is None:
        last = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).scalar_one_or_none()
        head = AuditHead(id=1, last_hash=last.entry_hash if last else GENESIS,
                         last_id=last.id if last else 0)
        db.add(head)
        db.commit()
    return head


def append_audit(db, actor: str, role: str, action: str, resource: str = "",
                 outcome: str = "success", detail: dict | None = None):
    """Append an audit entry atomically. The single audit_head row is locked (SELECT ... FOR UPDATE)
    so concurrent writers serialize instead of forking prev_hash; on SQLite writes are serialized by the DB."""
    detail_json = json.dumps(detail or {}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    head = db.execute(select(AuditHead).where(AuditHead.id == 1).with_for_update()).scalar_one_or_none()
    if head is None:
        head = AuditHead(id=1, last_hash=GENESIS, last_id=0)
        db.add(head)
        db.flush()
    prev = head.last_hash
    ts = iso(utcnow()) + "Z"
    entry = AuditLog(
        prev_id=head.last_id, ts=ts, actor=actor, role=role, action=action, resource=resource,
        outcome=outcome, detail=detail_json, prev_hash=prev, entry_hash="",
    )
    db.add(entry)
    db.flush()  # assign auto-increment id; id is bound into the canonical hash
    payload = _canonical(entry.id, entry.prev_id, ts, actor, role, action, resource, outcome, detail_json)
    new_hash = _entry_hash(prev, payload)
    entry.entry_hash = new_hash
    head.last_hash = new_hash
    head.last_id = entry.id
    db.commit()
    db.refresh(entry)
    return entry


def verify_audit_chain(db) -> dict:
    entries = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    prev = GENESIS
    prev_id = 0
    for entry in entries:
        # 1) check the row's own integrity first: canonical includes id, prev_id and prev_hash
        try:
            payload = _canonical(
                entry.id, entry.prev_id, entry.ts, entry.actor, entry.role, entry.action,
                entry.resource, entry.outcome, entry.detail,
            )
        except Exception:
            return {
                "ok": False,
                "entries": len(entries),
                "first_invalid_id": entry.id,
                "reason": "detail_not_json",
            }
        if _entry_hash(entry.prev_hash, payload) != entry.entry_hash:
            return {
                "ok": False,
                "entries": len(entries),
                "first_invalid_id": entry.id,
                "reason": "entry_hash_mismatch",
            }
        # 2) link check against the previous surviving row (no sequence-number assumption)
        if entry.prev_id != prev_id:
            missing = entry.prev_id if (prev_id < entry.prev_id < entry.id) else entry.id
            return {
                "ok": False,
                "entries": len(entries),
                "first_invalid_id": missing,
                "reason": "entry_missing",
            }
        if entry.prev_hash != prev:
            return {
                "ok": False,
                "entries": len(entries),
                "first_invalid_id": entry.id,
                "reason": "prev_hash_mismatch",
            }
        prev = entry.entry_hash
        prev_id = entry.id
    head = db.execute(select(AuditHead).where(AuditHead.id == 1)).scalar_one_or_none()
    expected_tail = head.last_hash if head is not None else GENESIS
    expected_last_id = head.last_id if head is not None else 0
    if expected_tail != prev or expected_last_id != prev_id:
        return {
            "ok": False,
            "entries": len(entries),
            "first_invalid_id": expected_last_id if expected_last_id > prev_id else (entries[-1].id if entries else 0),
            "reason": "audit_head_mismatch",
        }
    return {"ok": True, "entries": len(entries), "first_invalid_id": None, "reason": None}


def maybe_alert_rate(db, actor: str, action: str, threshold: int, window_seconds: int):
    """Alert (append-only audit entry) when one actor repeats a sensitive action in a short window."""
    cutoff = iso(utcnow() - timedelta(seconds=window_seconds)) + "Z"
    rows = db.execute(
        select(AuditLog)
        .where(AuditLog.actor == actor, AuditLog.action == action, AuditLog.outcome == "success")
        .order_by(AuditLog.id.desc())
        .limit(threshold + 1)
    ).scalars().all()
    recent = [r for r in rows if r.ts >= cutoff]
    if len(recent) >= threshold:
        return append_audit(
            db, actor="system", role="system", action="alert.anomaly", resource=f"{action}:{actor}",
            outcome="alert",
            detail={"trigger": action, "actor": actor, "window_seconds": window_seconds, "count": len(recent)},
        )
    return None
