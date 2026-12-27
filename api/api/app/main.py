import asyncio
import hashlib
import json
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import List, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from .audit import append_audit, ensure_audit_head, maybe_alert_rate, verify_audit_chain
from .auth import (
    can_access_data, can_detokenize, create_access_token, get_current_user,
    get_optional_user, hash_password, require_roles, verify_password,
)
from .config import (
    ALERT_THRESHOLD, ALERT_WINDOW_SECONDS, APPROVAL_TTL_MINUTES, CREDENTIALS_FILE,
    RETENTION_NON_HIRED_DAYS, RETENTION_SCHEDULER_INTERVAL_SECONDS, RIGHTS_DUE_DAYS, SEED_DEMO,
)
from .crypto import decrypt_value, encrypt_value, get_kms
from .db import SessionLocal, get_db, init_models
from .masking import mask_text
from .models import (
    ApprovalRequest, AuditLog, Candidate, Consent, DeletionRecord, RawMessage, RightsRequest, User,
    iso, parse_dt, utcnow,
)
from .retention import (
    calculate_is_minor, delete_candidate_data, run_cleanup, withdraw_consent,
)
from .vault_service import (
    active_key_id, detokenize_row, get_token, mask_value, tokenize_value,
)

TOKEN_TYPES = ("name", "phone", "address", "id_card", "bank_card")
REQUEST_TYPES = ("view", "correct", "delete", "copy")
REQUEST_STATUSES = ("received", "processing", "completed", "rejected")

DEMO_USERS = [
    ("admin", "admin", "成都市", ["st-001", "st-002"], "系统管理员"),
    ("admin2", "admin", "成都市", ["st-001", "st-002"], "第二审批管理员"),
    ("ops_cd", "operations", "成都市", ["st-001", "st-002"], "成都运营"),
    ("ops_cq", "operations", "重庆市", ["st-101"], "重庆运营"),
    ("rec_cd", "recruiter", "成都市", ["st-001"], "成都招聘专员"),
    ("mgr_cd", "station_manager", "成都市", ["st-001"], "高新站站长"),
    ("mgr_cq", "station_manager", "重庆市", ["st-101"], "解放碑站站长"),
    ("auditor", "auditor", None, [], "审计员"),
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_models()
    db = next(get_db())
    try:
        seed_users(db)
        ensure_audit_head(db)
        if SEED_DEMO:
            seed_demo(db)
    finally:
        db.close()
    scheduler_task = None
    if RETENTION_SCHEDULER_INTERVAL_SECONDS > 0:
        async def _retention_scheduler():
            while True:
                await asyncio.sleep(RETENTION_SCHEDULER_INTERVAL_SECONDS)
                sdb = SessionLocal()
                try:
                    run_cleanup(sdb, utcnow(), actor="system", role="system")
                except Exception:
                    pass
                finally:
                    sdb.close()

        scheduler_task = asyncio.create_task(_retention_scheduler())
    yield
    if scheduler_task is not None:
        scheduler_task.cancel()
        try:
            await scheduler_task
        except BaseException:
            pass


app = FastAPI(
    title="ClawHunt #1804 Data Security & Compliance Module (prebuild)",
    version="0.1.0",
    description="Task 5/5 prebuild: personal-information vault, masking SDK, RBAC + city/station scoping, "
                "hash-chained audit log, retention/consent/rights, security self-test evidence.",
    lifespan=lifespan,
)


class ErrorResponse(BaseModel):
    code: str
    message: str


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    detail = exc.detail
    if isinstance(detail, dict) and "code" in detail:
        body = {"code": str(detail.get("code")), "message": str(detail.get("message", ""))}
    else:
        body = {"code": f"http_{exc.status_code}", "message": str(detail)}
    return JSONResponse(status_code=exc.status_code, content=body)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    first = exc.errors()[0] if exc.errors() else {}
    loc = ".".join(str(x) for x in first.get("loc", []))
    msg = first.get("msg", "validation error")
    return JSONResponse(status_code=422, content={"code": "validation_error", "message": f"{loc}: {msg}"})


def _write_dev_credentials(accounts: list):
    CREDENTIALS_FILE.parent.mkdir(parents=True, exist_ok=True)
    CREDENTIALS_FILE.write_text(
        json.dumps(
            {
                "note": "dev-only synthetic accounts; random passwords generated at first start; never commit this file",
                "created_at": iso(utcnow()) + "Z",
                "accounts": accounts,
            },
            ensure_ascii=False, indent=1,
        ) + "\n",
        encoding="utf-8",
    )


def seed_users(db: Session):
    """Seed synthetic dev users with RANDOM passwords (no credentials are hardcoded in this repo).

    Generated credentials are written to APP_DATA_DIR/dev_credentials.json (volume, gitignored).
    """
    exists = db.execute(select(User).limit(1)).scalar_one_or_none() is not None
    if exists and CREDENTIALS_FILE.exists():
        return
    accounts = []
    for username, role, city, stations, display in DEMO_USERS:
        password = secrets.token_urlsafe(12)
        user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
        if user is None:
            user = User(
                username=username, password_hash=hash_password(password), role=role,
                city=city, stations_csv=",".join(stations), display_name=display,
            )
            db.add(user)
        else:
            user.password_hash = hash_password(password)
        accounts.append({"username": username, "password": password, "role": role,
                         "city": city, "stations": stations})
    db.commit()
    _write_dev_credentials(accounts)


def create_candidate_internal(db: Session, candidate_id: str, name: str, phone: str, area: str,
                              city: str, station_id: str | None, birth_ym: str | None = None,
                              job_type: str | None = None, status: str = "new",
                              consent_version: str | None = None, consent_at: str | None = None,
                              source_channel: str | None = None) -> Candidate:
    name_tok = tokenize_value(db, "name", name, city, station_id, candidate_id)
    phone_tok = tokenize_value(db, "phone", phone, city, station_id, candidate_id)
    area_tok = tokenize_value(db, "address", area, city, station_id, candidate_id) if area else None
    now = utcnow()
    cand = Candidate(
        candidate_id=candidate_id,
        name_token=name_tok.token,
        phone_token=phone_tok.token,
        area_token=area_tok.token if area_tok else None,
        birth_ym=birth_ym,
        job_type=job_type,
        status=status,
        city=city,
        station_id=station_id,
        is_minor=calculate_is_minor(birth_ym, now),
        consent_version=consent_version,
        consent_at=consent_at,
        retention_until=now + timedelta(days=RETENTION_NON_HIRED_DAYS) if status != "hired" else None,
        created_at=now,
        updated_at=now,
    )
    db.add(cand)
    if consent_version:
        consent = db.execute(select(Consent).where(Consent.candidate_id == candidate_id)).scalar_one_or_none()
        if consent is None:
            db.add(Consent(
                candidate_id=candidate_id, consent_version=consent_version,
                consent_at=consent_at or iso(now) + "Z", source_channel=source_channel or "",
            ))
    db.commit()
    db.refresh(cand)
    return cand


def seed_demo(db: Session):
    if db.execute(select(Candidate).limit(1)).scalar_one_or_none() is not None:
        return
    create_candidate_internal(
        db, "cd-001", "张三", "13800001001", "成都市高新区天府三街218号",
        "成都市", "st-001", "1998-06", "fulltime", "complete", "v1", source_channel="poster",
    )
    create_candidate_internal(
        db, "cd-002", "李四", "13800001002", "成都市锦江区春熙路88号",
        "成都市", "st-002", "1995-03", "parttime", "new", "v1", source_channel="wechat",
    )
    create_candidate_internal(
        db, "cq-001", "王五", "13800001003", "重庆市渝中区解放碑步行街1号",
        "重庆市", "st-101", "1990-11", "fulltime", "booked", "v1", source_channel="offline",
    )
    append_audit(db, "system", "system", "seed.demo", resource="system", outcome="success",
                 detail={"candidates": 3, "users": len(DEMO_USERS)})


# ----------------------------------------------------------------------------
# Schemas
# ----------------------------------------------------------------------------
class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    username: str
    role: str
    city: Optional[str] = None
    stations: List[str]


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class TokenizeBody(BaseModel):
    type: Literal["name", "phone", "address", "id_card", "bank_card"]
    value: str = Field(min_length=1, max_length=512)
    city: Optional[str] = None
    station_id: Optional[str] = None
    candidate_id: Optional[str] = None


class TokenizeResponse(BaseModel):
    token: str
    type: str
    masked: str
    key_id: str


class DetokenizeBody(BaseModel):
    token: str = Field(min_length=1, max_length=128)
    reason: str = ""
    approval_id: Optional[int] = None


class DetokenizeResponse(BaseModel):
    token: str
    value: str
    audit: bool = True


class RotateResponse(BaseModel):
    active_key_id: str
    rotated_at: str


class ConsentBody(BaseModel):
    candidate_id: str = Field(min_length=1, max_length=64)
    consent_version: str = Field(min_length=1, max_length=32)
    consent_at: Optional[str] = None
    source_channel: str = ""


class ConsentResponse(BaseModel):
    candidate_id: str
    consent_version: str
    consent_at: str
    source_channel: str
    withdrawn_at: Optional[str] = None


class WithdrawBody(BaseModel):
    candidate_id: str = Field(min_length=1, max_length=64)


class WithdrawResponse(BaseModel):
    candidate_id: str
    deleted: bool
    tokens_deleted: int
    raw_messages_deleted: int
    candidate_deleted: bool
    deletion_record_ids: List[int]
    consent_withdrawn_at: Optional[str] = None


class CandidateCreateBody(BaseModel):
    candidate_id: Optional[str] = None
    name: str = Field(min_length=1, max_length=64)
    phone: str = Field(min_length=1, max_length=64)
    area: Optional[str] = Field(default=None, max_length=256)
    birth_ym: Optional[str] = Field(default=None, max_length=16)
    job_type: Optional[str] = Field(default=None, max_length=16)
    status: str = "new"
    city: str = Field(min_length=1, max_length=64)
    station_id: Optional[str] = None
    consent_version: Optional[str] = None
    consent_at: Optional[str] = None
    source_channel: Optional[str] = None


class CandidateOut(BaseModel):
    candidate_id: str
    name_token: Optional[str] = None
    phone_token: Optional[str] = None
    area_token: Optional[str] = None
    birth_ym: Optional[str] = None
    job_type: Optional[str] = None
    status: str
    city: str
    station_id: Optional[str] = None
    is_minor: bool
    consent_version: Optional[str] = None
    consent_at: Optional[str] = None
    retention_until: Optional[str] = None
    created_at: str
    updated_at: str
    anonymized_at: Optional[str] = None


class CandidateUpdateBody(BaseModel):
    name: Optional[str] = Field(default=None, max_length=64)
    phone: Optional[str] = Field(default=None, max_length=64)
    area: Optional[str] = Field(default=None, max_length=256)
    birth_ym: Optional[str] = Field(default=None, max_length=16)
    job_type: Optional[str] = Field(default=None, max_length=16)
    status: Optional[str] = Field(default=None, max_length=16)


class CandidateCopyOut(BaseModel):
    candidate_id: str
    name_masked: Optional[str] = None
    phone_masked: Optional[str] = None
    area_masked: Optional[str] = None
    birth_ym: Optional[str] = None
    job_type: Optional[str] = None
    status: str
    city: str
    station_id: Optional[str] = None
    consent_version: Optional[str] = None
    consent_at: Optional[str] = None
    watermark: str
    requested_at: str


class RawMessageBody(BaseModel):
    candidate_id: str = Field(min_length=1, max_length=64)
    text: str = Field(min_length=1, max_length=4000)


class RawMessageResponse(BaseModel):
    id: int
    candidate_id: str
    text_masked: str
    created_at: str


class RightsRequestCreate(BaseModel):
    candidate_id: str = Field(min_length=1, max_length=64)
    request_type: Literal["view", "correct", "delete", "copy"]
    detail: str = ""


class RightsRequestUpdate(BaseModel):
    status: Literal["received", "processing", "completed", "rejected"]


class RightsRequestOut(BaseModel):
    id: int
    candidate_id: str
    request_type: str
    status: str
    detail: str
    created_at: str
    due_at: str
    completed_at: Optional[str] = None
    overdue: bool


class ApprovalCreateBody(BaseModel):
    action: Literal["detokenize", "copy"]
    target: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=500)


class ApprovalDecisionBody(BaseModel):
    approve: bool
    comment: str = ""


class ApprovalOut(BaseModel):
    id: int
    action: str
    target: str
    target_city: Optional[str] = None
    target_station_id: Optional[str] = None
    requester: str
    requester_role: str
    reason: str
    status: str
    created_at: str
    expires_at: Optional[str] = None
    decided_by: Optional[str] = None
    decided_at: Optional[str] = None
    used_at: Optional[str] = None


class AuditEntryOut(BaseModel):
    id: int
    prev_id: int
    ts: str
    actor: str
    role: str
    action: str
    resource: str
    outcome: str
    detail: dict
    prev_hash: str
    entry_hash: str


class AuditVerifyResponse(BaseModel):
    ok: bool
    entries: int
    first_invalid_id: Optional[int] = None
    reason: Optional[str] = None


class DeletionRecordOut(BaseModel):
    id: int
    candidate_id: Optional[str] = None
    reason: str
    source_table: str
    row_id: str
    fields_deleted: str
    deleted_at: str
    detail: dict


class RetentionRunBody(BaseModel):
    now: Optional[str] = None


class RetentionRunResponse(BaseModel):
    now: str
    minor_24h_deleted: int
    retention_expired_deleted: int
    raw_messages_deleted: int
    tokens_deleted: int = 0
    deletion_record_ids: List[int]


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def _user_out(user: User) -> UserOut:
    return UserOut(username=user.username, role=user.role, city=user.city, stations=user.stations)


def _candidate_out(cand: Candidate) -> CandidateOut:
    return CandidateOut(
        candidate_id=cand.candidate_id, name_token=cand.name_token, phone_token=cand.phone_token,
        area_token=cand.area_token, birth_ym=cand.birth_ym, job_type=cand.job_type,
        status=cand.status, city=cand.city, station_id=cand.station_id, is_minor=cand.is_minor,
        consent_version=cand.consent_version, consent_at=cand.consent_at,
        retention_until=iso(cand.retention_until) + "Z" if cand.retention_until else None,
        created_at=iso(cand.created_at) + "Z", updated_at=iso(cand.updated_at) + "Z",
        anonymized_at=iso(cand.anonymized_at) + "Z" if cand.anonymized_at else None,
    )


def _rights_out(req: RightsRequest) -> RightsRequestOut:
    overdue = req.due_at < utcnow() and req.status not in ("completed", "rejected")
    # The free-text detail stays encrypted at rest; responses never echo heuristically-masked text.
    detail_masked = f"[encrypted detail, length={req.detail_length}]"
    return RightsRequestOut(
        id=req.id, candidate_id=req.candidate_id, request_type=req.request_type,
        status=req.status, detail=detail_masked, created_at=iso(req.created_at) + "Z",
        due_at=iso(req.due_at) + "Z",
        completed_at=iso(req.completed_at) + "Z" if req.completed_at else None,
        overdue=overdue,
    )


def encrypt_text(kind: str, text: str):
    token = uuid.uuid4().hex
    key_id, nonce_b64, ct_b64 = encrypt_value(kind, text, f"{kind}|{token}")
    return token, key_id, nonce_b64, ct_b64, len(text)


def decrypt_text(kind: str, token: str, key_id: str, nonce_b64: str, ct_b64: str) -> str:
    return decrypt_value(key_id, nonce_b64, ct_b64, f"{kind}|{token}")


def _approval_out(ap: ApprovalRequest) -> ApprovalOut:
    try:
        reason = decrypt_text("approval_reason", ap.reason_token, ap.reason_key_id, ap.reason_nonce_b64, ap.reason_ct_b64)
    except Exception:
        reason = "***"
    return ApprovalOut(
        id=ap.id, action=ap.action, target=ap.target, target_city=ap.target_city,
        target_station_id=ap.target_station_id, requester=ap.requester,
        requester_role=ap.requester_role, reason=reason, status=ap.status,
        created_at=iso(ap.created_at) + "Z",
        expires_at=iso(ap.expires_at) + "Z" if ap.expires_at else None,
        decided_by=ap.decided_by,
        decided_at=iso(ap.decided_at) + "Z" if ap.decided_at else None,
        used_at=iso(ap.used_at) + "Z" if ap.used_at else None,
    )


def _get_approval_or_error(db: Session, user: User, approval_id: Optional[int], action: str, target: str):
    """Validate and consume a second-person approved request. Returns (approval, error_code)."""
    if approval_id is None:
        return None, "approval_required"
    ap = db.execute(
        select(ApprovalRequest).where(ApprovalRequest.id == approval_id).with_for_update()
    ).scalar_one_or_none()
    if ap is None:
        return None, "approval_not_found"
    if ap.action != action or ap.target != target:
        return None, "approval_target_mismatch"
    if ap.requester != user.username:
        return None, "approval_requester_mismatch"
    if ap.used_at is not None:
        return None, "approval_already_used"
    if ap.status != "approved":
        return None, "approval_not_approved"
    now = utcnow()
    if ap.expires_at is None or ap.expires_at < now:
        return None, "approval_expired"
    ap.status = "used"
    ap.used_at = now
    db.commit()
    return ap, None


def _audit_out(entry: AuditLog) -> AuditEntryOut:
    try:
        detail = json.loads(entry.detail)
    except Exception:
        detail = {}
    return AuditEntryOut(
        id=entry.id, prev_id=entry.prev_id, ts=entry.ts, actor=entry.actor, role=entry.role, action=entry.action,
        resource=entry.resource, outcome=entry.outcome, detail=detail,
        prev_hash=entry.prev_hash, entry_hash=entry.entry_hash,
    )


def _deletion_out(rec: DeletionRecord) -> DeletionRecordOut:
    try:
        detail = json.loads(rec.detail)
    except Exception:
        detail = {}
    return DeletionRecordOut(
        id=rec.id, candidate_id=rec.candidate_id, reason=rec.reason, source_table=rec.source_table,
        row_id=rec.row_id, fields_deleted=rec.fields_deleted, deleted_at=rec.deleted_at, detail=detail,
    )


def _get_candidate_or_404(db: Session, candidate_id: str) -> Candidate:
    cand = db.execute(select(Candidate).where(Candidate.candidate_id == candidate_id)).scalar_one_or_none()
    if cand is None:
        raise HTTPException(status_code=404, detail={"code": "candidate_not_found", "message": "candidate not found"})
    return cand


def _require_data_roles(user: User):
    if user.role not in ("admin", "operations", "recruiter", "station_manager"):
        raise HTTPException(status_code=403, detail={"code": "forbidden_role", "message": f"role '{user.role}' is not allowed"})
    return user


# ----------------------------------------------------------------------------
# Endpoints
# ----------------------------------------------------------------------------
@app.get("/api/v1/health")
def health():
    return {"status": "ok", "service": "clawhunt-1804-security-prebuild"}


@app.post("/api/v1/auth/login", response_model=LoginResponse)
def login(body: LoginBody, db: Session = Depends(get_db)):
    user = db.execute(select(User).where(User.username == body.username)).scalar_one_or_none()
    if user is None or not verify_password(body.password, user.password_hash):
        append_audit(db, body.username[:64], "anonymous", "auth.login", resource="auth", outcome="denied",
                     detail={"denial": "invalid_credentials"})
        raise HTTPException(status_code=401, detail={"code": "invalid_credentials", "message": "invalid username or password"})
    append_audit(db, user.username, user.role, "auth.login", resource="auth", outcome="success",
                 detail={"role": user.role, "city": user.city})
    return LoginResponse(access_token=create_access_token(user), user=_user_out(user))


@app.get("/api/v1/auth/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return _user_out(user)


@app.post("/api/v1/vault/tokenize", response_model=TokenizeResponse)
def vault_tokenize(body: TokenizeBody, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role == "auditor":
        append_audit(db, user.username, user.role, "vault.tokenize", resource="vault_token:new",
                     outcome="denied", detail={"denial": "forbidden_role"})
        raise HTTPException(status_code=403, detail={"code": "forbidden_role", "message": "auditor cannot tokenize"})
    city = body.city if body.city is not None else user.city
    station_id = body.station_id
    if station_id is None and user.role in ("recruiter", "station_manager") and len(user.stations) == 1:
        station_id = user.stations[0]
    if not can_access_data(user, city, station_id):
        append_audit(db, user.username, user.role, "vault.tokenize", resource="vault_token:new",
                     outcome="denied", detail={"denial": "scope_denied", "city": city, "station_id": station_id})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "city/station is outside your data scope"})
    if body.candidate_id:
        cand = db.execute(select(Candidate).where(Candidate.candidate_id == body.candidate_id)).scalar_one_or_none()
        if cand is None:
            append_audit(db, user.username, user.role, "vault.tokenize", resource="vault_token:new",
                         outcome="denied", detail={"denial": "candidate_not_found"})
            raise HTTPException(status_code=404, detail={"code": "candidate_not_found", "message": "candidate not found"})
        if not can_access_data(user, cand.city, cand.station_id):
            append_audit(db, user.username, user.role, "vault.tokenize", resource="vault_token:new",
                         outcome="denied", detail={"denial": "scope_denied", "candidate_city": cand.city,
                                                   "candidate_station_id": cand.station_id})
            raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
        city, station_id = cand.city, cand.station_id
    row = tokenize_value(db, body.type, body.value, city, station_id, body.candidate_id)
    masked = mask_value(body.type, body.value)
    append_audit(db, user.username, user.role, "vault.tokenize", resource=f"vault_token:{row.token}",
                 outcome="success", detail={"type": body.type, "masked": masked, "city": city, "station_id": station_id, "candidate_id": body.candidate_id})
    return TokenizeResponse(token=row.token, type=body.type, masked=masked, key_id=row.key_id)


@app.post("/api/v1/vault/detokenize", response_model=DetokenizeResponse)
def vault_detokenize(body: DetokenizeBody, db: Session = Depends(get_db),
                     auth_state=Depends(get_optional_user)):
    user, auth_error = auth_state
    reason = (body.reason or "").strip()[:200]
    resource = f"vault_token:{body.token[:40]}"
    if user is None:
        append_audit(db, "anonymous", "anonymous", "vault.detokenize", resource=resource,
                     outcome="denied", detail={"denial": auth_error or "missing_auth", "reason_present": bool(reason)})
        raise HTTPException(status_code=401, detail={"code": auth_error or "unauthorized", "message": "authentication required"})
    if user.role not in ("admin", "operations", "recruiter", "station_manager"):
        append_audit(db, user.username, user.role, "vault.detokenize", resource="vault_token:redacted",
                     outcome="denied", detail={"denial": "no_permission", "role": user.role})
        raise HTTPException(status_code=403, detail={"code": "detokenize_forbidden", "message": "no permission for detokenize"})
    if not reason:
        append_audit(db, user.username, user.role, "vault.detokenize", resource="vault_token:redacted",
                     outcome="denied", detail={"denial": "reason_required"})
        raise HTTPException(status_code=400, detail={"code": "reason_required", "message": "a non-empty reason is required for detokenize"})
    row = get_token(db, body.token)
    if row is None:
        append_audit(db, user.username, user.role, "vault.detokenize", resource=resource,
                     outcome="denied", detail={"denial": "token_not_found"})
        raise HTTPException(status_code=404, detail={"code": "token_not_found", "message": "vault token not found"})
    if not can_detokenize(user, row.city, row.station_id):
        append_audit(db, user.username, user.role, "vault.detokenize", resource=resource,
                     outcome="denied", detail={"denial": "no_permission", "type": row.kind,
                                               "city": row.city, "station_id": row.station_id})
        raise HTTPException(status_code=403, detail={"code": "detokenize_forbidden", "message": "no permission or data scope for this token"})
    if row.revoked_at is not None:
        append_audit(db, user.username, user.role, "vault.detokenize", resource=resource,
                     outcome="denied", detail={"denial": "token_revoked"})
        raise HTTPException(status_code=410, detail={"code": "token_revoked", "message": "vault token was revoked"})
    approval, approval_err = _get_approval_or_error(db, user, body.approval_id, "detokenize", body.token)
    if approval_err:
        append_audit(db, user.username, user.role, "vault.detokenize", resource=resource,
                     outcome="denied", detail={"denial": approval_err})
        raise HTTPException(status_code=403, detail={"code": approval_err, "message": "second-person approval required or invalid"})
    try:
        value = detokenize_row(row)
    except KeyError:
        append_audit(db, user.username, user.role, "vault.detokenize", resource=resource,
                     outcome="denied", detail={"denial": "token_revoked"})
        raise HTTPException(status_code=410, detail={"code": "token_revoked", "message": "vault token was revoked"})
    # Never store free-text reasons in clear: keep only a SHA-256 digest and length in the audit trail.
    reason_sha256 = hashlib.sha256(reason.encode("utf-8")).hexdigest()
    append_audit(db, user.username, user.role, "vault.detokenize", resource=resource, outcome="success",
                 detail={"type": row.kind, "reason_sha256": reason_sha256, "reason_length": len(reason),
                         "city": row.city, "station_id": row.station_id, "approval_id": approval.id})
    maybe_alert_rate(db, user.username, "vault.detokenize", ALERT_THRESHOLD, ALERT_WINDOW_SECONDS)
    return DetokenizeResponse(token=row.token, value=value)


@app.post("/api/v1/vault/rotate", response_model=RotateResponse)
def vault_rotate(user: User = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    new_key = get_kms().rotate()
    now = iso(utcnow()) + "Z"
    append_audit(db, user.username, user.role, "vault.rotate", resource="kms", outcome="success",
                 detail={"active_key_id": new_key})
    return RotateResponse(active_key_id=new_key, rotated_at=now)


@app.post("/api/v1/consent", response_model=ConsentResponse)
def record_consent(body: ConsentBody, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    cand = db.execute(select(Candidate).where(Candidate.candidate_id == body.candidate_id)).scalar_one_or_none()
    if cand is None:
        existing = db.execute(select(Consent).where(Consent.candidate_id == body.candidate_id)).scalar_one_or_none()
        if existing is not None and existing.withdrawn_at is not None:
            append_audit(db, user.username, user.role, "consent.record", resource=f"candidate:{body.candidate_id}",
                         outcome="denied", detail={"denial": "consent_withdrawn"})
            raise HTTPException(status_code=409, detail={"code": "consent_withdrawn", "message": "consent was withdrawn; cannot overwrite"})
        append_audit(db, user.username, user.role, "consent.record", resource=f"candidate:{body.candidate_id}",
                     outcome="denied", detail={"denial": "candidate_not_found"})
        raise HTTPException(status_code=404, detail={"code": "candidate_not_found", "message": "candidate not found"})
    if not can_access_data(user, cand.city, cand.station_id):
        append_audit(db, user.username, user.role, "consent.record", resource=f"candidate:{body.candidate_id}",
                     outcome="denied", detail={"denial": "scope_denied"})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
    consent = db.execute(select(Consent).where(Consent.candidate_id == body.candidate_id)).scalar_one_or_none()
    if consent is not None and consent.withdrawn_at is not None:
        append_audit(db, user.username, user.role, "consent.record", resource=f"candidate:{body.candidate_id}",
                     outcome="denied", detail={"denial": "consent_withdrawn"})
        raise HTTPException(status_code=409, detail={"code": "consent_withdrawn", "message": "consent was withdrawn; cannot overwrite"})
    consent_at = body.consent_at or iso(utcnow()) + "Z"
    if consent is None:
        consent = Consent(candidate_id=body.candidate_id, consent_version=body.consent_version,
                          consent_at=consent_at, source_channel=body.source_channel)
        db.add(consent)
    else:
        consent.consent_version = body.consent_version
        consent.consent_at = consent_at
        consent.source_channel = body.source_channel
    db.commit()
    db.refresh(consent)
    append_audit(db, user.username, user.role, "consent.record", resource=f"candidate:{body.candidate_id}",
                 outcome="success", detail={"consent_version": body.consent_version, "source_channel": body.source_channel})
    return ConsentResponse(candidate_id=consent.candidate_id, consent_version=consent.consent_version,
                           consent_at=consent.consent_at, source_channel=consent.source_channel,
                           withdrawn_at=consent.withdrawn_at)


@app.post("/api/v1/consent/withdraw", response_model=WithdrawResponse)
def consent_withdraw(body: WithdrawBody, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    cand = _get_candidate_or_404(db, body.candidate_id)
    if not can_access_data(user, cand.city, cand.station_id):
        append_audit(db, user.username, user.role, "consent.withdraw", resource=f"candidate:{body.candidate_id}",
                     outcome="denied", detail={"denial": "scope_denied"})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
    result = withdraw_consent(db, body.candidate_id, actor=user.username, role=user.role)
    return WithdrawResponse(
        candidate_id=body.candidate_id, deleted=True, tokens_deleted=result["tokens_deleted"],
        raw_messages_deleted=result["raw_messages_deleted"], candidate_deleted=result["candidate_deleted"],
        deletion_record_ids=result["deletion_record_ids"], consent_withdrawn_at=result.get("consent_withdrawn_at"),
    )


@app.post("/api/v1/candidates", response_model=CandidateOut)
def create_candidate(body: CandidateCreateBody, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    if not can_access_data(user, body.city, body.station_id):
        append_audit(db, user.username, user.role, "candidate.create", resource="candidate:new",
                     outcome="denied", detail={"denial": "scope_denied", "city": body.city, "station_id": body.station_id})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "city/station is outside your data scope"})
    cid = body.candidate_id or ("cand-" + uuid.uuid4().hex[:12])
    existing_cand = db.execute(select(Candidate).where(Candidate.candidate_id == cid)).scalars().first()
    existing_consent = db.execute(select(Consent).where(Consent.candidate_id == cid)).scalars().first()
    existing_deletion = db.execute(select(DeletionRecord).where(DeletionRecord.candidate_id == cid)).scalars().first()
    if existing_cand is not None:
        raise HTTPException(status_code=409, detail={"code": "candidate_exists", "message": "candidate_id already exists"})
    if existing_consent is not None or existing_deletion is not None:
        append_audit(db, user.username, user.role, "candidate.create", resource=f"candidate:{cid}",
                     outcome="denied", detail={"denial": "candidate_id_reused"})
        raise HTTPException(status_code=409, detail={"code": "candidate_id_reused", "message": "candidate_id belonged to a withdrawn/deleted candidate and cannot be reused"})
    cand = create_candidate_internal(
        db, cid, body.name, body.phone, body.area or "", body.city, body.station_id, body.birth_ym,
        body.job_type, body.status, body.consent_version, body.consent_at, body.source_channel,
    )
    append_audit(db, user.username, user.role, "candidate.create", resource=f"candidate:{cid}", outcome="success",
                 detail={"city": cand.city, "station_id": cand.station_id, "is_minor": cand.is_minor})
    return _candidate_out(cand)


@app.get("/api/v1/candidates", response_model=List[CandidateOut])
def list_candidates(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    rows = db.execute(select(Candidate).order_by(Candidate.created_at.asc())).scalars().all()
    visible = [c for c in rows if can_access_data(user, c.city, c.station_id)]
    append_audit(db, user.username, user.role, "candidate.list", resource="candidates", outcome="success",
                 detail={"count": len(visible), "scope_city": user.city, "scope_stations": user.stations})
    return [_candidate_out(c) for c in visible]


@app.get("/api/v1/candidates/{candidate_id}", response_model=CandidateOut)
def get_candidate(candidate_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    cand = _get_candidate_or_404(db, candidate_id)
    if not can_access_data(user, cand.city, cand.station_id):
        append_audit(db, user.username, user.role, "candidate.read", resource=f"candidate:{candidate_id}",
                     outcome="denied", detail={"denial": "scope_denied", "city": cand.city, "station_id": cand.station_id})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
    append_audit(db, user.username, user.role, "candidate.read", resource=f"candidate:{candidate_id}",
                 outcome="success", detail={"city": cand.city, "station_id": cand.station_id})
    return _candidate_out(cand)


@app.patch("/api/v1/candidates/{candidate_id}", response_model=CandidateOut)
def update_candidate(candidate_id: str, body: CandidateUpdateBody,
                     user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Correct candidate information; tokenized fields are re-tokenized and old tokens revoked."""
    _require_data_roles(user)
    cand = _get_candidate_or_404(db, candidate_id)
    if not can_access_data(user, cand.city, cand.station_id):
        append_audit(db, user.username, user.role, "candidate.correct", resource=f"candidate:{candidate_id}",
                     outcome="denied", detail={"denial": "scope_denied"})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
    changed = []
    old_status = cand.status
    field_map = {"name": ("name_token", "name"), "phone": ("phone_token", "phone"), "area": ("area_token", "address")}
    for field, (attr, kind) in field_map.items():
        value = getattr(body, field)
        if value is None:
            continue
        old_token = getattr(cand, attr)
        if old_token:
            old_row = get_token(db, old_token)
            if old_row is not None and old_row.revoked_at is None:
                old_row.revoked_at = utcnow()
                db.commit()
        new_row = tokenize_value(db, kind, value, cand.city, cand.station_id, cand.candidate_id)
        setattr(cand, attr, new_row.token)
        changed.append(field)
    if body.birth_ym is not None:
        cand.birth_ym = body.birth_ym
        cand.is_minor = calculate_is_minor(body.birth_ym)
        changed.append("birth_ym")
    if body.job_type is not None:
        cand.job_type = body.job_type
        changed.append("job_type")
    if body.status is not None:
        cand.status = body.status
        changed.append("status")
        if body.status == "hired":
            cand.retention_until = None
        elif old_status == "hired" or cand.retention_until is None:
            cand.retention_until = utcnow() + timedelta(days=RETENTION_NON_HIRED_DAYS)
    cand.updated_at = utcnow()
    db.commit()
    db.refresh(cand)
    append_audit(db, user.username, user.role, "candidate.correct", resource=f"candidate:{candidate_id}",
                 outcome="success", detail={"fields": sorted(changed)})
    return _candidate_out(cand)


@app.get("/api/v1/candidates/{candidate_id}/copy", response_model=CandidateCopyOut)
def copy_candidate(candidate_id: str, reason: str = Query(default=""),
                   approval_id: Optional[int] = Query(default=None),
                   user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Masked personal-information copy (watermarked, reason required, audited)."""
    _require_data_roles(user)
    cand = _get_candidate_or_404(db, candidate_id)
    if not can_access_data(user, cand.city, cand.station_id):
        append_audit(db, user.username, user.role, "candidate.copy", resource=f"candidate:{candidate_id}",
                     outcome="denied", detail={"denial": "scope_denied"})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
    clean_reason = (reason or "").strip()[:200]
    if not clean_reason:
        append_audit(db, user.username, user.role, "candidate.copy", resource=f"candidate:{candidate_id}",
                     outcome="denied", detail={"denial": "reason_required"})
        raise HTTPException(status_code=400, detail={"code": "reason_required", "message": "a non-empty reason is required for a personal-information copy"})
    approval, approval_err = _get_approval_or_error(db, user, approval_id, "copy", candidate_id)
    if approval_err:
        append_audit(db, user.username, user.role, "candidate.copy", resource=f"candidate:{candidate_id}",
                     outcome="denied", detail={"denial": approval_err})
        raise HTTPException(status_code=403, detail={"code": approval_err, "message": "second-person approval required or invalid"})

    def masked_of(token, kind):
        if not token:
            return None
        row = get_token(db, token)
        if row is None or row.revoked_at is not None:
            return None
        return mask_value(kind, detokenize_row(row))

    now_iso = iso(utcnow()) + "Z"
    payload = CandidateCopyOut(
        candidate_id=cand.candidate_id,
        name_masked=masked_of(cand.name_token, "name"),
        phone_masked=masked_of(cand.phone_token, "phone"),
        area_masked=masked_of(cand.area_token, "address"),
        birth_ym=cand.birth_ym, job_type=cand.job_type, status=cand.status,
        city=cand.city, station_id=cand.station_id,
        consent_version=cand.consent_version, consent_at=cand.consent_at,
        watermark=f"仅限合规使用 · {cand.candidate_id} · {now_iso}",
        requested_at=now_iso,
    )
    append_audit(db, user.username, user.role, "candidate.copy", resource=f"candidate:{candidate_id}",
                 outcome="success",
                 detail={"reason_sha256": hashlib.sha256(clean_reason.encode("utf-8")).hexdigest(),
                         "reason_length": len(clean_reason), "approval_id": approval.id})
    return payload


@app.post("/api/v1/raw-messages", response_model=RawMessageResponse)
def add_raw_message(body: RawMessageBody, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    cand = _get_candidate_or_404(db, body.candidate_id)
    if not can_access_data(user, cand.city, cand.station_id):
        append_audit(db, user.username, user.role, "raw_message.create", resource=f"candidate:{body.candidate_id}",
                     outcome="denied", detail={"denial": "scope_denied"})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
    masked = mask_text(body.text)["masked"]
    row_token = uuid.uuid4().hex
    key_id, nonce_b64, ct_b64 = encrypt_value("raw_message", body.text, f"raw_message|{row_token}")
    msg = RawMessage(candidate_id=body.candidate_id, row_token=row_token, key_id=key_id,
                     nonce_b64=nonce_b64, ct_b64=ct_b64, created_at=utcnow())
    db.add(msg)
    db.commit()
    db.refresh(msg)
    append_audit(db, user.username, user.role, "raw_message.create", resource=f"raw_message:{msg.id}",
                 outcome="success", detail={"candidate_id": body.candidate_id})
    return RawMessageResponse(id=msg.id, candidate_id=msg.candidate_id, text_masked=masked, created_at=iso(msg.created_at) + "Z")


@app.post("/api/v1/rights/requests", response_model=RightsRequestOut)
def create_rights_request(body: RightsRequestCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    cand = _get_candidate_or_404(db, body.candidate_id)
    if not can_access_data(user, cand.city, cand.station_id):
        append_audit(db, user.username, user.role, "rights.request.create", resource=f"candidate:{body.candidate_id}",
                     outcome="denied", detail={"denial": "scope_denied"})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
    now = utcnow()
    detail_token, detail_key_id, detail_nonce, detail_ct, detail_len = encrypt_text("rights_detail", body.detail or "")
    req = RightsRequest(
        candidate_id=body.candidate_id, city=cand.city, station_id=cand.station_id,
        request_type=body.request_type, status="received",
        detail_token=detail_token, detail_key_id=detail_key_id, detail_nonce_b64=detail_nonce,
        detail_ct_b64=detail_ct, detail_length=detail_len, created_at=now,
        due_at=now + timedelta(days=RIGHTS_DUE_DAYS),
    )
    db.add(req)
    db.commit()
    db.refresh(req)
    append_audit(db, user.username, user.role, "rights.request.create", resource=f"rights_request:{req.id}",
                 outcome="success", detail={"candidate_id": body.candidate_id, "type": body.request_type})
    return _rights_out(req)


@app.get("/api/v1/rights/requests", response_model=List[RightsRequestOut])
def list_rights_requests(candidate_id: Optional[str] = None, status: Optional[str] = None,
                         user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    query = select(RightsRequest).order_by(RightsRequest.id.asc())
    if candidate_id:
        query = query.where(RightsRequest.candidate_id == candidate_id)
    if status:
        query = query.where(RightsRequest.status == status)
    reqs = db.execute(query).scalars().all()
    visible = []
    for req in reqs:
        if not can_access_data(user, req.city, req.station_id):
            continue
        visible.append(_rights_out(req))
    append_audit(db, user.username, user.role, "rights.request.list", resource="rights_requests",
                 outcome="success", detail={"count": len(visible)})
    return visible


@app.patch("/api/v1/rights/requests/{request_id}", response_model=RightsRequestOut)
def update_rights_request(request_id: int, body: RightsRequestUpdate,
                          user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    req = db.execute(select(RightsRequest).where(RightsRequest.id == request_id)).scalar_one_or_none()
    if req is None:
        raise HTTPException(status_code=404, detail={"code": "rights_request_not_found", "message": "rights request not found"})
    if not can_access_data(user, req.city, req.station_id):
        append_audit(db, user.username, user.role, "rights.request.update", resource=f"rights_request:{request_id}",
                     outcome="denied", detail={"denial": "scope_denied"})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
    req.status = body.status
    if body.status in ("completed", "rejected"):
        req.completed_at = utcnow()
    else:
        req.completed_at = None
    db.commit()
    db.refresh(req)
    append_audit(db, user.username, user.role, "rights.request.update", resource=f"rights_request:{request_id}",
                 outcome="success", detail={"status": body.status})
    return _rights_out(req)


@app.post("/api/v1/approvals", response_model=ApprovalOut)
def create_approval(body: ApprovalCreateBody, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_data_roles(user)
    reason = body.reason.strip()
    if not reason:
        raise HTTPException(status_code=400, detail={"code": "reason_required", "message": "a non-empty reason is required"})
    if body.action == "detokenize":
        row = get_token(db, body.target)
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "token_not_found", "message": "vault token not found"})
        if not can_detokenize(user, row.city, row.station_id):
            append_audit(db, user.username, user.role, "approval.request", resource="approval:new",
                         outcome="denied", detail={"denial": "no_permission", "action": body.action})
            raise HTTPException(status_code=403, detail={"code": "detokenize_forbidden", "message": "no permission or data scope for this token"})
        target_city, target_station = row.city, row.station_id
    else:
        cand = _get_candidate_or_404(db, body.target)
        if not can_access_data(user, cand.city, cand.station_id):
            append_audit(db, user.username, user.role, "approval.request", resource="approval:new",
                         outcome="denied", detail={"denial": "scope_denied", "action": body.action})
            raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "candidate is outside your data scope"})
        target_city, target_station = cand.city, cand.station_id
    r_token, r_key_id, r_nonce, r_ct, r_len = encrypt_text("approval_reason", reason)
    ap = ApprovalRequest(
        action=body.action, target=body.target, target_city=target_city,
        target_station_id=target_station, requester=user.username, requester_role=user.role,
        reason_token=r_token, reason_key_id=r_key_id, reason_nonce_b64=r_nonce,
        reason_ct_b64=r_ct, reason_length=r_len, status="pending",
    )
    db.add(ap)
    db.commit()
    db.refresh(ap)
    append_audit(db, user.username, user.role, "approval.request", resource=f"approval:{ap.id}",
                 outcome="success", detail={"action": body.action, "target": body.target[:64]})
    return _approval_out(ap)


@app.post("/api/v1/approvals/{approval_id}/decision", response_model=ApprovalOut)
def decide_approval(approval_id: int, body: ApprovalDecisionBody,
                    user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role not in ("admin", "operations"):
        append_audit(db, user.username, user.role, "approval.decision", resource=f"approval:{approval_id}",
                     outcome="denied", detail={"denial": "forbidden_role"})
        raise HTTPException(status_code=403, detail={"code": "forbidden_role", "message": "only admin/operations may approve"})
    ap = db.execute(
        select(ApprovalRequest).where(ApprovalRequest.id == approval_id).with_for_update()
    ).scalar_one_or_none()
    if ap is None:
        raise HTTPException(status_code=404, detail={"code": "approval_not_found", "message": "approval request not found"})
    if ap.requester == user.username:
        append_audit(db, user.username, user.role, "approval.decision", resource=f"approval:{approval_id}",
                     outcome="denied", detail={"denial": "self_approval_forbidden"})
        raise HTTPException(status_code=403, detail={"code": "self_approval_forbidden", "message": "the requester cannot approve their own request"})
    if ap.status != "pending":
        raise HTTPException(status_code=409, detail={"code": "approval_not_pending", "message": "approval request is not pending"})
    if not can_access_data(user, ap.target_city, ap.target_station_id):
        append_audit(db, user.username, user.role, "approval.decision", resource=f"approval:{approval_id}",
                     outcome="denied", detail={"denial": "scope_denied"})
        raise HTTPException(status_code=403, detail={"code": "scope_denied", "message": "target is outside your data scope"})
    now = utcnow()
    ap.status = "approved" if body.approve else "rejected"
    ap.decided_by = user.username
    ap.decided_at = now
    ap.expires_at = now + timedelta(minutes=APPROVAL_TTL_MINUTES) if body.approve else None
    db.commit()
    db.refresh(ap)
    append_audit(db, user.username, user.role, "approval.decision", resource=f"approval:{ap.id}",
                 outcome="success", detail={"approve": body.approve, "action": ap.action})
    return _approval_out(ap)


@app.get("/api/v1/approvals", response_model=List[ApprovalOut])
def list_approvals(status: Optional[str] = None, limit: int = Query(default=100, ge=1, le=500),
                   offset: int = Query(default=0, ge=0), user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    _require_data_roles(user)
    query = select(ApprovalRequest).order_by(ApprovalRequest.id.desc())
    if status:
        query = query.where(ApprovalRequest.status == status)
    if user.role in ("admin", "operations"):
        if user.role == "operations":
            query = query.where(ApprovalRequest.target_city == user.city)
    else:
        query = query.where(ApprovalRequest.requester == user.username)
    rows = db.execute(query.offset(offset).limit(limit)).scalars().all()
    return [_approval_out(ap) for ap in rows]


@app.get("/api/v1/audit/entries", response_model=List[AuditEntryOut])
def audit_entries(limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
                  order: Literal["asc", "desc"] = Query(default="asc"),
                  user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail={"code": "forbidden_role", "message": "only admin/auditor may read audit log"})
    ordering = AuditLog.id.desc() if order == "desc" else AuditLog.id.asc()
    rows = db.execute(select(AuditLog).order_by(ordering).offset(offset).limit(limit)).scalars().all()
    return [_audit_out(e) for e in rows]


@app.get("/api/v1/audit/verify", response_model=AuditVerifyResponse)
def audit_verify(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail={"code": "forbidden_role", "message": "only admin/auditor may verify audit log"})
    return AuditVerifyResponse(**verify_audit_chain(db))


@app.get("/api/v1/audit/alerts", response_model=List[AuditEntryOut])
def audit_alerts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail={"code": "forbidden_role", "message": "only admin/auditor may read alerts"})
    rows = db.execute(select(AuditLog).where(AuditLog.action == "alert.anomaly").order_by(AuditLog.id.desc()).limit(100)).scalars().all()
    return [_audit_out(e) for e in rows]


@app.get("/api/v1/deletion-records", response_model=List[DeletionRecordOut])
def deletion_records(candidate_id: Optional[str] = None,
                     limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
                     order: Literal["asc", "desc"] = Query(default="asc"),
                     user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail={"code": "forbidden_role", "message": "only admin/auditor may read deletion records"})
    query = select(DeletionRecord).order_by(DeletionRecord.id.desc() if order == "desc" else DeletionRecord.id.asc())
    if candidate_id:
        query = query.where(DeletionRecord.candidate_id == candidate_id)
    rows = db.execute(query.offset(offset).limit(limit)).scalars().all()
    return [_deletion_out(r) for r in rows]


@app.post("/api/v1/retention/run", response_model=RetentionRunResponse)
def retention_run(body: RetentionRunBody, user: User = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    now = parse_dt(body.now) if body.now else utcnow()
    summary = run_cleanup(db, now, actor=user.username, role=user.role)
    return RetentionRunResponse(**summary)
