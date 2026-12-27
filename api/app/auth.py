import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import JWT_EXP_MINUTES, get_jwt_secret
from .db import get_db
from .models import User

PBKDF2_ROUNDS = 120_000
bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, rounds, salt_hex, dk_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds))
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "role": user.role,
        "city": user.city,
        "stations": user.stations,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=JWT_EXP_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm="HS256")


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, get_jwt_secret(), algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail={"code": "token_expired", "message": "access token expired"})
    except Exception:
        raise HTTPException(status_code=401, detail={"code": "invalid_token", "message": "invalid access token"})


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise HTTPException(status_code=401, detail={"code": "unauthorized", "message": "missing bearer token"})
    payload = decode_token(credentials.credentials)
    username = payload.get("sub")
    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=401, detail={"code": "unauthorized", "message": "unknown user"})
    return user


def get_optional_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    """Returns (user_or_none, error_code_or_reason). Never raises, so callers can audit denials."""
    if credentials is None or not credentials.credentials:
        return None, "missing_auth"
    try:
        payload = jwt.decode(credentials.credentials, get_jwt_secret(), algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return None, "token_expired"
    except Exception:
        return None, "invalid_token"
    user = db.execute(select(User).where(User.username == payload.get("sub"))).scalar_one_or_none()
    if user is None:
        return None, "unknown_user"
    return user, None


def require_roles(*roles):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=403,
                detail={"code": "forbidden_role", "message": f"role '{user.role}' is not allowed for this action"},
            )
        return user

    return dependency


def user_stations(user: User):
    return user.stations


def can_access_data(user: User, city: str | None, station_id: str | None) -> bool:
    """City / station data scope for candidate data (admin all; operations city;
    recruiter city+station; station_manager station; auditor none)."""
    if user.role == "admin":
        return True
    if user.role == "operations":
        return bool(city) and user.city == city
    if user.role == "recruiter":
        if not city or user.city != city:
            return False
        return bool(station_id) and (station_id in user.stations)
    if user.role == "station_manager":
        if not station_id or station_id not in user.stations:
            return False
        return (not city) or user.city == city
    return False


def can_detokenize(user: User, city: str | None, station_id: str | None) -> bool:
    if user.role == "auditor":
        return False
    return can_access_data(user, city, station_id)
