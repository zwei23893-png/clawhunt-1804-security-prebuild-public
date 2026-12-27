import os
import secrets
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.environ.get("APP_DATA_DIR", str(REPO_ROOT / "data")))
KMS_KEY_FILE = os.environ.get("KMS_KEY_FILE", str(DATA_DIR / "kms_keys.json"))
DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{DATA_DIR / 'vault_dev.db'}")

JWT_EXP_MINUTES = int(os.environ.get("JWT_EXP_MINUTES", "480"))
JWT_SECRET_FILE = Path(os.environ.get("JWT_SECRET_FILE", str(DATA_DIR / "jwt_secret")))
CREDENTIALS_FILE = Path(os.environ.get("DEV_CREDENTIALS_FILE", str(DATA_DIR / "dev_credentials.json")))

ALERT_THRESHOLD = int(os.environ.get("ALERT_THRESHOLD", "5"))
ALERT_WINDOW_SECONDS = int(os.environ.get("ALERT_WINDOW_SECONDS", "60"))

RETENTION_NON_HIRED_DAYS = int(os.environ.get("RETENTION_NON_HIRED_DAYS", "90"))
RETENTION_RAW_MESSAGE_DAYS = int(os.environ.get("RETENTION_RAW_MESSAGE_DAYS", "30"))
MINOR_RETENTION_HOURS = int(os.environ.get("MINOR_RETENTION_HOURS", "24"))
RIGHTS_DUE_DAYS = int(os.environ.get("RIGHTS_DUE_DAYS", "15"))
APPROVAL_TTL_MINUTES = int(os.environ.get("APPROVAL_TTL_MINUTES", "15"))
RETENTION_SCHEDULER_INTERVAL_SECONDS = int(os.environ.get("RETENTION_SCHEDULER_INTERVAL_SECONDS", "1800"))

SEED_DEMO = os.environ.get("SEED_DEMO", "1") != "0"


def get_jwt_secret() -> str:
    """JWT secret from env, else a random secret persisted outside the repo (data volume)."""
    env_secret = os.environ.get("JWT_SECRET")
    if env_secret:
        return env_secret
    if JWT_SECRET_FILE.exists():
        value = JWT_SECRET_FILE.read_text(encoding="utf-8").strip()
        if value:
            return value
    JWT_SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_urlsafe(48)
    JWT_SECRET_FILE.write_text(value, encoding="utf-8")
    return value
