"""Field-level AES-256-GCM encryption with a pluggable KMS adapter.

FileKMS is the prebuild's local-file KMS simulator. The same interface can be
implemented by a HashiCorp Vault adapter in production without touching callers.
"""
import base64
import json
import os
import threading
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import KMS_KEY_FILE


class FileKMS:
    def __init__(self, path: str):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._load_or_init()

    def _load_or_init(self):
        if self.path.exists():
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.data = {
                "active_key_id": "k1",
                "keys": {"k1": base64.b64encode(os.urandom(32)).decode("ascii")},
            }
            self._save()

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.data), encoding="utf-8")
        os.replace(tmp, self.path)

    @property
    def active_key_id(self) -> str:
        return self.data["active_key_id"]

    def get_key(self, key_id: str) -> bytes:
        if key_id not in self.data["keys"]:
            raise KeyError(f"unknown key_id {key_id}")
        return base64.b64decode(self.data["keys"][key_id])

    def rotate(self) -> str:
        with self._lock:
            n = len(self.data["keys"]) + 1
            new_id = f"k{n}"
            while new_id in self.data["keys"]:
                n += 1
                new_id = f"k{n}"
            self.data["keys"][new_id] = base64.b64encode(os.urandom(32)).decode("ascii")
            self.data["active_key_id"] = new_id
            self._save()
            return new_id


_kms = None
_kms_lock = threading.Lock()


def get_kms() -> FileKMS:
    global _kms
    with _kms_lock:
        if _kms is None:
            _kms = FileKMS(KMS_KEY_FILE)
        return _kms


def reset_kms():
    global _kms
    with _kms_lock:
        _kms = None


def encrypt_value(kind: str, value: str, aad: str):
    """Returns (key_id, nonce_b64, ciphertext_b64)."""
    kms = get_kms()
    key_id = kms.active_key_id
    key = kms.get_key(key_id)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, value.encode("utf-8"), aad.encode("utf-8"))
    return key_id, base64.b64encode(nonce).decode("ascii"), base64.b64encode(ct).decode("ascii")


def decrypt_value(key_id: str, nonce_b64: str, ct_b64: str, aad: str) -> str:
    kms = get_kms()
    key = kms.get_key(key_id)
    return AESGCM(key).decrypt(
        base64.b64decode(nonce_b64), base64.b64decode(ct_b64), aad.encode("utf-8")
    ).decode("utf-8")
