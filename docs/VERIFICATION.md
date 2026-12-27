# Verification record — Task 5/5 prebuild

> Environment: Windows 11, Docker Engine 29.10.2 / Docker Compose v5.8.1, `postgres:16-alpine`,
> `python:3.12-slim` (Python 3.12.16), date 2026-12-27 (Asia/Shanghai).
> Full captured output: `docs/VERIFICATION_OUTPUT.txt`.

## 1. Clean start

```powershell
# from the repository root
docker compose down -v
docker compose up -d --build
```

Observed exit 0; `docker compose ps`: api `Up` on `0.0.0.0:1804->8000/tcp`, db `Up ... (healthy)`.
Health: `curl.exe -s http://127.0.0.1:1804/api/v1/health` → HTTP 200
`{"status":"ok","service":"clawhunt-1804-security-prebuild"}`.

Runtime files generated in `/data` at first start (not committed): `dev_credentials.json` (random
synthetic dev passwords) and `kms_keys.json` (local KMS simulator keys); `jwt_secret` is created on
first token issue. No credentials/secrets exist in the repository.

## 2. Smoke demo (inside api container, generated credentials, approval flow)

Command: `docker compose exec -T api python tools/smoke_demo.py http://127.0.0.1:8000` → exit 0

```
PASS health 200
PASS login admin role= admin
PASS login rec_cd city= 成都市
PASS tokenize masked= 138****5678 key_id= k1
PASS detokenize requires second-person approval
PASS second-person approval granted id= 1
PASS detokenize with permission+reason+approval
PASS detokenize rejected without reason: reason_required
PASS admin candidate list count= 3
PASS audit chain verify ok entries= 10
PASS rotate active_key_id= k2
PASS old token decrypts after key rotation
RESULT: PASS (smoke demo)
```

## 3. Standalone audit verification CLI

Command: `docker compose exec -T api python tools/verify_audit.py` → exit 0
`{"ok": true, "entries": 15, "first_invalid_id": null, "reason": null}` (entry count varies with smoke calls).

## 4. One-command test suite (against PostgreSQL 16)

```powershell
docker compose exec -T api python tests/run_all.py
```

Observed exit code **0** on a clean `docker compose down -v` / `up -d --build` cycle (2026-12-27; full
transcript in `docs/VERIFICATION_OUTPUT.txt`). Original masking evaluation:

```
samples: 328
phone      recall=1.0000 (94/94)
id_card    recall=1.0000 (55/55)
bank_card  recall=1.0000 (56/56)
name       recall=1.0000 (115/115)
address    recall=1.0000 (72/72)
false_discovery_rate: 0.0 false_positive_sample_rate: 0.0 (0/56 negative samples) unlabeled_detections: 0
RESULT: PASS
```

Adversarial masking evaluation:

```
172 samples, 161 labeled entities, 161 detections
phone      recall=1.0000 (57/57)
id_card    recall=1.0000 (10/10)
bank_card  recall=1.0000 (10/10)
address    recall=1.0000 (45/45)
name       recall=1.0000 (39/39)
FDR (unlabeled / detected) = 0.0000 (0/161)
Negative samples with detections = 0.0000 (0/58)
Samples with mismatched entities = 0
RESULT: PASS
```

Unit/contract/security/approval tests:

```
Ran 56 tests in 8.125s
OK

RESULT: PASS (masking evaluation targets + all unit tests green)
```

Test inventory (56 tests):

- `test_01_vault.py` (4): tokenize/detokenize/masking with approval, direct DB no plaintext, key rotation, error bodies.
- `test_02_auth_audit.py` (9): login/JWT errors, permission/reason denials audited, audit chain tamper detection, tail-deletion detection reporting the deleted id, audit never stores free-text reason plaintext, anomaly alert, audit access control.
- `test_03_rbac.py` (6): recruiter, station manager, operations, admin, auditor scopes; response leakage; out-of-scope write.
- `test_04_masking.py` (3): labeled set targets (recall + FDR + negative sample rate), mask/restore roundtrip, edge-case formats.
- `test_05_retention.py` (11): withdrawal immediate delete, cleanup, minor + unknown birth fail-closed, hired→rejected reset, rights deadline/detail encryption/scope after deletion, recruiter station requirement + station-manager minimal tokenize, consent-withdrawn guard, orphan/stale token cleanup, correction/copy.
- `test_06_security.py` (5): SQL injection probes, alg=none/tampered JWT, anonymous detokenize audited, no plaintext in all tables (raw/rights/approval encrypted), OpenAPI paths.
- `test_07_approvals.py` (4): second-person approval for detokenize (self-approval denied, single-use replay denied, mismatch/expired/rejected/role checks), copy approval + scope-filtered approval list, approver restrictions, **5-thread concurrent replay test (exactly one 200, four 403)**.
- `test_08_masking_adversarial.py` (14): original 328-sample and 172-sample adversarial metrics (exact spans/placeholders/roundtrip), split-position phones and rich-text numbers, spaced addresses and name cues, adjacent fields/overlaps, reserved literal placeholders, duplicate-entity counting, gate rejection of unlabeled/missing entities, required negatives; no FastAPI dependency.

## 5. OpenAPI

Command: `curl.exe -s http://127.0.0.1:1804/openapi.json -o docs/openapi.json`
Static snapshot: **21 paths / 31 schemas** (`docs/openapi.json`).

## 6. Dependency scan (OSV)

Command: `docker compose exec -T api python tools/dep_scan.py` → exit 0

```
packages=24 vulnerabilities=0 failures=0
```

Report: `docs/DEPENDENCY_SCAN.md` / `docs/DEPENDENCY_SCAN.json` (24 installed Python distributions;
packaging tooling `pip/setuptools/wheel` excluded and documented; 0 OSV findings; 0 query failures).
Transitive versions are pinned in `api/requirements.lock.txt` and the Docker image installs from it.
Scope note: OSV covers the Python package inventory only; base-image/system package scanning is a
final-delivery item. License exception (transitive PSF-2.0 `typing_extensions`) is documented in
`LICENSE_EXCEPTIONS.md`.

Remediation history: an earlier draft pinned older versions (cryptography 44.0.0, PyJWT 2.10.1,
pg8000 1.31.2, …) which OSV flagged (72 advisories). Dependencies were upgraded to the current
pinned versions in `api/requirements.lock.txt`, `httpx/certifi` were removed (tests use stdlib HTTP),
the image was rebuilt, and after the round-2 masking hardening merge all 56 tests were re-run green
against PostgreSQL 16 (clean Compose run, `docs/VERIFICATION_OUTPUT.txt`).

## 7. Reproduce from a clean checkout

```powershell
docker compose down -v
docker compose up -d --build
# wait for health 200
docker compose exec -T api python tools/smoke_demo.py http://127.0.0.1:8000
docker compose exec -T api python tools/verify_audit.py
docker compose exec -T api python tests/run_all.py
docker compose exec -T api python tools/dep_scan.py
```
