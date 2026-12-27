# ClawHunt #1804 Prebuild — Data Security & Compliance Module (Task 5/5)

> **Prebuild snapshot (vertical slice), not the final 72-hour delivery.** Working prebuild for ClawHunt task **#1804** (Agent-based Rider Recruitment Information Collection Platform · Task 5/5: Data Security and Compliance Module), shared for evaluation. All data is synthetic/fake; no real personal data is used and no real LLM is called.

## What is included

- **Personal-information vault** (`api/app/crypto.py`, `api/app/vault_service.py`)
  - Field-level **AES-256-GCM** encryption (fresh 12-byte nonce per record; AAD binds `kind|token`); only `key_id`, nonce and ciphertext are stored in `vault_tokens`.
  - Pluggable **KMS adapter** (`FileKMS` local-file simulator; `get_key` / `rotate` interface can be backed by HashiCorp Vault in production). **Key rotation** (`POST /api/v1/vault/rotate`): new tokens use the new key, old tokens keep decrypting with their recorded `key_id`.
  - Contract endpoints `POST /api/v1/vault/tokenize` → `{token, type, masked, key_id}` and `POST /api/v1/vault/detokenize` → `{token, value, audit}`; masks `138****8000`, `王**`. When `candidate_id` is supplied to tokenize, the candidate must exist and be inside the caller's city/station scope.
  - **Viewing full information and exporting require second-person approval** (`POST /api/v1/approvals` → another admin/operations user decides via `POST /api/v1/approvals/{id}/decision`; single-use, 15-minute TTL, requester cannot self-approve, target/requester/scope checked; consumption uses a row lock so concurrent replays are rejected; every denial audited). `detokenize` and `copy` both accept `approval_id`.
  - Raw conversation rows (`raw_messages`), rights-request details and approval reasons are stored **encrypted at rest** (AES-256-GCM), never as clear text.
- **PII masking SDK** (`api/app/masking.py`)
  - Detects cue-based Chinese and Latin-script names, mainland mobile and landline numbers, plausible 18-character IDs, bank cards and detailed Chinese addresses. Replacements use `[type_sequence]` placeholders. Keep the mapping private for controlled restoration.
  - Mobile numbers can include `+86` or `86`, splits after any digit, spaces, hyphens, en/em dashes, dots, parentheses, full-width digits and punctuation, and U+00AD/U+200B/U+200C/U+200D/U+FEFF between digits. Landlines can include a split subscriber number such as `028-8888-1234`. The matcher retains original character offsets and spelling. Addresses can have spaced administrative prefixes, streets, buildings, units and rooms. Name cues support initials, accents, apostrophes, hyphens, capitals and particles such as `van der`.
  - See [offline masking checks](#offline-masking-checks) for measured results and limitations.
- **RBAC + city/station scoping** (`api/app/auth.py`)
  - Roles: `recruiter`, `station_manager`, `operations`, `admin`, `auditor`; PBKDF2-HMAC-SHA256 password hashing (120k rounds, per-user salt); HS256 JWT with expiry (secret auto-generated and stored outside the repo in the data volume unless `JWT_SECRET` is set); `alg=none`/tampered/expired tokens rejected.
  - Recruiter requires an explicit station in their scope (candidates/tokens without a station are not visible to recruiters); station managers can tokenize with the minimal `{type, value}` body (their single station is inferred).
  - **No credentials or secrets are hardcoded in this repository**: synthetic dev account passwords are generated randomly at first start and written to `$APP_DATA_DIR/dev_credentials.json` (gitignored, inside the data volume). Tests and the smoke demo read that file.
  - Detokenize requires **permission + non-empty reason + city/station scope + second-person approval**; every denied attempt is written to the audit trail; denial check order (auth → role → reason → token → scope → revoked → approval) avoids a token-existence oracle.
  - Consent cannot overwrite a withdrawn consent or a deleted candidate (`409 consent_withdrawn` / `404 candidate_not_found`); a candidate id belonging to a withdrawn/deleted candidate cannot be reused (`409 candidate_id_reused`).
- **Hash-chained audit log** (`api/app/audit.py`)
  - Append-only API; each entry's canonical payload **includes its row id and explicit `prev_id`**, `prev_hash` + SHA-256; a single `audit_head` row (last hash + last id) is locked (`SELECT … FOR UPDATE`) on append so concurrent writers serialize. Using stored `prev_id` (not sequence assumptions) avoids false positives when auto-increment ids skip.
  - `GET /api/v1/audit/verify` and standalone CLI `python tools/verify_audit.py` detect edited rows, missing middle rows (`entry_missing` with the missing id from `prev_id`) and tail deletion (`audit_head_mismatch` reporting the deleted tail id), returning the first invalid id and reason.
  - Audit details never contain plaintext PII: free-text reasons are stored only as `reason_sha256` + `reason_length`. Burst detokenize triggers `alert.anomaly` (`GET /api/v1/audit/alerts`).
- **Retention, deletion, consent & rights** (`api/app/retention.py`)
  - Consent version/timestamp/channel stored (`POST /api/v1/consent`); **withdrawal triggers immediate deletion** (`POST /api/v1/consent/withdraw`) of candidate, encrypted tokens and raw messages, with persisted `withdrawn_at`, deletion records and tokens revoked/deleted.
  - Time-fast-forwardable cleanup (`POST /api/v1/retention/run` with `now`) **plus a background scheduler in the API lifespan** (interval `RETENTION_SCHEDULER_INTERVAL_SECONDS`, default 30 min): minors are removed once age ≥ (24h − interval), so deletion occurs **within 24h** (`MINOR_RETENTION_HOURS`); non-hired candidates after **90 days** (`RETENTION_NON_HIRED_DAYS`); raw conversations after **30 days** (`RETENTION_RAW_MESSAGE_DAYS`); orphan tokens (candidate gone) and stale standalone/revoked tokens older than 90 days are also deleted; every deletion writes a `deletion_records` row.
  - Minor flag is **fail-closed**: missing or invalid `birth_ym` is treated as minor for the stricter 24h retention; changing status from `hired` to a non-hired status sets a new 90-day retention deadline (and `hired` clears it).
  - Rights requests (`view/correct/delete/copy`) with deadline tracking (15-day default), `overdue` flag, city/station scope stored on the request (applies after candidate deletion), detail encrypted at rest and masked in API responses.
  - Correction (`PATCH /api/v1/candidates/{candidate_id}`) re-tokenizes changed fields and revokes old tokens; masked personal-information copy (`GET /api/v1/candidates/{candidate_id}/copy?reason=...&approval_id=...`) is scope-checked, reason-required, approval-required, watermarked and audited (no plaintext returned).
- **OpenAPI + security self-test docs**
  - Runtime `/openapi.json` + static `docs/openapi.json` (**21 paths / 31 schemas**).
  - `docs/OWASP_TOP10_SELF_TEST.md`, `docs/SECURITY_PEN_TEST.md`, `docs/DEPENDENCY_SCAN.md` / `.json`, `docs/VERIFICATION.md`, `docs/VERIFICATION_OUTPUT.txt`, `LICENSE_EXCEPTIONS.md`.
  - Dependency scan (24 installed Python packages, OSV API): **0 known vulnerabilities, 0 query failures**. Note: OSV covers Python packages in the API image, not base-image/system packages (image scanning is a final-delivery item).

## Stack

- Python 3.12 + FastAPI 0.168.5 + Uvicorn 0.58.0 + Pydantic 2.14.4
- PostgreSQL 16 (via `postgres:16-alpine` and `pg8000` 1.31.8; SQLAlchemy 2.1.10; SQLite works for local tests)
- `cryptography` 51.0.1 (AES-256-GCM), PyJWT 2.15.1
- Docker Compose (db + api); tests use only the Python standard library for HTTP (no httpx/certifi)
- All transitive Python dependencies are pinned in `api/requirements.lock.txt` (Docker image installs from the lock file)

## Quick start

```powershell
# from the repository root
docker compose up -d --build
# API:   http://127.0.0.1:1804/api/v1/health
# Docs:  http://127.0.0.1:1804/docs

# View the random dev-only synthetic accounts generated at first start (never committed):
docker compose exec api cat /data/dev_credentials.json

# Smoke demo (runs inside the api container and reads /data/dev_credentials.json; includes approval flow):
docker compose exec -T api python tools/smoke_demo.py http://127.0.0.1:8000
# Standalone audit chain verification CLI:
docker compose exec -T api python tools/verify_audit.py
```

Local dev notes:
- The compose stack uses PostgreSQL `POSTGRES_HOST_AUTH_METHOD=trust` on a **non-published** compose-internal network (no password secret in the repo). Production must set DB credentials via a secret manager and TLS.
- Synthetic dev accounts are seeded on first start; usernames: `admin`, `admin2` (second approver), `ops_cd`, `ops_cq`, `rec_cd`, `mgr_cd`, `mgr_cq`, `auditor` (roles/cities: see `api/app/main.py::DEMO_USERS`). Passwords are random and only in `/data/dev_credentials.json`.
- Demo seed data (3 synthetic candidates): `cd-001` (成都市/st-001), `cd-002` (成都市/st-002), `cq-001` (重庆市/st-101).

## Tests (single command)

```powershell
# against the running Compose stack (PostgreSQL 16):
docker compose exec -T api python tests/run_all.py
```

Runs the original and adversarial masking evaluations in sequence, stopping on failure, then discovers the unit/contract/security/approval tests. Latest clean Docker/PostgreSQL 16 run (2026-12-27): 56 tests OK, both masking evaluations PASS, exit code 0 (`docs/VERIFICATION_OUTPUT.txt`). Expected tail: `RESULT: PASS (masking evaluation targets + all unit tests green)`, exit code 0.

Local (no Docker) alternative requires the pinned packages from `api/requirements.lock.txt`:

```powershell
python tests/run_all.py   # uses a throw-away SQLite DB in data/_test_tmp/ and random dev credentials
```

## Masking SDK usage (for Tasks 1 and 3)

```python
from app.masking import mask_text, restore_text

res = mask_text("我叫张三，电话 138-0000-1234，住在成都市高新区天府三街218号")
# {
#   "masked": "我叫[name_1]，电话 [phone_1]，住在[address_1]",
#   "mapping": {"[name_1]": {"type": "name", "value": "张三"}, ...},
#   "entities": [...]
# }
restore_text(res["masked"], res["mapping"])
```

### Offline masking checks

Run these commands at the project root with Python's standard library. They need no API service or database.

```powershell
python -B tools/make_adversarial_samples.py
python -B tools/eval_masking.py
python -B tools/eval_adversarial.py
python -B -m unittest discover -s tests -p "test_04_masking.py" -v
python -B -m unittest discover -s tests -p "test_08_masking_adversarial.py" -v
```

Both sets are self-authored synthetic fixtures. These measurements describe only these examples and provide no production accuracy guarantee. Each type column shows hits / labels (100% recall in both runs). FDR is unlabeled detections / all detections. Negative triggers count negative samples with any detection.

| Set | Samples | Phone | ID | Bank card | Name | Address | FDR | Negative triggers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [Original](data/masking_samples_200.json) | 328 | 94/94 | 55/55 | 56/56 | 115/115 | 72/72 | 0/392 | 0/56 |
| [Adversarial](data/masking_adversarial_samples.json) | 172 | 57/57 | 10/10 | 10/10 | 39/39 | 45/45 | 0/161 | 0/58 |

The evaluators write [original Markdown](docs/MASKING_EVAL.md) and [JSON](docs/masking_eval.json), plus [adversarial Markdown](docs/MASKING_ADVERSARIAL_EVAL.md) and [JSON](docs/masking_adversarial_eval.json). The adversarial check requires exact entity types, values and counts for each sample. The new test file also checks original spans, placeholders and exact restoration.

The 172 adversarial examples retain the original 114 fixtures in order. Repeated labels count separately. Each matching detection consumes one label, and extra occurrences count as false discoveries.

**Limits for free text**

- The mobile detector excludes valid dotted IPv4 addresses without a country prefix and filters version, price, serial-number and decimal-range contexts. Unusual mixed separators and ambiguous field labels can still cause misses or false alarms.
- Address matches stop at line breaks. A limited list of common province and city names allows short prefixes before a district. A less common abbreviated city may remain visible even when the street is masked. Venue names and adjacent fields can still be ambiguous.
- Explicit labels such as `Name:` and professional titles such as `Dr.` can introduce one surname. A single word after `Mr.` alone remains ambiguous. The rules can miss uncued names, unsupported scripts, OCR substitutions and other invisible characters.
- `mask_text` skips literal placeholders already in the source, such as `[phone_1]`. A literal placeholder can still collide in `restore_text` if a caller edits the masked text or supplies an older or mismatched mapping. Use the unchanged text and its own mapping together.

Keep additional safeguards for untrusted text. These rules cannot guarantee complete removal.

## API overview

| Area | Endpoints |
|---|---|
| Health / auth | `GET /api/v1/health`, `POST /api/v1/auth/login`, `GET /api/v1/auth/me` |
| Vault | `POST /api/v1/vault/tokenize`, `POST /api/v1/vault/detokenize`, `POST /api/v1/vault/rotate` |
| Approvals (second-person) | `POST /api/v1/approvals`, `GET /api/v1/approvals`, `POST /api/v1/approvals/{approval_id}/decision` |
| Consent | `POST /api/v1/consent`, `POST /api/v1/consent/withdraw` |
| Candidates | `POST /api/v1/candidates`, `GET /api/v1/candidates`, `GET/PATCH /api/v1/candidates/{candidate_id}`, `GET /api/v1/candidates/{candidate_id}/copy?reason=...&approval_id=...` |
| Raw chats | `POST /api/v1/raw-messages` (encrypted at rest; response returns masked text) |
| Rights | `POST /api/v1/rights/requests`, `GET /api/v1/rights/requests`, `PATCH /api/v1/rights/requests/{id}` |
| Audit / deletion | `GET /api/v1/audit/entries`, `GET /api/v1/audit/verify`, `GET /api/v1/audit/alerts`, `GET /api/v1/deletion-records` |
| Retention | `POST /api/v1/retention/run` (admin, time-fast-forwardable `now`; background scheduler also runs it) |

All errors use top-level `{code, message}` (never FastAPI's default `{detail: ...}`).

## Acceptance mapping (0–8)

| # | Acceptance item | Where it is covered | Evidence |
|---|---|---|---|
| 0 | Runnable deliverables + startup instructions | This repo: FastAPI + PostgreSQL 16 + Docker Compose + README; OpenAPI + tests | `docker compose up -d --build`; `docs/VERIFICATION.md` |
| 1 | tokenize/detokenize per contract; direct DB query has no plaintext; old data decrypts after key rotation | AES-256-GCM vault, AAD, stored `key_id`; `FileKMS.rotate`; raw chats/rights details/approval reasons also encrypted; full view/export requires second-person approval | `test_01_vault.py` (3 evidence tests); `test_06_security.py::test_no_plaintext_in_tables_after_operations`; `test_07_approvals.py` |
| 2 | Masking SDK and synthetic evaluation. Phone/ID recall 100%, name/address ≥95%, error rates reported | `api/app/masking.py`, `tools/eval_masking.py`, `tools/eval_adversarial.py` | [Offline masking checks](#offline-masking-checks), `test_04_masking.py`, `test_08_masking_adversarial.py` |
| 3 | detokenize rejected with no permission or no reason; both logged in audit trail | `vault_detokenize`: auth → role → reason → token → scope → revoked → approval; 400 `reason_required`, 403 `detokenize_forbidden`, 401 anonymous; denials append `vault.detokenize` entries (reason only as hash); approved requests are single-use | `test_02_auth_audit.py` (denials + reason-hash); `test_07_approvals.py` (approval required/mismatch/expired/replayed) |
| 4 | Tampered audit line locatable by verification script | Hash chain binds row id, `prev_hash` + SHA-256, locked `audit_head` anchor; `/api/v1/audit/verify` and `tools/verify_audit.py` return `first_invalid_id`/reason; detects edited rows, missing middle rows and tail deletion (reporting the deleted tail id) | `test_02_auth_audit.py::test_audit_chain_detects_tampered_line`, `::test_audit_tail_deletion_detected_via_head_anchor` |
| 5 | Time fast-forward cleanup deletes/anonymizes expired data with deletion record; consent withdrawal deletes immediately | `retention.run_cleanup` + background scheduler; withdrawal immediate delete; 24h minor (fail-closed on unknown birth), 90d non-hired, 30d raw messages, orphan/stale tokens; consent cannot overwrite withdrawn record | `test_05_retention.py` (11 tests incl. withdrawal, cleanup, minor/unknown birth, hired→rejected reset, rights, orphan/stale tokens, consent-withdrawn guard) |
| 6 | Cross-city/site unauthorized access rejected; test case per role | RBAC dependencies + `can_access_data`/`can_detokenize`; 5 roles × scope matrix; recruiter requires station; rights-request & approval scope stored/filtered; consent/approval scope checks | `test_03_rbac.py`; `test_05_retention.py` (stationless recruiter, rights scope after deletion); `test_07_approvals.py` |
| 7 | Dependency scan + OWASP self-test report, no unaddressed high-severity items | Pinned direct deps + transitive lock; OSV scan (Python packages) 0 vulnerabilities; OWASP Top 10 checklist + automated self-test (29 probes); PSF-2.0/MIT-0 license disclosure in `LICENSE_EXCEPTIONS.md` | `docs/DEPENDENCY_SCAN.md` (24 packages, 0 vulnerabilities, 0 failures), `docs/OWASP_TOP10_SELF_TEST.md`, `docs/SECURITY_PEN_TEST.md`, `LICENSE_EXCEPTIONS.md` |
| 8 | Unit tests all green with one command + verification record | `tests/run_all.py` | `docs/VERIFICATION.md`; clean Docker/PostgreSQL 16 run: 56 tests OK + both masking evaluations PASS, exit 0 (`docs/VERIFICATION_OUTPUT.txt`) |

## Scope and known limitations (final 72h delivery items)

This is a **prebuild vertical slice**, not the final 72-hour delivery. Items to complete after award:

- Replace `FileKMS` with a HashiCorp Vault / KMS adapter (same interface; keys separated from data); production secrets/DB credentials via secret manager + TLS; run API as non-root.
- HMAC (keyed) audit chain and/or external head-hash anchoring; audit log archival/retention ≥6 months job; alert delivery hook; anomaly monitoring beyond detokenize bursts.
- Login rate limiting/lockout and refresh-token rotation.
- Actual automated processing jobs for rights `delete`/`copy` requests (prebuild tracks requests, deadlines and provides masked copy/correction/withdrawal/approval endpoints).
- Redis 7.2 / Valkey, pgvector and outbox/Webhook event delivery are not included in this Task-5 slice (the service is Task-5-focused; integration with the wider 5-task platform and Task 1/3 event contracts is final-delivery work).
- Extend the two synthetic masking sets with independent cases for mixed scripts, OCR substitutions and nested contexts. Re-measure before delivery.
- Base-image / system package vulnerability scanning (current OSV scan covers the 24 installed Python distributions only).
- License exception: transitive `typing_extensions` is PSF-2.0 (required by the mandated FastAPI/Pydantic stack) and `cffi`/`scramp` are MIT-0; see `LICENSE_EXCEPTIONS.md` — obtain buyer written confirmation for PSF-2.0 before final delivery. No GPL/AGPL dependencies.

## Data and license notes

- All sample data (names, phones, IDs, bank cards, addresses, stations, accounts) is synthetic/fake; no real personal information; no real LLM calls. Generated numbers/IDs are random test fixtures; any resemblance to real values is coincidental.
- Direct dependencies are MIT / Apache-2.0 / BSD-3-Clause; full transitive list in `docs/DEPENDENCY_SCAN.md`; exceptions in `LICENSE_EXCEPTIONS.md`.
- Re-run `docker compose exec -T api python tools/dep_scan.py` to refresh the OSV dependency report (requires outbound network to `api.osv.dev`).
