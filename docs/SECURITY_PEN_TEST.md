# Penetration / security self-test report — Task 5/5 prebuild

> Scope note: the task explicitly excludes third-party penetration testing and MLPS assessment
> (arranged separately by the ordering party). This is an **automated self-test** plus design
> review executed against the local Docker Compose stack (PostgreSQL 16 + FastAPI).

## Environment

- Date: 2026-12-27 (Asia/Shanghai)
- Stack: `docker compose up -d --build` → `postgres:16-alpine` + `python:3.12-slim` API (port 1804→8000)
- Credentials: random synthetic dev passwords generated at first start in `/data/dev_credentials.json` (nothing hardcoded in repo)
- Command: `docker compose exec -T api python tests/run_all.py`
- Result: **56/56 unit tests OK**, masking evaluations **PASS** (328 original + 172 adversarial samples), exit code 0

## Probes and results

| # | Probe | Payload / condition | Expected | Actual |
|---|---|---|---|---|
| 1 | BOLA / cross-city & cross-station read | recruiter/station manager/operations/auditor request candidates or detokenize tokens outside their city/station | 403 `scope_denied` / `detokenize_forbidden` | PASS — `test_03_rbac.py` |
| 2 | Station-less data boundary | recruiter accesses candidate/token with no station | 403 | PASS — `test_05_retention.py::test_recruiter_requires_station_and_station_manager_can_tokenize_minimal_body` |
| 3 | Auditor data access | auditor lists/reads candidates, requests approval, detokenizes | 403 `forbidden_role` / `detokenize_forbidden` | PASS |
| 4 | Missing permission / reason | auditor detokenize with reason; recruiter empty/missing reason | 403 / 400 and audit entries | PASS |
| 5 | Anonymous detokenize | no Authorization header | 401 and audit entry (`missing_auth`) | PASS |
| 6 | JWT alg=none / tampering / expiry | unsigned token, modified signature, expired `exp` | 401 | PASS |
| 7 | Invalid credentials / SQLi login | wrong password / `' OR 1=1 --` username | 401, no 500 | PASS |
| 8 | SQL injection | token `'; DROP TABLE vault_tokens; --`, reason `x' OR '1'='1` | 404 `token_not_found`; table intact; service healthy | PASS |
| 9 | Plaintext in DB | tokenize phone/name/address/ID/bank; add raw chat/rights detail/approval reason with PII; query all rows of every table | no plaintext values present (vault/raw/rights/approval encrypted; audit only hashes) | PASS — multi-table scan tests |
| 10 | Plaintext in audit | detokenize with phone/name in reason | audit stores only `reason_sha256` + length | PASS |
| 11 | Response leakage | `GET /candidates/{id}` as admin; copy response | tokens only / masked values only | PASS |
| 12 | Audit log tampering | update one `audit_log.detail` row via DB | verify returns `ok=false`, exact `first_invalid_id` | PASS |
| 13 | Audit tail / middle deletion | delete newest `audit_log` row via DB; stored prev_id links | verify returns `ok=false`, `reason=audit_head_mismatch`, `first_invalid_id` = deleted id; restore → ok; sequence gaps do not false-positive (prev_id based) | PASS |
| 14 | Key rotation | rotate active key; decrypt pre-rotation token; tokenize new value | old token still decrypts with old key; new token uses new key id | PASS |
| 15 | Out-of-scope write | recruiter creates candidate in another city | 403 `scope_denied` | PASS |
| 16 | Consent withdrawal | withdraw → re-check candidate, tokens, raw messages, detokenize | immediate deletion + deletion records + persisted `withdrawn_at` | PASS |
| 17 | Withdrawn consent overwrite | deleted candidate `POST /consent` | 409 `consent_withdrawn`; consent version unchanged | PASS |
| 18 | Retention fast-forward | set timestamps in DB, run `/retention/run` with future `now` | expired candidate/messages/tokens deleted with deletion records; unexpired retained | PASS |
| 19 | Minor retention | minor created 25h ago vs recent minor; missing/invalid birth_ym (`1990-13`, `1990-05junk`, …) | old deleted (`minor_24h`); recent kept; invalid formats treated as minor (fail-closed); scheduler 30min + cutoff 24h−interval guarantees deletion within 24h | PASS |
| 20 | Orphan / stale token cleanup | orphan token + 100-day-old revoked token, run cleanup | both deleted with deletion records (`orphan_token`, `retention_expired_token`) | PASS |
| 21 | Rights deadline/scope/encryption | create request, fast-forward `due_at`; delete candidate then out-of-scope read/patch; scan DB | `overdue` toggles; deleted-candidate request invisible and PATCH 403; detail ciphertext only | PASS |
| 22 | Burst anomaly alert | 6 rapid (approved) detokenize calls by one actor | `alert.anomaly` entry recorded | PASS |
| 23 | Second-person approval gate | detokenize/copy without approval; self-approval; replay; concurrent 5-thread replay; wrong target/requester; expired; rejected; non-approver | 403/409 with specific codes; audit entries; row-locked single-use (1×200 + 4×403 under concurrency) | PASS — `test_07_approvals.py` |
| 24 | Copy / correction flow | copy without reason / without approval; approval + copy; correct phone then detokenize old/new token | 400/403; masked copy only + watermark; old token 410 `token_revoked`, new token decrypts new value | PASS |
| 25 | Masking edge cases | `回访张三`, `我老公叫张三`, 18-digit bank vs ID, grouped card with separate trailing number, split/long-separator phones, negatives (`安排面试请准时` etc.) | correct types/values; negatives produce no detections | PASS — `test_04_masking.py` |
| 26 | Dependency vulnerabilities / license | OSV scan of 24 installed Python packages; license inventory | 0 known vulnerabilities, 0 failures; PSF-2.0/MIT-0 disclosed in `LICENSE_EXCEPTIONS.md` | PASS |
| 27 | Hardcoded secrets check | grep repo for keys/passwords/local paths | none; runtime generates random dev creds/JWT secret in data volume | PASS |
| 28 | Candidate ownership / id reuse | tokenize with foreign candidate_id; tokenize with missing candidate; re-create candidate after consent withdrawal | 403 `scope_denied` / 404 `candidate_not_found` / 409 `candidate_id_reused` | PASS — `test_05_retention.py` |
| 29 | Concurrent approval decision | two threads approve/reject same pending approval | exactly one 200, one 409; row-locked decision cannot be overwritten | PASS — `test_07_approvals.py::test_approval_single_use_under_concurrency` |

## Findings

### High / Medium
None open in the prebuild scope (OSV Python inventory: 0 known vulnerabilities; all prior blockers/majors from independent reviews fixed and re-tested).

### Low / residual (planned for 72-hour final delivery)

1. **Unkeyed audit hash chain** — row-id bound + head-anchored, detects edits/missing rows/tail deletion, but a
   DB superuser controlling both `audit_log` and `audit_head` could recompute the chain. Final delivery:
   HMAC each entry with a KMS-managed key and anchor the head hash externally.
2. **Local Compose uses PostgreSQL `trust` auth on a non-published internal network** with no DB
   password in the repo. Final delivery: DB credentials via secret manager, TLS, non-root container user.
3. **FileKMS is a local-file KMS simulator**. Final delivery: HashiCorp Vault/KMS adapter implementing the
   same `get_key` / `rotate` interface (isolated behind `crypto.get_kms()`).
4. **No login rate limiting / lockout**; refresh-token rotation pending.
5. **Rights `delete`/`copy` requests are tracked with deadlines**; automated processing jobs are final-delivery work
   (prebuild provides masked copy, correction, consent-withdrawal and second-person approval endpoints).
6. **Audit retention ≥6 months archival** not implemented yet (append-only DB table exists; cold export /
   retention verification job is final-delivery work). Background cleanup scheduler runs in-process; an
   external cron/worker (Redis/Valkey + outbox) is the production form.
7. **Masking evaluation sets are synthetic and self-authored** (original: 328 samples / 392 labeled entities /
   56 negatives; adversarial: 172 samples / 161 labeled entities / 58 negatives; both runs: recall 1.0 for
   phone/ID/bank/name/address, FDR 0, negative sample detection 0/56 and 0/58; see
   `docs/MASKING_ADVERSARIAL_EVAL.md`). These are regression fixtures for known edge cases (split/rich-text
   phones, spaced addresses, foreign names, IPv4/amount/version negatives), not a production-accuracy
   guarantee; final delivery still needs broader real-style samples (OCR noise, nested contexts, uncued names)
   and re-measurement.
8. **Base-image / system package vulnerability scan** is not covered by the OSV Python inventory; final delivery
   should run Trivy/Grype or equivalent against the images.
9. **Redis/Valkey, pgvector, outbox/Webhook event delivery** are outside this Task-5 slice; integrate in the final platform package.
10. **License exception**: transitive `typing_extensions` is PSF-2.0 (required by the mandated FastAPI/Pydantic stack);
    `cffi`/`scramp` are MIT-0 (permissive). See `LICENSE_EXCEPTIONS.md`; obtain buyer written confirmation
    for PSF-2.0 before final delivery if the allow-list is enforced on transitive runtime dependencies.

## Reproduction

```powershell
# from the repository root
docker compose up -d --build
docker compose exec -T api python tools/smoke_demo.py http://127.0.0.1:8000
docker compose exec -T api python tools/verify_audit.py
docker compose exec -T api python tests/run_all.py
docker compose exec -T api python tools/dep_scan.py
```
