# NOTICE

This repository is a **prebuild vertical slice** created for evaluating ClawHunt task #1804
(Agent-based Rider Recruitment Information Collection Platform · Task 5/5: Data Security and
Compliance Module). It is not the final 72-hour delivery and no real order, payment or acceptance
has occurred.

- All data in this repository is **synthetic/fake** (names, phone numbers, ID numbers, bank cards,
  addresses, stations, accounts). No real personal information is included. Generated numbers/IDs
  are random test fixtures; any resemblance to real values is coincidental.
- **No credentials or secrets are hardcoded in this repository.** The JWT secret is auto-generated
  at runtime (or supplied via `JWT_SECRET` env) and persisted outside the repo in the data volume;
  synthetic dev-account passwords are randomly generated at first start and written to
  `$APP_DATA_DIR/dev_credentials.json` (gitignored, inside the data volume). For local Compose only,
  PostgreSQL uses `POSTGRES_HOST_AUTH_METHOD=trust` on a non-published compose-internal network;
  production must configure DB credentials via a secret manager and TLS.
- No API keys, cookies, tokens, passwords or system secrets are stored in this repository.
- No real LLM or external AI service is called by the service runtime; the only outbound network
  call is the optional maintenance script `tools/dep_scan.py` querying the OSV vulnerability database.
- License summary: direct dependencies are MIT / Apache-2.0 / BSD-3-Clause; see
  `LICENSE_EXCEPTIONS.md` and `docs/DEPENDENCY_SCAN.md` for transitive licenses (PSF-2.0
  `typing_extensions`, MIT-0 `cffi`/`scramp`; no GPL/AGPL).
- Generated for bid preparation; the repository owner may update it during the final delivery.
