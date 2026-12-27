# Dependency scan report (prebuild)

- Generated (UTC): 2026-12-27T02:25:19.149384Z
- Python: 3.12.16
- Inventory: installed distributions in the API container (see `docs/DEPENDENCY_SCAN.json`)
- Vulnerability lookup: OSV API (`https://api.osv.dev/v1/query`, PyPI ecosystem)
- Packages scanned: 24
- Excluded packaging tooling (not application deps): pip, setuptools, wheel
- Known vulnerabilities found: **0**
- OSV query failures: 0

## Direct dependencies and licenses

| Package | Version | License (metadata) | OSV findings |
|---|---:|---|---:|
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | 0 |
| fastapi | 0.168.5 | MIT | 0 |
| pg8000 | 1.31.8 | BSD 3-Clause License | 0 |
| pydantic | 2.14.4 | MIT | 0 |
| PyJWT | 2.15.1 | MIT | 0 |
| SQLAlchemy | 2.1.10 | MIT | 0 |
| uvicorn | 0.58.0 | BSD-3-Clause | 0 |

## Full inventory

| Package | Version | License | OSV findings |
|---|---:|---|---:|
| annotated-doc | 0.0.7 | MIT | 0 |
| annotated-types | 0.8.0 | MIT | 0 |
| anyio | 4.16.0 | MIT | 0 |
| asn1crypto | 1.5.1 | MIT | 0 |
| cffi | 2.1.1 | MIT-0 | 0 |
| click | 8.5.1 | BSD-3-Clause | 0 |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | 0 |
| fastapi | 0.168.5 | MIT | 0 |
| h11 | 0.16.0 | MIT | 0 |
| idna | 3.22 | BSD-3-Clause | 0 |
| opentelemetry-api | 1.46.2 | Apache-2.0 | 0 |
| pg8000 | 1.31.8 | BSD 3-Clause License | 0 |
| pycparser | 3.12 | BSD-3-Clause | 0 |
| pydantic | 2.14.4 | MIT | 0 |
| pydantic_core | 2.50.5 | MIT | 0 |
| PyJWT | 2.15.1 | MIT | 0 |
| python-dateutil | 4.0.0 | BSD-3-Clause | 0 |
| scramp | 1.5.0 | MIT-0 | 0 |
| SQLAlchemy | 2.1.10 | MIT | 0 |
| starlette | 1.11.2 | BSD-3-Clause | 0 |
| typing-inspection | 0.4.5 | MIT | 0 |
| typing_extensions | 4.16.0 | PSF-2.0 | 0 |
| tzdata | 2026.6 | Apache-2.0 | 0 |
| uvicorn | 0.58.0 | BSD-3-Clause | 0 |

Notes: the OSV lookup requires outbound network access; if a query failed it is listed above and should be re-run.
License metadata comes from installed package metadata; transitive `typing_extensions` is PSF-2.0 and is disclosed in README.
