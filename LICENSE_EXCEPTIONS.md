# License exceptions and disclosure

The task contract says dependencies are limited to MIT / Apache-2.0 / BSD / PostgreSQL and GPL/AGPL
are prohibited. This file lists every known item outside that strict allow-list.

## Runtime transitive dependency outside the allow-list

| Package | Version | License | Why it is present | Proposed handling |
|---|---:|---|---|---|
| `typing_extensions` | 4.16.0 | PSF-2.0 | Required by the **task-mandated stack**: FastAPI 0.168.5 / Pydantic 2.14.4 / Starlette 1.11.2 / SQLAlchemy 2.1.10 / pydantic_core / anyio / opentelemetry-api all declare `typing-extensions` as a required dependency on Python 3.12 | PSF-2.0 is an OSI-approved permissive license, not GPL/AGPL. It cannot be removed without dropping the mandated FastAPI + Pydantic stack. **Status: disclosed, buyer written confirmation not yet obtained** (external dependency). We request the buyer's written confirmation of this transitive exception; if the buyer refuses, we will pause and agree on a buyer-approved alternative before final delivery (no silent substitution) |

## Permissive licenses outside the literal MIT/Apache/BSD/PostgreSQL names

| Package | Version | License | Note |
|---|---:|---|---|
| `cffi` | 2.1.1 | MIT-0 | MIT No Attribution, permissive OSI-approved |
| `scramp` | 1.5.0 | MIT-0 | MIT No Attribution, permissive OSI-approved |

## Everything else

All other installed Python distributions are MIT, Apache-2.0 or BSD-3-Clause (see
`docs/DEPENDENCY_SCAN.md` / `.json`). No GPL/AGPL/LGPL/SSPL runtime dependencies.

## Test tooling

Tests use only the Python standard library for HTTP (`urllib`) and `unittest`; no `httpx`/`certifi`
(and therefore no MPL-2.0 `certifi`) is installed or required.
