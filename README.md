# CyberTrace

**CyberTrace** is a local-first, decentralized cyber investigation and OSINT
case manager for authorized, passive/public-information investigations.

> **Privacy by architecture:** case data stays on the investigator's machine.
> CyberTrace does not require a central database, server, account, or telemetry
> service.

## What it does

- Manage investigation cases locally as JSON.
- Track domains, IP addresses, email addresses, usernames, and URLs.
- Run passive domain reconnaissance: DNS, HTTPS response metadata, TLS metadata,
  `robots.txt`, `security.txt`, and Certificate Transparency lookups.
- Query domain registration data through IANA RDAP bootstrap and authoritative
  RDAP services.
- Register evidence with SHA-256 hashes and later verify integrity.
- Maintain a case audit trail and local application log.
- Generate portable HTML reports.
- Preserve the original/raw RDAP response for later analysis.

## What it deliberately does not do

The built-in collection modules do not perform port scanning, credential
attacks, exploitation, access-control bypass, or other intrusive testing.
Use CyberTrace only where you have authorization or another valid legal basis.

## Local-first data model

```text
CyberTrace/
├── cases/       Local JSON case records
├── evidence/    Local evidence files
├── reports/     Generated reports
└── logs/        Local application logs
```

The repository contains only source code and a **sanitized demo case**. Real
case files, evidence, logs, and generated reports are ignored by Git.

A case can be backed up or transferred without database migration:

```text
CASE-0001.json
```

For stronger portability, an entire case directory can later be packaged with
its evidence and a manifest.

## Quick start

### 1. Clone

```bash
git clone <https://github.com/WhiteKing-47/CyberTrace.git>
cd CyberTrace
```

### 2. Create an isolated Python environment

```bash
python -m venv .venv
```

Windows:

```bash
.venv\\Scripts\\activate
```

Linux/macOS:

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Run

```bash
python main.py
```

Or, after installing the package in editable mode:

```bash
python -m pip install -e .
cybertrace
```

## Testing

Install the development/test dependencies first:

```bash
python -m pip install -r requirements-dev.txt
```

Then run:

```bash
python -m pytest
```

Or install the package with its development extras:

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

## Repository layout

```text
CyberTrace/
├── main.py
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── CHANGELOG.md
│
├── core/
│   ├── case_store.py
│   ├── validation.py
│   └── reporting.py
│
├── modules/
│   ├── passive_recon.py
│   └── rdap.py
│
├── cases/
├── evidence/
├── reports/
├── logs/
├── tests/
└── docs/
```

## Public-repository hygiene

Before pushing this repository publicly:

1. Run the test suite.
2. Search the working tree for secrets and private data.
3. Inspect `git status` and `git diff --cached` before every commit.
4. Never commit real case JSON, evidence, logs, reports, API keys, passwords,
   private keys, tokens, or credentials.
5. Treat generated reports as potentially sensitive.

## Roadmap

- Stronger case-package export/import with manifests.
- Structured investigation timeline.
- IOC/indicator model and local correlation.
- Better evidence provenance and chain-of-custody events.
- More comprehensive automated tests and CI.
- Optional GUI without changing the local-first core.

## License

MIT. See `LICENSE`.

## Maintainer release checklist

Before making a release public, confirm that the working tree contains no real
investigation material or secrets and that the test suite passes in a clean
environment. Never rely on `.gitignore` as a substitute for reviewing files
that are already tracked by Git.
