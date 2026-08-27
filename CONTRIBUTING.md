# Contributing to CyberTrace

Thanks for contributing.

## Development setup

Use Python 3.10 or newer:

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest
```

## Guidelines

- Keep modules focused and testable.
- Preserve the decentralized, local-first data model.
- Do not add telemetry or mandatory cloud services without an explicit design discussion.
- Do not commit real case files, evidence, logs, reports, credentials, or other sensitive data.
- Keep built-in collection passive/public-information oriented.
- Add or update tests for behavioral changes.
- Document changes that alter the case JSON schema.

## Pull requests

Explain what changed, why it changed, how it was tested, and whether the case
schema or user-visible behavior changed.
