# Architecture

CyberTrace is deliberately local-first and decentralized.

```text
                 CyberTrace installation
                          |
          +---------------+---------------+
          |               |               |
       cases/          evidence/       reports/
          |               |               |
       JSON files     local files      generated files
          |
          +------ audit + hashes ------+
```

There is no mandatory central database, server, account, or telemetry service.
Each investigator controls their own case files and evidence on their own
machine.

## Layers

- `main.py`: CLI orchestration and user interaction.
- `core/`: case persistence, validation, and reporting.
- `modules/`: passive collection modules such as DNS/HTTPS/TLS and RDAP.
- `cases/`: local case records.
- `evidence/`: local evidence storage chosen by the investigator.
- `reports/`: generated reports.
- `logs/`: local application logs.

## Data portability

A case is JSON and can be backed up or transferred as a file. Evidence remains
separate from the application unless the investigator explicitly chooses to
copy it into a case package.
