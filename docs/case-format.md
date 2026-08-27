# Case Format

Case files are JSON documents. The format is intentionally human-readable and
versioned with `schema_version`.

Top-level fields currently include:

- `schema_version`
- `case_id`
- `title`
- `investigator`
- `description`
- `created_at`
- `status`
- `targets`
- `evidence`
- `audit`

Target records contain a stable `target_id`, normalized target value, notes,
and collections such as reconnaissance and RDAP records.

Evidence records contain a stable `evidence_id`, source path, SHA-256 digest,
collection timestamp, and integrity status.

Future schema changes should be backward-compatible where practical and should
increment the schema version when the structure changes materially.
