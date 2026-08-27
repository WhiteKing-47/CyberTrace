import json
import os
import tempfile
from pathlib import Path


class CaseStore:
    """Atomic JSON-backed case persistence with legacy-case compatibility."""

    def __init__(self, cases_dir: str):
        self.cases_dir = Path(cases_dir)
        self.cases_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _safe_filename(case_id: str) -> str:
        if any(part in case_id for part in ("/", "\\", "..")):
            raise ValueError("Invalid case identifier.")
        return f"{case_id}.json"

    def path(self, case_id: str) -> Path:
        return self.cases_dir / self._safe_filename(case_id)

    def load(self, case_id: str) -> dict | None:
        path = self.path(case_id)
        if not path.is_file():
            return None
        try:
            with path.open("r", encoding="utf-8") as fh:
                case = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Case file is corrupted: {path.name}") from exc
        return self.normalize(case)

    def save(self, case: dict) -> None:
        case = self.normalize(case)
        destination = self.path(case["case_id"])
        fd, temp_name = tempfile.mkstemp(prefix=".case-", suffix=".tmp", dir=self.cases_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(case, fh, indent=4, ensure_ascii=False)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temp_name, destination)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)

    def list_cases(self) -> list[dict]:
        cases = []
        for path in sorted(self.cases_dir.glob("*.json")):
            try:
                with path.open("r", encoding="utf-8") as fh:
                    case = self.normalize(json.load(fh))
                cases.append(case)
            except (OSError, json.JSONDecodeError, ValueError):
                continue
        return cases

    def delete(self, case_id: str) -> None:
        self.path(case_id).unlink()

    @staticmethod
    def normalize(case: dict) -> dict:
        case.setdefault("schema_version", "2.0")
        case.setdefault("status", "OPEN")
        case.setdefault("targets", [])
        case.setdefault("evidence", [])
        case.setdefault("audit", [])
        for target in case["targets"]:
            target.setdefault("reconnaissance", [])
            target.setdefault("rdap", [])
            target.setdefault("notes", "")
        return case


def next_id(items: list[dict], field: str, prefix: str) -> str:
    numbers = []
    for item in items:
        value = str(item.get(field, ""))
        if value.startswith(prefix + "-"):
            try:
                numbers.append(int(value.rsplit("-", 1)[1]))
            except ValueError:
                pass
    return f"{prefix}-{max(numbers, default=0) + 1:04d}"
