from pathlib import Path

from core.case_store import CaseStore, next_id


def test_atomic_round_trip(tmp_path: Path):
    store = CaseStore(str(tmp_path))
    case = {
        "case_id": "TEST-0001",
        "title": "Test",
        "investigator": "Tester",
        "targets": [],
        "evidence": [],
        "audit": [],
    }
    store.save(case)
    loaded = store.load("TEST-0001")
    assert loaded["schema_version"] == "2.0"
    assert loaded["status"] == "OPEN"


def test_next_id_uses_highest_existing_id():
    items = [{"target_id": "TGT-0002"}, {"target_id": "TGT-0007"}]
    assert next_id(items, "target_id", "TGT") == "TGT-0008"
