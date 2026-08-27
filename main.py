import hashlib
import json
import logging
import os
from datetime import datetime
from pathlib import Path

from core.case_store import CaseStore, next_id
from core.reporting import write_html_report
from core.validation import validate_case_id, validate_target
from modules.passive_recon import run as passive_recon
from modules.rdap import run as rdap_lookup

BASE_DIR = Path(__file__).resolve().parent
CASES_DIR = BASE_DIR / "cases"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
store = CaseStore(str(CASES_DIR))


def setup():
    for directory in (CASES_DIR, EVIDENCE_DIR, REPORTS_DIR, LOGS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        filename=LOGS_DIR / "application.log",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        encoding="utf-8",
    )


def now():
    return datetime.now().astimezone().isoformat()


def audit(case, action, details=""):
    case.setdefault("audit", []).append({"timestamp": now(), "action": action, "details": details})
    logging.info("case=%s action=%s details=%s", case.get("case_id"), action, details)


def ask_case():
    raw = input("Case ID: ").strip()
    try:
        case_id = validate_case_id(raw)
    except ValueError as error:
        print(f"\n[!] {error}")
        return None
    try:
        case = store.load(case_id)
    except ValueError as error:
        print(f"\n[-] {error}")
        return None
    if not case:
        print("\n[-] Case not found.")
    return case


def create_case():
    print("\n========== NEW CASE ==========\n")
    try:
        case_id = validate_case_id(input("Case ID: "))
    except ValueError as error:
        print(f"\n[!] {error}")
        return
    if store.load(case_id):
        print("\n[!] Case already exists.")
        return
    title = input("Case title: ").strip()
    investigator = input("Investigator: ").strip()
    description = input("Description: ").strip()
    if not title or not investigator:
        print("\n[!] Title and investigator are required.")
        return
    case = {"schema_version": "2.0", "case_id": case_id, "title": title, "investigator": investigator, "description": description,
            "created_at": now(), "status": "OPEN", "targets": [], "evidence": [], "audit": []}
    audit(case, "CASE_CREATED")
    store.save(case)
    print("\n[+] Case created successfully.")


def add_target():
    print("\n========== ADD TARGET ==========\n")
    case = ask_case()
    if not case:
        return
    target_type = input("Target type (domain/IP/email/username/URL): ").strip().lower()
    value = input("Target value: ").strip()
    try:
        normalized = validate_target(target_type, value)
    except ValueError as error:
        print(f"\n[!] {error}")
        return
    target = {"target_id": next_id(case["targets"], "target_id", "TGT"), "type": target_type,
              "value": normalized, "added_at": now(), "notes": "", "reconnaissance": [], "rdap": []}
    case["targets"].append(target)
    audit(case, "TARGET_ADDED", f"{target['target_id']} {target_type} {normalized}")
    store.save(case)
    print(f"\n[+] Target added: {target['target_id']}")


def select_domain_target(case):
    targets = [t for t in case["targets"] if t.get("type") == "domain"]
    if not targets:
        print("\n[-] No domain targets exist in this case.")
        return None
    print("\nDomain targets:")
    for index, target in enumerate(targets, 1):
        print(f"{index}. {target['target_id']} | {target['value']}")
    try:
        choice = int(input("\nSelect target number: ")) - 1
        return targets[choice]
    except (ValueError, IndexError):
        print("\n[!] Invalid selection.")
        return None


def run_recon():
    print("\n========== PASSIVE RECON ==========\n")
    case = ask_case()
    if not case:
        return
    target = select_domain_target(case)
    if not target:
        return
    print(f"\n[+] Collecting passive information for {target['value']} ...")
    result = passive_recon(target["value"])
    record = {"recon_id": next_id(target["reconnaissance"], "recon_id", "RECON"), "target": target["value"],
              "module": "passive_recon", "module_version": "2.0", "collected_at": now(), "results": result}
    target["reconnaissance"].append(record)
    audit(case, "PASSIVE_RECON_COMPLETED", f"{record['recon_id']} target={target['value']}")
    store.save(case)
    print(f"[+] Recon saved as {record['recon_id']}.")


def run_rdap():
    print("\n========== RDAP LOOKUP ==========\n")
    case = ask_case()
    if not case:
        return
    target = select_domain_target(case)
    if not target:
        return
    print(f"\n[+] Querying RDAP for {target['value']} ...")
    result = rdap_lookup(target["value"])
    record = {"rdap_id": next_id(target["rdap"], "rdap_id", "RDAP"), "target": target["value"],
              "module": "rdap", "module_version": "2.0", "collected_at": now(), "results": result}
    target["rdap"].append(record)
    audit(case, "RDAP_COMPLETED", f"{record['rdap_id']} target={target['value']}")
    store.save(case)
    print(f"[+] RDAP saved as {record['rdap_id']}.")


def sha256_file(filepath):
    digest = hashlib.sha256()
    with open(filepath, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def add_evidence():
    print("\n========== REGISTER EVIDENCE ==========\n")
    case = ask_case()
    if not case:
        return
    raw = input("Path to evidence file: ").strip().strip('"')
    path = Path(raw).expanduser().resolve()
    if not path.is_file():
        print("\n[-] File does not exist.")
        return
    file_hash = sha256_file(path)
    evidence = {"evidence_id": next_id(case["evidence"], "evidence_id", "EVD"), "filename": path.name,
                "path": str(path), "sha256": file_hash, "collected_at": now(), "integrity_status": "UNVERIFIED"}
    case["evidence"].append(evidence)
    audit(case, "EVIDENCE_REGISTERED", f"{evidence['evidence_id']} {path.name}")
    store.save(case)
    print(f"\n[+] Evidence registered: {evidence['evidence_id']}")
    print(f"[+] SHA-256: {file_hash}")


def verify_evidence():
    print("\n========== VERIFY EVIDENCE ==========\n")
    case = ask_case()
    if not case:
        return
    if not case["evidence"]:
        print("\n[-] No evidence registered.")
        return
    for item in case["evidence"]:
        path = Path(item["path"])
        if not path.is_file():
            item["integrity_status"] = "MISSING"
            print(f"{item['evidence_id']}: MISSING")
            continue
        current = sha256_file(path)
        item["integrity_status"] = "INTACT" if current == item["sha256"] else "MODIFIED"
        print(f"{item['evidence_id']}: {item['integrity_status']}")
    audit(case, "EVIDENCE_VERIFIED")
    store.save(case)


def generate_report():
    print("\n========== GENERATE REPORT ==========\n")
    case = ask_case()
    if not case:
        return
    path = write_html_report(case, str(REPORTS_DIR))
    audit(case, "REPORT_GENERATED", str(path))
    store.save(case)
    print(f"\n[+] Report generated: {path}")


def change_status():
    print("\n========== CHANGE CASE STATUS ==========\n")
    case = ask_case()
    if not case:
        return
    print("1. OPEN\n2. CLOSED\n3. ARCHIVED")
    choice = input("Select status: ").strip()
    status = {"1": "OPEN", "2": "CLOSED", "3": "ARCHIVED"}.get(choice)
    if not status:
        print("\n[!] Invalid status.")
        return
    old = case.get("status", "OPEN")
    case["status"] = status
    audit(case, "STATUS_CHANGED", f"{old} -> {status}")
    store.save(case)
    print(f"\n[+] Case status: {status}")


def view_case():
    case = ask_case()
    if case:
        print(json.dumps(case, indent=4, ensure_ascii=False))


def list_cases():
    print("\n========== CASES ==========\n")
    cases = store.list_cases()
    if not cases:
        print("No cases found.")
        return
    for index, case in enumerate(cases, 1):
        print(f"{index}. {case['case_id']} - {case.get('title', '')} [{case.get('status', 'OPEN')}] | targets={len(case.get('targets', []))} evidence={len(case.get('evidence', []))}")


def delete_case():
    print("\n========== DELETE CASE ==========\n")
    case = ask_case()
    if not case:
        return
    print(f"\nCase: {case['case_id']} | {case.get('title', '')} | {case.get('status', '')}")
    print('WARNING: This permanently deletes the JSON case record. Evidence files are not deleted.')
    if input('Type "DELETE" to confirm: ').strip() != "DELETE":
        print("\n[+] Deletion cancelled.")
        return
    store.delete(case["case_id"])
    logging.warning("case=%s action=CASE_DELETED", case["case_id"])
    print(f"\n[+] Case {case['case_id']} deleted.")


def menu():
    setup()
    while True:
        print("""
============================================
      CYBERTRACE 1.0.0
============================================

1.  Create Case
2.  Add Target
3.  Run Passive Recon
4.  Run RDAP Lookup
5.  Register Evidence
6.  Verify Evidence Integrity
7.  Generate HTML Report
8.  Change Case Status
9.  View Case
10. List Cases
11. Delete Case
12. Exit

============================================
""")
        choice = input("Select option: ").strip()
        actions = {"1": create_case, "2": add_target, "3": run_recon, "4": run_rdap, "5": add_evidence,
                   "6": verify_evidence, "7": generate_report, "8": change_status, "9": view_case,
                   "10": list_cases, "11": delete_case}
        if choice == "12":
            print("\nExiting...")
            break
        action = actions.get(choice)
        if action:
            try:
                action()
            except KeyboardInterrupt:
                print("\n[!] Operation cancelled.")
            except Exception as error:
                logging.exception("Unhandled application error")
                print(f"\n[-] Operation failed safely: {error}")
        else:
            print("\n[!] Invalid option.")


if __name__ == "__main__":
    menu()
