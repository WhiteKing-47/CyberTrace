import ipaddress
import re
from urllib.parse import urlparse

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def validate_case_id(value: str) -> str:
    value = value.strip()
    if not CASE_ID_RE.fullmatch(value):
        raise ValueError("Case ID must be 1-32 chars: letters, numbers, _ or -.")
    return value


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if not value or len(value) > 253 or "/" in value or " " in value:
        raise ValueError("Invalid domain name.")
    try:
        ascii_domain = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid domain name.") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not label or len(label) > 63 for label in labels):
        raise ValueError("A domain must contain at least two labels.")
    if any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels):
        raise ValueError("Invalid domain label.")
    return ascii_domain


def validate_ip(value: str) -> str:
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError("Invalid IPv4/IPv6 address.") from exc


def validate_email(value: str) -> str:
    value = value.strip()
    if len(value) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        raise ValueError("Invalid email address.")
    return value.lower()


def validate_username(value: str) -> str:
    value = value.strip()
    if not USERNAME_RE.fullmatch(value):
        raise ValueError("Username must be 1-64 chars: letters, numbers, ., _, or -.")
    return value


def validate_url(value: str) -> str:
    value = value.strip()
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must include http:// or https:// and a hostname.")
    if any(ch.isspace() for ch in value):
        raise ValueError("URL must not contain whitespace.")
    return value


def validate_target(target_type: str, value: str) -> str:
    target_type = target_type.strip().lower()
    if target_type == "domain":
        return normalize_domain(value)
    if target_type == "ip":
        return validate_ip(value)
    if target_type == "email":
        return validate_email(value)
    if target_type == "username":
        return validate_username(value)
    if target_type == "url":
        return validate_url(value)
    raise ValueError("Unsupported target type.")
