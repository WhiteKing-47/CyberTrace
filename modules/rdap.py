import json
import urllib.error
import urllib.request
from datetime import datetime

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
USER_AGENT = "CyberInvestigationOSINT/2.0"
TIMEOUT = 15


def _get_json(url, accept="application/json"):
    request = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return json.loads(response.read().decode("utf-8"))


def get_bootstrap_data():
    return _get_json(IANA_BOOTSTRAP_URL)


def get_tld(domain):
    parts = domain.lower().strip().rstrip(".").split(".")
    return parts[-1] if len(parts) >= 2 else None


def find_rdap_server(domain):
    tld = get_tld(domain)
    if not tld:
        return None
    data = get_bootstrap_data()
    for service in data.get("services", []):
        if len(service) == 2 and tld in service[0] and service[1]:
            return service[1][0]
    return None


def query_rdap(domain):
    server = find_rdap_server(domain)
    if not server:
        return {"error": "No RDAP server found"}
    server = server.rstrip("/")
    url = f"{server}/domain/{domain}"
    try:
        response = _get_json(url, "application/rdap+json")
        return {"query_url": url, "server": server, "response": response}
    except urllib.error.HTTPError as error:
        return {"query_url": url, "server": server, "status": error.code, "error": error.reason}
    except Exception as error:
        return {"query_url": url, "server": server, "error": str(error)}


def extract_event(events, action):
    for event in events:
        if event.get("eventAction") == action:
            return event.get("eventDate")
    return None


def extract_registrar(entities):
    for entity in entities:
        roles = entity.get("roles", [])
        if "registrar" not in roles:
            continue
        registrar = {"handle": entity.get("handle"), "roles": roles}
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2:
            for field in vcard[1]:
                if isinstance(field, list) and len(field) >= 4 and field[0] == "fn":
                    registrar["name"] = field[3]
        return registrar
    return None


def extract_nameservers(nameservers):
    return [item["ldhName"] for item in nameservers if item.get("ldhName")]


def extract_summary(response):
    events = response.get("events", [])
    return {
        "domain": response.get("ldhName"),
        "handle": response.get("handle"),
        "status": response.get("status", []),
        "registration": extract_event(events, "registration"),
        "expiration": extract_event(events, "expiration"),
        "last_changed": extract_event(events, "last changed"),
        "last_rdap_update": extract_event(events, "last update of RDAP database"),
        "registrar": extract_registrar(response.get("entities", [])),
        "nameservers": extract_nameservers(response.get("nameservers", [])),
        "secure_dns": response.get("secureDNS"),
    }


def run(domain):
    collected_at = datetime.now().astimezone().isoformat()
    try:
        server = find_rdap_server(domain)
        if not server:
            return {"schema_version": "2.0", "target": domain, "error": "No RDAP server found", "collected_at": collected_at}
    except Exception as error:
        return {"schema_version": "2.0", "target": domain, "error": str(error), "collected_at": collected_at}

    result = query_rdap(domain)
    if "error" in result:
        return {"schema_version": "2.0", "target": domain, "server": result.get("server"), "query_url": result.get("query_url"), "error": result.get("error"), "status": result.get("status"), "collected_at": collected_at}

    response = result["response"]
    return {
        "schema_version": "2.0",
        "target": domain,
        "collected_at": collected_at,
        "source": "IANA RDAP bootstrap + authoritative RDAP server",
        "server": result.get("server"),
        "query_url": result.get("query_url"),
        "summary": extract_summary(response),
        "raw": response,
    }
