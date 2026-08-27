import json
import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime
from time import monotonic

USER_AGENT = "CyberInvestigationOSINT/2.0"
TIMEOUT = 10


def resolve_ips(domain):
    addresses = set()
    try:
        results = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
        for result in results:
            addresses.add(result[4][0])
        return sorted(addresses)
    except socket.gaierror as error:
        return {"error": str(error)}


def collect_dns(domain):
    try:
        import dns.resolver
    except ImportError:
        return {"error": "dnspython is not installed"}

    resolver = dns.resolver.Resolver()
    resolver.timeout = TIMEOUT
    resolver.lifetime = TIMEOUT
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
    results = {}
    for record_type in record_types:
        try:
            answers = resolver.resolve(domain, record_type)
            values = []
            for answer in answers:
                if record_type == "MX":
                    values.append({"preference": answer.preference, "exchange": str(answer.exchange).rstrip(".")})
                else:
                    values.append(str(answer).rstrip("."))
            results[record_type] = values
        except dns.resolver.NXDOMAIN:
            results[record_type] = {"error": "NXDOMAIN"}
        except dns.resolver.NoAnswer:
            results[record_type] = {"error": "NO_ANSWER"}
        except dns.resolver.NoNameservers as error:
            results[record_type] = {"error": f"NO_NAMESERVERS: {error}"}
        except Exception as error:
            results[record_type] = {"error": str(error)}
    return results


def _request(url, max_bytes=100000):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            content = response.read(max_bytes)
            return {"url": url, "status": response.status, "headers": dict(response.headers), "content": content}
    except urllib.error.HTTPError as error:
        return {"url": url, "status": error.code, "headers": dict(error.headers), "content": b""}
    except Exception as error:
        return {"url": url, "error": str(error)}


def collect_http(domain):
    result = _request(f"https://{domain}", max_bytes=0)
    result.pop("content", None)
    return result


def collect_tls(domain):
    result = {"domain": domain}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=TIMEOUT) as connection:
            with context.wrap_socket(connection, server_hostname=domain) as secure:
                certificate = secure.getpeercert()
                result.update({
                    "tls_version": secure.version(),
                    "cipher": secure.cipher(),
                    "subject": certificate.get("subject"),
                    "issuer": certificate.get("issuer"),
                    "serial_number": certificate.get("serialNumber"),
                    "not_before": certificate.get("notBefore"),
                    "not_after": certificate.get("notAfter"),
                })
    except Exception as error:
        result["error"] = str(error)
    return result


def fetch_public_file(domain, path):
    result = _request(f"https://{domain}/{path.lstrip('/')}", max_bytes=100000)
    content = result.pop("content", b"")
    if content:
        result["content"] = content.decode("utf-8", errors="replace")
    return result


def collect_crtsh(domain):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    result = _request(url, max_bytes=2_000_000)
    if "error" in result:
        return {"error": result["error"]}
    content = result.get("content", b"")
    try:
        data = json.loads(content.decode("utf-8"))
    except Exception as error:
        return {"error": f"Invalid crt.sh response: {error}"}
    names = set()
    for certificate in data:
        for name in str(certificate.get("name_value", "")).splitlines():
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if name == domain or name.endswith("." + domain):
                names.add(name)
    return sorted(names)


def run(domain):
    started = monotonic()
    collected_at = datetime.now().astimezone().isoformat()
    result = {
        "schema_version": "2.0",
        "target": domain,
        "collected_at": collected_at,
        "user_agent": USER_AGENT,
        "scope_note": "Passive/public information collection only.",
    }
    result["ips"] = resolve_ips(domain)
    result["dns"] = collect_dns(domain)
    result["http"] = collect_http(domain)
    result["tls"] = collect_tls(domain)
    result["robots_txt"] = fetch_public_file(domain, "robots.txt")
    result["security_txt"] = fetch_public_file(domain, ".well-known/security.txt")
    result["certificate_transparency"] = collect_crtsh(domain)
    result["duration_seconds"] = round(monotonic() - started, 3)
    return result
