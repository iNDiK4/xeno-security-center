import asyncio
import json
import re
import socket
from typing import Optional

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter(prefix="/api/tools", tags=["Инструменты"])


class TargetBody(BaseModel):
    target: str


class DomainBody(BaseModel):
    domain: str


# ─── Port Scanner (real Nmap) ───

@router.post("/port-scan")
async def port_scan(body: TargetBody):
    """Real port scan via nmap subprocess."""
    target = body.target.strip()
    if not target:
        raise HTTPException(400, "Укажите IP-адрес")

    try:
        proc = await asyncio.create_subprocess_exec(
            "nmap", "-sV", "--top-ports", "100", "-T4", target,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        output = stdout.decode("utf-8", errors="replace")
    except asyncio.TimeoutError:
        raise HTTPException(504, "Таймаут сканирования (120 сек)")
    except FileNotFoundError:
        raise HTTPException(500, "Nmap не установлен в контейнере")
    except Exception as e:
        raise HTTPException(500, f"Ошибка Nmap: {e}")

    # Parse nmap output
    ports = []
    for line in output.splitlines():
        m = re.match(r"^(\d+)/(tcp|udp)\s+(\w+)\s+(\S+)\s*(.*)$", line.strip())
        if m:
            ports.append({
                "port": int(m.group(1)),
                "protocol": m.group(2),
                "state": m.group(3),
                "service": m.group(4),
                "version": m.group(5).strip() or None,
            })

    # Host status
    host_up = "Host is up" in output
    os_guess = None
    m = re.search(r"OS details: (.+)", output)
    if m:
        os_guess = m.group(1)

    return {
        "target": target,
        "host_up": host_up,
        "os_guess": os_guess,
        "ports_count": len(ports),
        "ports": ports,
        "raw_summary": output[:2000],
    }


# ─── CVE Lookup (real NVD API) ───

@router.get("/cve/{cve_id}")
async def cve_lookup(cve_id: str):
    """Fetch CVE details from NVD API 2.0."""
    cve_id = cve_id.strip().upper()
    if not re.match(r"^CVE-\d{4}-\d{4,7}$", cve_id):
        raise HTTPException(400, "Неверный формат CVE-ID (пример: CVE-2024-6387)")

    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPStatusError as e:
        raise HTTPException(502, f"NVD API вернул {e.response.status_code}")
    except Exception as e:
        raise HTTPException(502, f"Ошибка NVD API: {e}")

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return {"cve_id": cve_id, "found": False, "message": "CVE не найдена в NVD"}

    v = vulns[0]["cve"]
    metrics = v.get("metrics", {})
    cvss_data = (
        metrics.get("cvssMetricV31", [{}])[0]
        or metrics.get("cvssMetricV30", [{}])[0]
        or metrics.get("cvssMetricV2", [{}])[0]
        or {}
    )
    cvss = cvss_data.get("cvssData", {})

    # EPSS from FIRST.org
    epss = None
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.get(f"https://api.first.org/data/v1/epss?cve={cve_id}")
            if r.status_code == 200:
                epss_data = r.json().get("data", [])
                if epss_data:
                    epss = float(epss_data[0].get("epss", 0))
    except Exception:
        pass

    return {
        "cve_id": cve_id,
        "found": True,
        "title": v.get("descriptions", [{}])[0].get("value", "") if v.get("descriptions") else "",
        "severity": cvss.get("baseSeverity"),
        "cvss_score": cvss.get("baseScore"),
        "cvss_vector": cvss.get("vectorString"),
        "cvss_version": cvss.get("version"),
        "epss": epss,
        "published": v.get("published"),
        "modified": v.get("lastModified"),
        "references": [r.get("url") for r in v.get("references", [])[:10]],
        "weaknesses": [w.get("description", [{}])[0].get("value") for w in v.get("weaknesses", [])[:5] if w.get("description")],
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


# ─── SSL Check (real TLS handshake) ───

@router.post("/ssl-check")
async def ssl_check(body: DomainBody):
    """Check SSL/TLS certificate via real TLS connection."""
    domain = body.domain.strip()
    if not domain:
        raise HTTPException(400, "Укажите домен")

    import ssl
    import datetime

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
                proto = tls.version()
                cipher = tls.cipher()

        not_after = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        not_before = datetime.datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
        now = datetime.datetime.utcnow()
        days_left = (not_after - now).days

        return {
            "domain": domain,
            "valid": True,
            "protocol": proto,
            "cipher": cipher[0] if cipher else None,
            "subject": dict(x[0] for x in cert.get("subject", ())),
            "issuer": dict(x[0] for x in cert.get("issuer", ())),
            "not_before": cert["notBefore"],
            "not_after": cert["notAfter"],
            "days_left": days_left,
            "expired": days_left < 0,
            "expires_soon": 0 <= days_left <= 30,
            "san": cert.get("subjectAltName", []),
        }
    except ssl.SSLCertVerificationError as e:
        raise HTTPException(400, f"Сертификат невалиден: {e}")
    except socket.gaierror:
        raise HTTPException(400, f"Домен не резолвится: {domain}")
    except (socket.timeout, ConnectionRefusedError):
        raise HTTPException(400, f"Порт 443 не отвечает на {domain}")
    except Exception as e:
        raise HTTPException(500, f"Ошибка SSL-проверки: {e}")


# ─── DNS Lookup ───

@router.post("/dns")
async def dns_lookup(body: DomainBody):
    """DNS lookup: A, AAAA, MX, NS, TXT records."""
    domain = body.domain.strip()
    if not domain:
        raise HTTPException(400, "Укажите домен")

    records = {}

    async def resolve(qtype: str):
        try:
            proc = await asyncio.create_subprocess_exec(
                "python", "-c",
                f"import dns.resolver; r=dns.resolver.resolve('{domain}', '{qtype}'); print('\\n'.join(str(x) for x in r))",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            return stdout.decode().strip().splitlines()
        except Exception:
            return []

    try:
        import dns.resolver  # noqa
    except ImportError:
        # Fallback to socket-based lookups
        try:
            records["A"] = [r[4][0] for r in socket.getaddrinfo(domain, None, socket.AF_INET)]
        except Exception:
            records["A"] = []
        try:
            records["AAAA"] = [r[4][0] for r in socket.getaddrinfo(domain, None, socket.AF_INET6)]
        except Exception:
            records["AAAA"] = []
        return {"domain": domain, "records": records}

    records["A"] = await resolve("A")
    records["AAAA"] = await resolve("AAAA")
    records["MX"] = await resolve("MX")
    records["NS"] = await resolve("NS")
    records["TXT"] = await resolve("TXT")
    records["CNAME"] = await resolve("CNAME")

    return {"domain": domain, "records": records}


# ─── Subdomain Finder (real crt.sh) ───

@router.post("/subdomains")
async def find_subdomains(body: DomainBody):
    """Find subdomains via Certificate Transparency log (crt.sh)."""
    domain = body.domain.strip().lower()
    if not domain:
        raise HTTPException(400, "Укажите домен")

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                f"https://crt.sh/?q=%25.{domain}&output=json",
                headers={"User-Agent": "XENO-Security/1.0"},
            )
            if resp.status_code != 200:
                raise HTTPException(502, f"crt.sh вернул {resp.status_code}")
            data = resp.json()
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"Ошибка crt.sh: {e}")

    subdomains = set()
    for entry in data:
        name = entry.get("name_value", "")
        for sub in name.splitlines():
            sub = sub.strip().lower()
            if sub.endswith(f".{domain}") or sub == domain:
                subdomains.add(sub)

    return {
        "domain": domain,
        "count": len(subdomains),
        "subdomains": sorted(subdomains)[:200],
    }
