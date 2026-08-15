import asyncio
import logging
import xmltodict
import re
from typing import List

from app.scanners.base import BaseScanner
from app.models.asset import Asset
from app.models.finding import Finding, SeverityEnum
from app.scanners.base import communicate_cancellable, ScannerCancelled

logger = logging.getLogger(__name__)


async def _run_nmap(args: list[str], timeout: int = 300, callback=None) -> str:
    """Run nmap as subprocess and return stdout."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "nmap", *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await communicate_cancellable(proc,timeout=timeout,callback=callback)
        if stderr:
            logger.warning(f"Nmap stderr: {stderr.decode()[:500]}")
        return stdout.decode("utf-8", errors="replace")
    except ScannerCancelled:
        raise
    except asyncio.TimeoutError:
        logger.error(f"Nmap timeout after {timeout}s")
        return ""
    except FileNotFoundError:
        logger.error("Nmap binary not found in container")
        return ""
    except Exception as e:
        logger.error(f"Nmap error: {e}")
        return ""


class NmapScanner(BaseScanner):
    name = "nmap"

    async def discover(self, target: str) -> List[Asset]:
        """Host discovery with ping sweep (-sn)."""
        assets = []
        # Multi-probe discovery: ARP on local L2 plus ICMP and common TCP ports.
        out = await _run_nmap(["-sn", "-n", "-PR", "-PE", "-PP", "-PS22,53,80,135,139,443,445,3389,8000,8080,25565", "-PA80,443,3389", "--reason", "-oX", "-", target], timeout=420,callback=self.cancellation_callback)
        if not out:
            return assets
        try:
            data = xmltodict.parse(out)
            hosts = data.get("nmaprun", {}).get("host", [])
            if isinstance(hosts, dict):
                hosts = [hosts]
            for host in hosts:
                addr = host.get("address", {})
                if isinstance(addr, list):
                    addr = addr[0] if addr else {}
                ip = addr.get("@addr", "")
                if not ip:
                    continue
                hostname = ""
                hostname_block = host.get("hostnames") or {}
                if not isinstance(hostname_block, dict): hostname_block = {}
                hostnames = hostname_block.get("hostname", [])
                if isinstance(hostnames, dict):
                    hostnames = [hostnames]
                for hn in hostnames:
                    if hn.get("@name"):
                        hostname = hn["@name"]
                        break
                mac = addr.get("@addr", "") if addr.get("@addrtype") == "mac" else ""
                # find mac in list form
                if isinstance(host.get("address"), list):
                    for a in host["address"]:
                        if a.get("@addrtype") == "mac":
                            mac = a.get("@addr", "")
                status = host.get("status", {}) or {}
                vendor = ""
                addresses = host.get("address", [])
                if not isinstance(addresses, list): addresses = [addresses]
                for a in addresses:
                    if a.get("@addrtype") == "mac": vendor = a.get("@vendor", "")
                assets.append(Asset(
                    ip_address=ip,
                    hostname=hostname,
                    mac_address=mac or None,
                    tags={"discovery_reason": status.get("@reason", "unknown"), "vendor": vendor, "source": "nmap-multiprobe"},
                ))
        except Exception as e:
            logger.error(f"Nmap discover parse error: {e}")
        return assets

    async def fingerprint(self, target: str) -> List[Asset]:
        """Service/OS fingerprinting (-sV -O)."""
        assets = []
        out = await _run_nmap(["-Pn", "-sV", "-O", "--osscan-guess", "--top-ports", "1000", "--reason", "-oX", "-", target], timeout=900,callback=self.cancellation_callback)
        if not out:
            return assets
        try:
            data = xmltodict.parse(out)
            hosts = data.get("nmaprun", {}).get("host", [])
            if isinstance(hosts, dict):
                hosts = [hosts]
            for host in hosts:
                addr = host.get("address", {})
                if isinstance(addr, list):
                    addr = addr[0] if addr else {}
                ip = addr.get("@addr", "")
                if not ip:
                    continue
                os_guess = None
                os_cpe = None
                osmatch = host.get("os", {}).get("osmatch", [])
                if isinstance(osmatch, dict):
                    osmatch = [osmatch]
                if osmatch:
                    os_guess = osmatch[0].get("@name")
                    osclass = osmatch[0].get("osclass", [])
                    if isinstance(osclass, dict):
                        osclass = [osclass]
                    for oc in osclass:
                        if oc.get("@cpe"):
                            os_cpe = oc["@cpe"]
                            break
                hostname = ""
                hostname_block = host.get("hostnames") or {}
                if not isinstance(hostname_block, dict): hostname_block = {}
                hostnames = hostname_block.get("hostname", [])
                if isinstance(hostnames, dict):
                    hostnames = [hostnames]
                for hn in hostnames:
                    if hn.get("@name"):
                        hostname = hn["@name"]
                        break
                mac = ""
                if isinstance(host.get("address"), list):
                    for a in host["address"]:
                        if a.get("@addrtype") == "mac":
                            mac = a.get("@addr", "")
                discovered_services = []
                ports = host.get("ports", {}).get("port", [])
                if isinstance(ports, dict): ports = [ports]
                for p in ports:
                    if (p.get("state", {}) or {}).get("@state") != "open": continue
                    svc = p.get("service", {}) or {}
                    discovered_services.append({
                        "port": int(p.get("@portid", 0)), "protocol": p.get("@protocol", "tcp"),
                        "service": svc.get("@name", "unknown"), "product": svc.get("@product"),
                        "version": svc.get("@version"), "cpe": svc.get("@cpe")
                    })
                assets.append(Asset(
                    ip_address=ip,
                    hostname=hostname,
                    mac_address=mac or None,
                    os_guess=os_guess,
                    os_cpe=os_cpe,
                    tags={"source": "nmap-fingerprint", "services": discovered_services, "service_inventory_complete": True},
                ))
        except Exception as e:
            logger.error(f"Nmap fingerprint parse error: {e}")
        return assets

    async def scan(self, target: str, scan_type: str, config: dict | None = None) -> List[Finding]:
        """Thorough TCP audit plus bounded UDP coverage and safe NSE checks."""
        findings = []
        config = config or {}
        ports = config.get("ports", "1-65535")
        tcp_args = ["-Pn", "-sS", "-sV", "--version-all", "--script=default,safe,vuln", "--script-timeout", "90s", "-T4", "-p", ports, "-oX", "-", target]
        tcp_out = await _run_nmap(tcp_args, timeout=int(config.get("timeout", 2700)),callback=self.cancellation_callback)
        if tcp_out: findings.extend(await self.parse_output(tcp_out))
        if config.get("udp", True):
            udp_out = await _run_nmap(["-Pn", "-sU", "-sV", "--version-light", "--top-ports", str(config.get("udp_top_ports", 200)), "-T4", "-oX", "-", target], timeout=1200,callback=self.cancellation_callback)
            if udp_out: findings.extend(await self.parse_output(udp_out))
        for f in findings:
            f.scanner_engine = self.name
        return findings

    async def parse_output(self, raw: str) -> List[Finding]:
        findings = []
        if not raw:
            return findings
        try:
            data = xmltodict.parse(raw)
            hosts = data.get("nmaprun", {}).get("host", [])
            if isinstance(hosts, dict):
                hosts = [hosts]
            for host in hosts:
                addr = host.get("address", {})
                if isinstance(addr, list):
                    addr = addr[0] if addr else {}
                ip = addr.get("@addr", "")
                ports = host.get("ports", {}).get("port", [])
                if isinstance(ports, dict):
                    ports = [ports]
                for port in ports:
                    port_id = port.get("@portid", "")
                    proto = port.get("@protocol", "tcp")
                    state = port.get("state", {}).get("@state", "")
                    if state != "open":
                        continue
                    service = port.get("service", {}) or {}
                    name = service.get("@name", "unknown")
                    version = service.get("@version", "")
                    product = service.get("@product", "")
                    title = f"Открытый порт {port_id}/{proto}: {name}"
                    if product:
                        title += f" ({product} {version})".strip()
                    desc = f"Обнаружен открытый порт {port_id}/{proto}"
                    if product:
                        desc += f" с сервисом {product} {version}"
                    cpe = service.get("@cpe", "")
                    findings.append(Finding(
                        title=title,
                        description=desc,
                        severity=SeverityEnum.info,
                        cpe=cpe or None,
                        scanner_engine=self.name,
                        scanner_confidence=0.9,
                    ))
                    scripts = port.get("script", [])
                    if isinstance(scripts, dict):
                        scripts = [scripts]
                    for script in scripts:
                        if not isinstance(script, dict):
                            continue
                        script_id = script.get("@id", "")
                        if "vuln" in script_id or "vulns" in script_id:
                            output = script.get("@output", "")
                            cve_ids = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", output, re.I)))
                            scores = [float(v) for v in re.findall(r"CVE-\d{4}-\d{4,7}\s+([0-9]+(?:\.[0-9]+)?)", output, re.I)]
                            max_score = max(scores) if scores else None
                            severity = SeverityEnum.critical if max_score and max_score >= 9 else SeverityEnum.high if max_score and max_score >= 7 else SeverityEnum.medium
                            findings.append(Finding(
                                title=f"Уязвимость скриптом NSE: {script_id}",
                                description=output[:2000],
                                severity=severity,
                                cvss_score=max_score,
                                cve_ids=cve_ids or None,
                                evidence=output[:5000],
                                scanner_engine=self.name,
                                scanner_confidence=0.7,
                            ))
        except Exception as e:
            logger.error(f"Nmap parse error: {e}")
        return findings
