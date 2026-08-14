from typing import List, Type
from app.scanners.base import BaseScanner
from app.models.scan import ScanTypeEnum


class ScannerRegistry:
    """Registry mapping scan types to scanner implementations."""

    def __init__(self):
        self._scanners: dict[str, Type[BaseScanner]] = {}
        self._instances: dict[str, BaseScanner] = {}

    def register(self, scanner: Type[BaseScanner]):
        """Register a scanner class."""
        self._scanners[scanner.name] = scanner

    def get(self, name: str) -> BaseScanner:
        """Get or create a scanner instance by name."""
        if name not in self._instances:
            if name not in self._scanners:
                raise ValueError(f"Сканер '{name}' не зарегистрирован")
            self._instances[name] = self._scanners[name]()
        return self._instances[name]

    def get_scanners_for_type(self, scan_type: str) -> List[BaseScanner]:
        """Return list of scanner instances for a given scan type."""
        mapping = {
            ScanTypeEnum.discovery: ["nmap"],
            ScanTypeEnum.fingerprint: ["nmap"],
            ScanTypeEnum.full: ["nmap", "nuclei", "greenbone"],
            ScanTypeEnum.network_scan: ["nmap", "nuclei", "greenbone"],
            ScanTypeEnum.web_scan: ["zap", "nuclei"],
            ScanTypeEnum.host_scan: ["nmap", "nuclei", "greenbone"],
        }
        names = mapping.get(scan_type, ["nmap"])
        return [self.get(n) for n in names if n in self._scanners]

    def list_scanners(self) -> List[str]:
        return list(self._scanners.keys())


def build_registry() -> ScannerRegistry:
    """Build and populate the scanner registry with all available scanners."""
    registry = ScannerRegistry()

    from app.scanners.nmap import NmapScanner
    from app.scanners.nuclei import NucleiScanner
    from app.scanners.trivy import TrivyScanner
    from app.scanners.zap import ZAPScanner
    from app.scanners.greenbone import GreenboneScanner
    from app.scanners.naabu import NaabuScanner
    from app.scanners.httpx_probe import HttpxScanner
    from app.scanners.syft_grype import SyftGrypeScanner

    registry.register(NmapScanner)
    registry.register(NucleiScanner)
    registry.register(TrivyScanner)
    registry.register(ZAPScanner)
    registry.register(GreenboneScanner)
    registry.register(NaabuScanner); registry.register(HttpxScanner); registry.register(SyftGrypeScanner)

    return registry


registry = build_registry()
