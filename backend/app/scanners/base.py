from abc import ABC, abstractmethod
from typing import List
from app.models.finding import Finding
from app.models.asset import Asset


class BaseScanner(ABC):
    """Abstract base class for all vulnerability scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique scanner identifier."""
        ...

    @abstractmethod
    async def discover(self, target: str) -> List[Asset]:
        """Discover live hosts in the target range."""
        ...

    @abstractmethod
    async def fingerprint(self, target: str) -> List[Asset]:
        """Fingerprint services and OS on a target."""
        ...

    @abstractmethod
    async def scan(self, target: str, scan_type: str, config: dict | None = None) -> List[Finding]:
        """Run a vulnerability scan and return raw findings."""
        ...

    @abstractmethod
    async def parse_output(self, raw: str) -> List[Finding]:
        """Parse raw scanner output into Finding objects."""
        ...
