from abc import ABC, abstractmethod
import asyncio
from typing import List
from app.models.finding import Finding
from app.models.asset import Asset

class ScannerSkipped(RuntimeError):
    """The engine is healthy but not applicable to the supplied target/config."""

class ScannerExecutionError(RuntimeError):
    """The engine attempted work but could not produce a trustworthy result."""

class ScannerCancelled(RuntimeError):
    """The operator cancelled a running scanner process."""

async def communicate_cancellable(proc, *, timeout:int, callback=None, input_data:bytes|None=None, poll_seconds:float=2):
    """Wait for a child process while enforcing timeout and cooperative cancellation."""
    task=asyncio.create_task(proc.communicate(input=input_data))
    deadline=asyncio.get_running_loop().time()+timeout
    try:
        while True:
            remaining=deadline-asyncio.get_running_loop().time()
            if remaining<=0: raise asyncio.TimeoutError
            done,_=await asyncio.wait({task},timeout=min(poll_seconds,remaining))
            if task in done:return task.result()
            if callback and await callback(0,"") is False:
                proc.terminate()
                try:await asyncio.wait_for(task,timeout=5)
                except asyncio.TimeoutError:proc.kill();await task
                raise ScannerCancelled("Задача отменена оператором")
    except asyncio.CancelledError:
        if proc.returncode is None:proc.kill()
        await task
        raise
    except asyncio.TimeoutError:
        if proc.returncode is None:proc.kill()
        await task
        raise


class BaseScanner(ABC):
    """Abstract base class for all vulnerability scanners."""
    artifact_bytes: bytes | None = None
    artifact_extension: str = "txt"
    artifact_content_type: str = "text/plain"
    cancellation_callback = None

    def reset_artifact(self):
        self.artifact_bytes = None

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
