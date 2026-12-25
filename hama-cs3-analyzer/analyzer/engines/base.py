from __future__ import annotations

import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.models import EngineRun, EngineStatus


@dataclass
class EngineOutput:
    run: EngineRun
    metadata_updates: Dict[str, Any] = field(default_factory=dict)
    raw_signals: List[Dict[str, Any]] = field(default_factory=list)
    discovered_packages: List[str] = field(default_factory=list)
    discovered_classes: List[str] = field(default_factory=list)
    incomplete_notes: List[str] = field(default_factory=list)


class AnalyzerEngine(ABC):
    name: str
    stage: str

    @abstractmethod
    def detect_version(self) -> Optional[str]:
        """Return installed tool version string, or None if unavailable."""

    @abstractmethod
    def analyze(
        self,
        apk_path: Path,
        work_dir: Path,
        *,
        timeout_seconds: int = 180,
        target_packages: Optional[List[str]] = None,
    ) -> EngineOutput:
        """Execute static analysis (never executes the APK itself)."""

    def unavailable_output(self, reason: str) -> EngineOutput:
        return EngineOutput(
            run=EngineRun(
                engine=self.name,
                version=None,
                status=EngineStatus.UNAVAILABLE,
                stage=self.stage,
                elapsed_ms=0,
                reason=reason,
            ),
            incomplete_notes=[f"{self.name}: UNAVAILABLE ({reason})"],
        )


def find_binary(name: str) -> Optional[str]:
    return shutil.which(name)


def run_bounded(
    cmd: List[str],
    *,
    timeout_seconds: int,
    cwd: Optional[Path] = None,
) -> tuple[int, str, str, int]:
    start = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms
