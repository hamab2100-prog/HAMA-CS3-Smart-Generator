"""Safe Smart Cache for reusable engine metadata (never stores APKs or secrets)."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Optional

from analyzer.redactor import redact_object


class SmartCache:
    def __init__(self, cache_dir: Path, ttl_seconds: int = 86_400) -> None:
        self.cache_dir = cache_dir
        self.ttl_seconds = ttl_seconds
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def build_key(apk_sha256: str, engine: str, engine_version: str, analyzer_version: str) -> str:
        raw = f"{analyzer_version}|{engine}|{engine_version}|{apk_sha256}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _path(self, key: str) -> Path:
        safe = "".join(ch for ch in key if ch in "0123456789abcdef")
        return self.cache_dir / f"{safe}.json"

    def get(self, key: str) -> Optional[dict[str, Any]]:
        path = self._path(key)
        if not path.is_file():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        expires_at = float(payload.get("expires_at", 0))
        if time.time() > expires_at:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            return None
        data = payload.get("data")
        return data if isinstance(data, dict) else None

    def put(self, key: str, data: dict[str, Any]) -> None:
        sanitized = redact_object(data)
        payload = {
            "cached_at": time.time(),
            "expires_at": time.time() + self.ttl_seconds,
            "data": sanitized,
        }
        path = self._path(key)
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
