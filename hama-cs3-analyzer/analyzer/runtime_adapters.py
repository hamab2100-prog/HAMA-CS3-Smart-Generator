"""Extensible runtime protocol adapters; planning only, with fail-closed evidence gates."""
from __future__ import annotations

from dataclasses import dataclass
from importlib.metadata import entry_points
from typing import Protocol, Sequence

from analyzer.universal_analysis import (
    Evidence,
    EvidenceConfidence,
    EvidenceKind,
    runtime_confirming_evidence,
)


class RuntimeAdapterSelectionError(ValueError):
    pass


@dataclass(frozen=True)
class RuntimeOperationCandidate:
    capability: str
    protocol: str
    method: str
    path_template: str
    evidence: tuple[Evidence, ...]


class RuntimeAdapter(Protocol):
    name: str

    def supports(self, candidate: RuntimeOperationCandidate) -> bool:
        ...

    def plan(self, candidate: RuntimeOperationCandidate) -> dict[str, object]:
        ...


class HttpRuntimeAdapter:
    """Protocol-neutral HTTP plan for REST/JSON/GraphQL; performs no network requests."""
    name = "runtime.http"

    def supports(self, candidate: RuntimeOperationCandidate) -> bool:
        return candidate.protocol.strip().lower() in {
            "http", "https", "rest", "http-json", "json", "graphql"
        }

    def plan(self, candidate: RuntimeOperationCandidate) -> dict[str, object]:
        method = candidate.method.strip().upper()
        path = candidate.path_template
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            raise RuntimeAdapterSelectionError("Unsupported HTTP method.")
        if (not path.startswith("/") or path.startswith("//") or "\\" in path
                or any(ord(char) < 32 for char in path)
                or any(token in path.lower() for token in ("%2e", "%2f", "%5c"))):
            raise RuntimeAdapterSelectionError("Unsafe or non-relative runtime path.")
        from urllib.parse import urlsplit
        parsed = urlsplit(path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or ".." in parsed.path.split("/"):
            raise RuntimeAdapterSelectionError("Runtime path contains forbidden URI components.")
        return {
            "adapter": self.name,
            "capability": candidate.capability,
            "protocol": candidate.protocol.lower(),
            "method": method,
            "path_template": path,
            "evidence_refs": [
                evidence.locator for evidence in candidate.evidence
                if evidence in runtime_confirming_evidence(
                    CanonicalFinding(
                        capability=candidate.capability,
                        operation="runtime_evidence_check",
                        evidence=candidate.evidence,
                    )
                )
            ],
            "network_requests_performed": 0,
        }


class RuntimeAdapterRegistry:
    def __init__(self, adapters: Sequence[RuntimeAdapter] = ()) -> None:
        self._adapters: dict[str, RuntimeAdapter] = {}
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: RuntimeAdapter) -> None:
        name = getattr(adapter, "name", "")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Runtime adapter name must be non-empty.")
        if name in self._adapters:
            raise ValueError(f"Runtime adapter already registered: {name}")
        if not callable(getattr(adapter, "supports", None)) or not callable(
            getattr(adapter, "plan", None)
        ):
            raise TypeError("Runtime adapter must implement supports() and plan().")
        self._adapters[name] = adapter

    def plan(self, candidates: Sequence[RuntimeOperationCandidate]) -> list[dict[str, object]]:
        plans = []
        for candidate in candidates:
            confirmed = tuple(
                item for item in candidate.evidence
                if item.confidence is EvidenceConfidence.CONFIRMED
                and item.source.strip() and item.locator.strip()
                and item.kind in {
                    EvidenceKind.NETWORK_REQUEST,
                    EvidenceKind.MANUAL_VERIFIED,
                }
            )
            if not confirmed:
                raise RuntimeAdapterSelectionError(
                    f"Runtime operation lacks confirmed evidence: {candidate.capability}"
                )
            selected = [
                adapter for adapter in self._adapters.values()
                if adapter.supports(candidate)
            ]
            if not selected:
                raise RuntimeAdapterSelectionError(
                    f"No runtime adapter supports protocol: {candidate.protocol}"
                )
            plans.extend(adapter.plan(candidate) for adapter in selected)
        return plans

    @property
    def adapter_names(self) -> tuple[str, ...]:
        return tuple(self._adapters)


def load_installed_runtime_adapters() -> list[RuntimeAdapter]:
    """Load extension adapters from the hama_cs3.runtime_adapters entry-point group."""
    loaded = []
    for entry in entry_points(group="hama_cs3.runtime_adapters"):
        factory_or_adapter = entry.load()
        loaded.append(
            factory_or_adapter()
            if isinstance(factory_or_adapter, type)
            else factory_or_adapter
        )
    return loaded


def default_runtime_registry() -> RuntimeAdapterRegistry:
    return RuntimeAdapterRegistry([HttpRuntimeAdapter(), *load_installed_runtime_adapters()])
