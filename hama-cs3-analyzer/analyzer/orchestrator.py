"""Adaptive 5-engine APK analysis orchestrator covering internal stages A through F."""

from __future__ import annotations

import shutil
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer import __version__
from analyzer.cache import SmartCache
from analyzer.content_classifier import (
    classify_signals,
    summarize_content_domains,
    summarize_playback,
)
from analyzer.engines.aapt2_engine import Aapt2Engine
from analyzer.engines.androguard_engine import AndroguardEngine
from analyzer.engines.apktool_engine import ApktoolEngine
from analyzer.engines.base import AnalyzerEngine, EngineOutput
from analyzer.engines.jadx_engine import JadxEngine
from analyzer.engines.zip_engine import ZipAnalyzerEngine
from analyzer.envelope import DEFAULT_MAX_PLAINTEXT_SIZE, HARD_POLICY_MAX_DEK_SIZE, MIN_ZIP_EOCD_BYTES
from analyzer.models import (
    AnalysisReport,
    ApkMetadata,
    CoverageMetrics,
    EngineRun,
    EngineStatus,
)
from analyzer.redactor import redact_text
from analyzer.relationship_mapper import build_relationships

_STAGE_WEIGHTS = {
    "A_INITIAL_INSPECTION": 25.0,
    "B_STRUCTURAL_ANALYSIS": 30.0,
    "C_TARGETED_DECOMPILATION": 25.0,
    "D_PLAYBACK_ANALYSIS": 10.0,
    "E_RELATIONSHIP_MAPPING": 10.0,
}


def _build_evidence_completeness(content_summary: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize discovered application-domain evidence separately from pipeline completion."""
    tracked_domains = (
        "LIVE_TV", "CHANNELS", "CATEGORIES", "MOVIES",
        "SERIES", "EPISODES", "SEARCH", "DETAILS",
    )
    statuses = {
        domain: str((content_summary.get(domain) or {}).get("status", "UNKNOWN")).upper()
        for domain in tracked_domains
    }
    confirmed = sum(status == "CONFIRMED" for status in statuses.values())
    inferred = sum(status == "INFERRED" for status in statuses.values())
    unknown = len(tracked_domains) - confirmed - inferred
    return {
        "tracked_domain_count": len(tracked_domains),
        "confirmed_domain_count": confirmed,
        "inferred_domain_count": inferred,
        "unknown_domain_count": unknown,
        "confirmed_domain_coverage_pct": round(confirmed / len(tracked_domains) * 100.0, 1),
        "domain_statuses": statuses,
        "interpretation": (
            "Application feature evidence is independent of pipeline stage completion; "
            "INFERRED and UNKNOWN domains are not confirmed provider operations."
        ),
    }


class AdaptiveApkOrchestrator:
    """Executes:
    1. Initial Triage (ZIP Analyzer — always runs first)
    2. Engine Selection (skips unneeded heavy stages if APK fails integrity or lacks DEX)
    3. Parallel Analysis (AAPT2 + Androguard + Apktool when available)
    4. Targeted Decompilation (JADX focused on discovered packages)
    5. Cross-Engine Comparison & Fallback Logging
    6. Result Consolidation & Honest Coverage Calculation
    """

    def __init__(
        self,
        *,
        cache: Optional[SmartCache] = None,
        engines: Optional[Dict[str, AnalyzerEngine]] = None,
        max_workers: int = 3,
        max_file_size_bytes: int = DEFAULT_MAX_PLAINTEXT_SIZE,
    ) -> None:
        if isinstance(max_file_size_bytes, bool) or not isinstance(max_file_size_bytes, int):
            raise ValueError("max_file_size_bytes must be an integer.")
        if not (MIN_ZIP_EOCD_BYTES <= max_file_size_bytes <= HARD_POLICY_MAX_DEK_SIZE):
            raise ValueError("max_file_size_bytes must be within 22 bytes..1 GiB.")
        self.cache = cache
        self.max_workers = max(1, min(max_workers, 4))
        self.max_file_size_bytes = max_file_size_bytes
        self.engines: Dict[str, AnalyzerEngine] = engines or {
            "ZIP_ANALYZER": ZipAnalyzerEngine(max_file_size_bytes=max_file_size_bytes),
            "AAPT2": Aapt2Engine(),
            "ANDROGUARD": AndroguardEngine(),
            "APKTOOL": ApktoolEngine(),
            "JADX": JadxEngine(),
        }

    def probe_engines(self) -> Dict[str, Optional[str]]:
        return {name: eng.detect_version() for name, eng in self.engines.items()}

    def _run_with_cache(
        self,
        engine: AnalyzerEngine,
        apk_path: Path,
        apk_sha256: str,
        work_dir: Path,
        *,
        target_packages: Optional[List[str]] = None,
    ) -> EngineOutput:
        version = engine.detect_version()
        if version and self.cache and apk_sha256 and not target_packages:
            key = self.cache.build_key(apk_sha256, engine.name, version, __version__)
            cached = self.cache.get(key)
            if cached:
                run = EngineRun(
                    engine=engine.name,
                    version=version,
                    status=EngineStatus.PASS,
                    stage=engine.stage,
                    elapsed_ms=0,
                    cache_hit=True,
                    stats=cached.get("stats", {}),
                )
                return EngineOutput(
                    run=run,
                    metadata_updates=cached.get("metadata_updates", {}),
                    raw_signals=cached.get("raw_signals", []),
                    discovered_packages=cached.get("discovered_packages", []),
                    discovered_classes=cached.get("discovered_classes", []),
                    incomplete_notes=cached.get("incomplete_notes", []),
                )

        output = engine.analyze(apk_path, work_dir, target_packages=target_packages)
        if output.run.status == EngineStatus.PASS and version and self.cache and apk_sha256 and not target_packages:
            key = self.cache.build_key(apk_sha256, engine.name, version, __version__)
            self.cache.put(
                key,
                {
                    "stats": output.run.stats,
                    "metadata_updates": output.metadata_updates,
                    "raw_signals": output.raw_signals,
                    "discovered_packages": output.discovered_packages,
                    "discovered_classes": output.discovered_classes,
                    "incomplete_notes": output.incomplete_notes,
                },
            )
        return output

    def analyze(self, apk_path: Path, *, job_id: Optional[str] = None, mode: str = "ADAPTIVE") -> AnalysisReport:
        resolved_job_id = job_id or str(uuid.uuid4())
        work_dir = Path(tempfile.mkdtemp(prefix=f"hama_cs3_c_{resolved_job_id[:8]}_"))
        engine_runs: List[EngineRun] = []
        raw_signals: List[Dict[str, Any]] = []
        incomplete_items: List[str] = []
        warnings: List[str] = []
        discovered_packages: set[str] = set()
        discovered_classes: set[str] = set()
        merged_meta: Dict[str, Any] = {"sha256": "", "size_bytes": 0}

        try:
            # --- Stage 1: Initial Triage (ZIP Analyzer) ---
            zip_out = self.engines["ZIP_ANALYZER"].analyze(apk_path, work_dir)
            engine_runs.append(zip_out.run)
            merged_meta.update(zip_out.metadata_updates)
            raw_signals.extend(zip_out.raw_signals)
            incomplete_items.extend(zip_out.incomplete_notes)
            warnings.append("APK signature detection checks signing structures only; cryptographic certificate/signature verification is not performed.")

            apk_sha256 = str(merged_meta.get("sha256", ""))
            can_continue = zip_out.run.status == EngineStatus.PASS
            has_dex = int(merged_meta.get("dex_count", 0)) > 0

            if not can_continue:
                warnings.append("Initial ZIP/APK triage failed; downstream engines skipped to avoid invalid work.")
                for skipped_name in ("AAPT2", "ANDROGUARD", "APKTOOL", "JADX"):
                    eng = self.engines[skipped_name]
                    engine_runs.append(
                        EngineRun(
                            engine=skipped_name,
                            version=eng.detect_version(),
                            status=EngineStatus.SKIPPED,
                            stage=eng.stage,
                            reason="Skipped because ZIP_ANALYZER triage failed.",
                        )
                    )
            else:
                # --- Stage 2 & 3: Parallel Analysis (AAPT2 + Androguard + Apktool) ---
                parallel_outputs: Dict[str, EngineOutput] = {}
                with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
                    futures = {
                        pool.submit(
                            self._run_with_cache,
                            self.engines[name],
                            apk_path,
                            apk_sha256,
                            work_dir,
                        ): name
                        for name in ("AAPT2", "ANDROGUARD", "APKTOOL")
                    }
                    for fut in as_completed(futures):
                        name = futures[fut]
                        try:
                            out = fut.result()
                        except Exception as ex:
                            eng = self.engines[name]
                            out = EngineOutput(
                                run=EngineRun(
                                    engine=name,
                                    version=eng.detect_version(),
                                    status=EngineStatus.FAIL,
                                    stage=eng.stage,
                                    reason=redact_text(f"Unhandled engine exception: {ex}"),
                                ),
                                incomplete_notes=[f"{name} crashed with unhandled exception."],
                            )
                        parallel_outputs[name] = out
                        engine_runs.append(out.run)
                        raw_signals.extend(out.raw_signals)
                        incomplete_items.extend(out.incomplete_notes)
                        discovered_packages.update(out.discovered_packages)
                        discovered_classes.update(out.discovered_classes)
                        for k, v in out.metadata_updates.items():
                            if v and (k not in merged_meta or not merged_meta[k]):
                                merged_meta[k] = v

                # Cross-engine fallback logging (never hides failures!)
                if parallel_outputs["AAPT2"].run.status in (EngineStatus.FAIL, EngineStatus.UNAVAILABLE):
                    if parallel_outputs["ANDROGUARD"].run.status == EngineStatus.PASS:
                        parallel_outputs["AAPT2"].run.fallback_used = "ANDROGUARD"
                        warnings.append("AAPT2 unavailable/failed; manifest metadata fell back to ANDROGUARD.")
                    elif parallel_outputs["APKTOOL"].run.status == EngineStatus.PASS:
                        parallel_outputs["AAPT2"].run.fallback_used = "APKTOOL"
                        warnings.append("AAPT2 unavailable/failed; manifest metadata fell back to APKTOOL.")
                if parallel_outputs["ANDROGUARD"].run.status in (EngineStatus.FAIL, EngineStatus.UNAVAILABLE):
                    if parallel_outputs["APKTOOL"].run.status == EngineStatus.PASS:
                        parallel_outputs["ANDROGUARD"].run.fallback_used = "APKTOOL"
                        warnings.append("ANDROGUARD unavailable/failed; structural DEX/Smali fell back to APKTOOL.")

                # --- Stage 4: Adaptive Targeted Decompilation (JADX) ---
                if not has_dex:
                    jadx_eng = self.engines["JADX"]
                    engine_runs.append(
                        EngineRun(
                            engine="JADX",
                            version=jadx_eng.detect_version(),
                            status=EngineStatus.SKIPPED,
                            stage=jadx_eng.stage,
                            reason="No classes*.dex files detected; targeted JADX decompilation skipped adaptively.",
                        )
                    )
                    warnings.append("No DEX bytecode found in archive; resource-only or split APK suspected.")
                else:
                    # Androguard provides exact app classes; JADX can decompile only these classes.
                    target_classes = sorted(c for c in discovered_classes if c)[:120]
                    jadx_out = self._run_with_cache(
                        self.engines["JADX"],
                        apk_path,
                        apk_sha256,
                        work_dir,
                        target_packages=target_classes or None,
                    )
                    engine_runs.append(jadx_out.run)
                    raw_signals.extend(jadx_out.raw_signals)
                    incomplete_items.extend(jadx_out.incomplete_notes)
                    discovered_classes.update(jadx_out.discovered_classes)

            # --- Stage 5 & 6: Classification, Relationship Mapping & Coverage ---
            findings = classify_signals(raw_signals)
            relationships = build_relationships(findings)
            content_summary = summarize_content_domains(findings)
            playback_summary = summarize_playback(findings, list(merged_meta.get("libraries", [])))

            available = [r.engine for r in engine_runs if r.status in (EngineStatus.PASS, EngineStatus.SKIPPED)]
            unavailable = [r.engine for r in engine_runs if r.status == EngineStatus.UNAVAILABLE]
            failed = [r.engine for r in engine_runs if r.status == EngineStatus.FAIL]

            completed_stages: List[str] = []
            incomplete_stages: List[str] = []

            if zip_out.run.status == EngineStatus.PASS:
                completed_stages.append("A_INITIAL_INSPECTION")
            else:
                incomplete_stages.append("A_INITIAL_INSPECTION")

            b_pass = any(
                r.stage == "B_STRUCTURAL_ANALYSIS" and r.status == EngineStatus.PASS
                for r in engine_runs
            )
            if b_pass:
                completed_stages.append("B_STRUCTURAL_ANALYSIS")
            else:
                incomplete_stages.append("B_STRUCTURAL_ANALYSIS")

            c_pass = any(
                r.engine == "JADX" and r.status == EngineStatus.PASS
                for r in engine_runs
            )
            if c_pass:
                completed_stages.append("C_TARGETED_DECOMPILATION")
            else:
                incomplete_stages.append("C_TARGETED_DECOMPILATION")

            if playback_summary["evidence_count"] > 0:
                completed_stages.append("D_PLAYBACK_ANALYSIS")
            else:
                incomplete_stages.append("D_PLAYBACK_ANALYSIS")

            if relationships:
                completed_stages.append("E_RELATIONSHIP_MAPPING")
            else:
                incomplete_stages.append("E_RELATIONSHIP_MAPPING")

            earned = sum(_STAGE_WEIGHTS[s] for s in completed_stages)
            total_w = sum(_STAGE_WEIGHTS.values())
            coverage_pct = round((earned / total_w) * 100.0, 1)

            evidence_completeness = _build_evidence_completeness(content_summary)
            coverage = CoverageMetrics(
                completed_stages=completed_stages,
                incomplete_stages=incomplete_stages,
                available_engines=available,
                unavailable_engines=unavailable,
                failed_engines=failed,
                coverage_pct=coverage_pct,
                formula="sum(weight(stage) for stage in completed_stages) / 100.0 * 100",
                evidence_completeness=evidence_completeness,
            )

            if unavailable:
                incomplete_items.append(
                    f"External engines unavailable in current environment: {', '.join(unavailable)}."
                )

            apk_meta = ApkMetadata(
                sha256=str(merged_meta.get("sha256", "")),
                size_bytes=int(merged_meta.get("size_bytes", 0)),
                package_name=merged_meta.get("package_name"),
                version_name=merged_meta.get("version_name"),
                version_code=merged_meta.get("version_code"),
                app_label=merged_meta.get("app_label"),
                min_sdk=merged_meta.get("min_sdk"),
                target_sdk=merged_meta.get("target_sdk"),
                dex_count=int(merged_meta.get("dex_count", 0)),
                native_abis=list(merged_meta.get("native_abis", [])),
                has_manifest=bool(merged_meta.get("has_manifest", False)),
                has_resources_arsc=bool(merged_meta.get("has_resources_arsc", False)),
                is_signed=bool(merged_meta.get("is_signed", False)),
                entry_count=int(merged_meta.get("entry_count", 0)),
                uncompressed_bytes=int(merged_meta.get("uncompressed_bytes", 0)),
                permissions=list(merged_meta.get("permissions", [])),
                activities=list(merged_meta.get("activities", [])),
                services=list(merged_meta.get("services", [])),
                receivers=list(merged_meta.get("receivers", [])),
                providers=list(merged_meta.get("providers", [])),
                libraries=list(merged_meta.get("libraries", [])),
            )

            return AnalysisReport(
                analyzer_version=__version__,
                job_id=resolved_job_id,
                created_at_utc=datetime.now(timezone.utc).isoformat(),
                mode=mode,
                apk=apk_meta,
                engine_runs=engine_runs,
                findings=findings,
                relationships=relationships,
                coverage=coverage,
                content_summary=content_summary,
                playback_summary=playback_summary,
                incomplete_items=sorted(set(incomplete_items)),
                warnings=warnings,
                deletion_note="Temporary analyzer working directory deleted upon completion.",
            )
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)
