"""CLI entry point for the Phase C Comprehensive Adaptive APK Analyzer."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from analyzer.cache import SmartCache
from analyzer.envelope import DEFAULT_MAX_PLAINTEXT_SIZE, HARD_POLICY_MAX_DEK_SIZE, MIN_ZIP_EOCD_BYTES
from analyzer.orchestrator import AdaptiveApkOrchestrator
from analyzer.report_renderer import write_html_report, write_json_report
from analyzer.cs3_generator import generate_cs3_package
from analyzer.cs3_64tv import build_64tv_package, verify_64tv_package
from analyzer.har_64tv import ingest_har_file
from analyzer.cs3_preflight import validate_integration_contract
from analyzer.cs3_manifest import verify_generation_manifest
from analyzer.universal_orchestrator import UniversalAnalysisOrchestrator, universal_report_to_generator_input
from analyzer.universal_analysis import AdapterSelectionError

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HAMA CS3 Smart Generator — Phase C APK Analyzer")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("probe", help="Inspect which analysis engines are available in this environment.")
    analyze_p = sub.add_parser("analyze", help="Run adaptive static analysis on a local APK file.")
    analyze_p.add_argument("apk", type=Path, help="Path to decrypted APK file (never executed).")
    analyze_p.add_argument("--out-dir", type=Path, default=Path("./out_report"), help="Report output dir.")
    analyze_p.add_argument("--cache-dir", type=Path, default=None, help="Optional Smart Cache directory.")
    analyze_p.add_argument("--job-id", type=str, default=None, help="Optional UUIDv4 job identifier.")
    analyze_p.add_argument("--max-size-bytes", type=int, default=DEFAULT_MAX_PLAINTEXT_SIZE, help="Maximum APK file size in bytes (22..1 GiB).")
    universal_p = sub.add_parser("analyze-artifact", help="Classify and analyze any artifact supported by installed adapters.")
    universal_p.add_argument("artifact", type=Path, help="APK, AAB, APKS, IPA, JVM archive, web bundle, source tree, or desktop package.")
    universal_p.add_argument("--out-dir", type=Path, default=Path("./out_universal"), help="Universal analysis output directory.")
    generate_p = sub.add_parser("generate-cs3", help="Generate a buildable Cloudstream CS3 plugin scaffold and evidence blueprint.")
    generate_p.add_argument("report", type=Path, help="Path to analysis_report.json or universal_analysis.json.")
    generate_p.add_argument("--out-dir", type=Path, default=Path("./out_cs3"), help="Generated plugin project output directory.")
    generate_p.add_argument("--plugin-name", type=str, default=None, help="Optional display name for the generated provider.")
    preflight_p = sub.add_parser("preflight-cs3", help="Validate a provider contract without claiming real-app integration.")
    preflight_p.add_argument("contract", type=Path, help="Path to provider_contract.json.")
    verify_p = sub.add_parser("verify-cs3", help="Verify generated Cloudstream files against generation_manifest.json.")
    verify_p.add_argument("manifest", type=Path, help="Path to generation_manifest.json.")
    native_p = sub.add_parser("generate-64tv-cs3", help="Generate a native declarative 64 TV .cs3 package.")
    native_p.add_argument("report", type=Path, help="Universal or APK analysis JSON report.")
    native_p.add_argument("--out-dir", type=Path, default=Path("./out_64tv"), help="Output directory or .cs3 file path.")
    native_p.add_argument("--plugin-name", type=str, default=None, help="Optional display name.")
    har_p = sub.add_parser("ingest-64tv-har", help="Extract catalog data from a user-provided authorized HAR capture.")
    har_p.add_argument("har", type=Path, help="HAR file containing captured response bodies.")
    har_p.add_argument("--base-report", type=Path, default=None, help="Optional APK/universal analysis JSON report.")
    har_p.add_argument("--out", type=Path, default=Path("./out_64tv/enriched_report.json"), help="Enriched report output path.")
    native_verify_p = sub.add_parser("verify-64tv-cs3", help="Verify a native 64 TV .cs3 package.")
    native_verify_p.add_argument("package", type=Path, help="Path to .cs3 ZIP package.")
    args = parser.parse_args(argv)
    if args.command == "probe":
        orch = AdaptiveApkOrchestrator()
        print(json.dumps(orch.probe_engines(), indent=2, ensure_ascii=False))
        return 0
    if args.command == "analyze":
        if args.max_size_bytes < MIN_ZIP_EOCD_BYTES or args.max_size_bytes > HARD_POLICY_MAX_DEK_SIZE:
            print("max-size-bytes must be within 22..1073741824.", file=sys.stderr)
            return 2
        if not args.apk.is_file():
            print(f"APK file not found: {args.apk}", file=sys.stderr)
            return 2
        actual_size = args.apk.stat().st_size
        if actual_size > args.max_size_bytes:
            print(f"APK size ({actual_size} bytes) exceeds configured limit ({args.max_size_bytes} bytes).", file=sys.stderr)
            return 2
        cache = SmartCache(args.cache_dir) if args.cache_dir else None
        orch = AdaptiveApkOrchestrator(cache=cache, max_file_size_bytes=args.max_size_bytes)
        report = orch.analyze(args.apk, job_id=args.job_id)
        json_path = args.out_dir / "analysis_report.json"
        html_path = args.out_dir / "analysis_report.html"
        write_json_report(report, json_path)
        write_html_report(report, html_path)
        print(json.dumps({
            "job_id": report.job_id,
            "coverage_pct": report.coverage.coverage_pct,
            "engines": {r.engine: r.status.value for r in report.engine_runs},
            "json_report": str(json_path),
            "html_report": str(html_path),
        }, indent=2, ensure_ascii=False))
        return 0
    if args.command == "analyze-artifact":
        if not args.artifact.exists():
            print(f"Artifact not found: {args.artifact}", file=sys.stderr)
            return 2
        if args.artifact.is_file() and args.artifact.stat().st_size > HARD_POLICY_MAX_DEK_SIZE:
            print("Artifact exceeds the configured 1 GiB safety limit.", file=sys.stderr)
            return 2
        try:
            report = UniversalAnalysisOrchestrator().analyze(args.artifact)
        except Exception as ex:
            print(f"Universal analysis could not proceed: {ex}", file=sys.stderr)
            return 3 if isinstance(ex, AdapterSelectionError) else 2
        args.out_dir.mkdir(parents=True, exist_ok=True)
        output = args.out_dir / "universal_analysis.json"
        output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        if isinstance(report.get("source_report"), dict):
            (args.out_dir / "analysis_report.json").write_text(
                json.dumps(report["source_report"], indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        print(json.dumps({
            "artifact_kind": report["artifact"]["kind"],
            "adapters": report["adapters"],
            "finding_count": len(report["findings"]),
            "universal_report": str(output),
            "cs3_generation_available": True,
            "limitations": report["limitations"],
        }, indent=2, ensure_ascii=False))
        return 0
    if args.command == "ingest-64tv-har":
        try:
            report = ingest_har_file(args.har, args.out, args.base_report)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as ex:
            print(f"Could not ingest HAR capture: {ex}", file=sys.stderr)
            return 2
        print(json.dumps({
            "report": str(args.out),
            "catalog_counts": {key: len(value) for key, value in report["catalog"].items()},
            "confirmed_source_operations": len(report["source_adapter"]["operations"]),
            "credentials_saved": False,
        }, indent=2, ensure_ascii=False))
        return 0
    if args.command == "verify-64tv-cs3":
        result = verify_64tv_package(args.package)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["valid"] else 2
    if args.command == "generate-64tv-cs3":
        if not args.report.is_file():
            print(f"Analysis report not found: {args.report}", file=sys.stderr)
            return 2
        try:
            report = json.loads(args.report.read_text(encoding="utf-8"))
            if isinstance(report, dict) and report.get("schema") == "hama.cs3.universal-analysis/v1":
                report = universal_report_to_generator_input(report)
            result = build_64tv_package(report, args.out_dir, plugin_name=args.plugin_name)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as ex:
            print(f"Could not generate native 64 TV package: {ex}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    if args.command == "verify-cs3":
        result = verify_generation_manifest(args.manifest)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["valid"] else 2
    if args.command == "preflight-cs3":
        if not args.contract.is_file():
            print(f"Provider contract not found: {args.contract}", file=sys.stderr)
            return 2
        try:
            contract = json.loads(args.contract.read_text(encoding="utf-8"))
            result = validate_integration_contract(contract)
        except (OSError, json.JSONDecodeError) as ex:
            print(f"Could not validate provider contract: {ex}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["integration_ready"] else (3 if result["contract_valid"] else 2)
    if args.command == "generate-cs3":
        if not args.report.is_file():
            print(f"Analysis report not found: {args.report}", file=sys.stderr)
            return 2
        try:
            report = json.loads(args.report.read_text(encoding="utf-8"))
            if isinstance(report, dict) and report.get("schema") == "hama.cs3.universal-analysis/v1":
                report = universal_report_to_generator_input(report)
            result = generate_cs3_package(report, args.out_dir, plugin_name=args.plugin_name)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as ex:
            print(f"Could not generate CS3 plugin project: {ex}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    return 1

if __name__ == "__main__":
    sys.exit(main())
