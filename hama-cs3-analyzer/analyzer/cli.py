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
from analyzer.cs3_preflight import validate_integration_contract
from analyzer.cs3_manifest import verify_generation_manifest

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
    generate_p = sub.add_parser("generate-cs3", help="Generate a buildable Cloudstream CS3 plugin scaffold and evidence blueprint.")
    generate_p.add_argument("report", type=Path, help="Path to analysis_report.json produced by the analyze command.")
    generate_p.add_argument("--out-dir", type=Path, default=Path("./out_cs3"), help="Generated plugin project output directory.")
    generate_p.add_argument("--plugin-name", type=str, default=None, help="Optional display name for the generated provider.")
    preflight_p = sub.add_parser("preflight-cs3", help="Validate a provider contract without claiming real-app integration.")
    preflight_p.add_argument("contract", type=Path, help="Path to provider_contract.json.")
    verify_p = sub.add_parser("verify-cs3", help="Verify generated CS3 files against generation_manifest.json.")
    verify_p.add_argument("manifest", type=Path, help="Path to generation_manifest.json.")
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
            result = generate_cs3_package(report, args.out_dir, plugin_name=args.plugin_name)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as ex:
            print(f"Could not generate CS3 plugin project: {ex}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    return 1

if __name__ == "__main__":
    sys.exit(main())
