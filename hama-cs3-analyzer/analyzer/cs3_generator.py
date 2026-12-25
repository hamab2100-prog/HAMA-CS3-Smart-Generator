"""Deterministic, non-executing CS3 blueprint package generator."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from analyzer.cs3_blueprint import build_blueprint


def generate_cs3_package(report: dict[str, Any], output_dir: str | Path) -> dict[str, Any]:
    target = Path(output_dir)
    target.mkdir(parents=True, exist_ok=True)
    blueprint = build_blueprint(report)
    payload = blueprint.to_dict()
    (target / "cs3_blueprint.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    status = payload["generation_status"]
    readme = [
        "# CS3 generation assessment",
        "",
        f"**Status:** {status}",
        "",
        "This package contains an evidence-based blueprint only. It does not claim that a plugin is runnable.",
        "",
        "## Blockers",
        "",
    ]
    readme.extend(f"- {item}" for item in payload["blockers"])
    readme.extend([
        "",
        "## Required before implementation",
        "",
        "- Confirm API endpoints, request parameters, and response models from authorized evidence.",
        "- Confirm authentication/session requirements without extracting or exposing secrets.",
        "- Map playback behavior and supported formats.",
        "- Validate the generated plugin against an authorized test environment.",
        "",
    ])
    (target / "README.md").write_text("\n".join(readme), encoding="utf-8")
    return {
        "generation_status": status,
        "blueprint_path": str(target / "cs3_blueprint.json"),
        "readme_path": str(target / "README.md"),
        "blockers": payload["blockers"],
    }
