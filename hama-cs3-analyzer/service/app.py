"""Authenticated job API for the static analyzer. APKs are never executed."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse
from analyzer.redactor import redact_text

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("HAMA_DATA_DIR", "/var/lib/hama"))
DB = DATA / "jobs.sqlite3"
MAX_UPLOAD = int(os.environ.get("HAMA_MAX_UPLOAD_BYTES", str(250 * 1024 * 1024)))
MAX_JOBS = int(os.environ.get("HAMA_MAX_CONCURRENT_JOBS", "2"))
MAX_PENDING_JOBS = int(os.environ.get("HAMA_MAX_PENDING_JOBS", "8"))
MAX_PENDING_PER_OWNER = int(os.environ.get("HAMA_MAX_PENDING_PER_OWNER", "3"))
RETENTION_HOURS = int(os.environ.get("HAMA_JOB_RETENTION_HOURS", "24"))
TIMEOUT = int(os.environ.get("HAMA_JOB_TIMEOUT_SECONDS", "900"))
TOKENS = [x.strip() for x in os.environ.get("HAMA_API_TOKENS", "").split(",") if x.strip()]
POOL = ThreadPoolExecutor(max_workers=max(1, min(MAX_JOBS, 4)))
LOCK = threading.Lock()
app = FastAPI(title="HAMA CS3 Analyzer API", version="1.0.0")


def db() -> sqlite3.Connection:
    DATA.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS jobs (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, status TEXT NOT NULL,
        stage TEXT NOT NULL, progress INTEGER NOT NULL, filename TEXT NOT NULL,
        workdir TEXT NOT NULL, report_path TEXT, artifact_path TEXT,
        error TEXT, created REAL NOT NULL, updated REAL NOT NULL)""")
    return conn


def owner_from_token(authorization: str | None = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer authentication required")
    token = authorization[7:].strip()
    if not TOKENS or not any(hmac.compare_digest(token, candidate) for candidate in TOKENS):
        raise HTTPException(401, "Invalid bearer token")
    return hashlib.sha256(token.encode()).hexdigest()


def cleanup_expired_jobs() -> None:
    """Delete completed/failed job data after the configured retention window."""
    import time
    cutoff = time.time() - max(1, RETENTION_HOURS) * 3600
    with db() as conn:
        expired = conn.execute(
            "SELECT id, workdir FROM jobs WHERE status IN ('completed','failed') AND updated < ?",
            (cutoff,),
        ).fetchall()
        for row in expired:
            shutil.rmtree(row["workdir"], ignore_errors=True)
            conn.execute("DELETE FROM jobs WHERE id=?", (row["id"],))


def update_job(job_id: str, **fields: Any) -> None:
    import time
    allowed = {"status", "stage", "progress", "report_path", "artifact_path", "error"}
    values = {k: v for k, v in fields.items() if k in allowed}
    values["updated"] = time.time()
    with db() as conn:
        conn.execute(
            "UPDATE jobs SET " + ", ".join(f"{k}=?" for k in values) + " WHERE id=?",
            [*values.values(), job_id],
        )


def _worker_environment() -> dict[str, str]:
    """Pass tool paths only; never expose API bearer allowlist to analyzer children."""
    keys = ("PATH", "JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT", "LANG", "LC_ALL")
    env = {key: os.environ[key] for key in keys if key in os.environ}
    env["PYTHONPATH"] = str(ROOT)
    env["HOME"] = "/tmp"
    env["TMPDIR"] = "/tmp"
    return env


def run_job(job_id: str, workdir: Path, apk_path: Path) -> None:
    try:
        update_job(job_id, status="running", stage="static_analysis", progress=10)
        out = workdir / "analysis"
        out.mkdir()
        command = ["python", "-m", "analyzer.cli", "analyze-artifact",
                   str(apk_path), "--out-dir", str(out)]
        result = subprocess.run(command, cwd=ROOT, env=_worker_environment(),
                                capture_output=True, text=True, timeout=TIMEOUT, check=False)
        if result.returncode != 0:
            raise RuntimeError("ANALYSIS_FAILED: " + (result.stderr or result.stdout)[-1800:])
        report = out / "universal_analysis.json"
        if not report.is_file():
            raise RuntimeError("ANALYSIS_REPORT_MISSING")
        update_job(job_id, stage="contract_and_scaffold", progress=75, report_path=str(report))
        generated = workdir / "generated"
        result = subprocess.run(
            ["python", "-m", "analyzer.cli", "generate-cs3", str(report),
             "--out-dir", str(generated)],
            cwd=ROOT, env=_worker_environment(), capture_output=True, text=True, timeout=TIMEOUT, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("GENERATION_FAILED: " + (result.stderr or result.stdout)[-1800:])
        contract_path = generated / "provider_contract.json"
        preflight_path = generated / "integration_preflight.json"
        if not contract_path.is_file() or not preflight_path.is_file():
            raise RuntimeError("GENERATION_EVIDENCE_FILES_MISSING")
        preflight = json.loads(preflight_path.read_text(encoding="utf-8"))
        # Never label a generic scaffold as a working app-specific CS3 plugin.
        package = workdir / "HAMA-CS3-PREPARATION.zip"
        with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
            for item in generated.rglob("*"):
                if item.is_file():
                    archive.write(item, item.relative_to(generated).as_posix())
            archive.writestr("HAMA_GENERATION_STATUS.json", json.dumps({
                "artifact_type": "CLOUDSTREAM_PROJECT_SCAFFOLD_NOT_INSTALLABLE_CS3",
                "generation_status": "BLOCKED" if not preflight.get("integration_ready") else "READY_FOR_REAL_APP_ACCEPTANCE",
                "integration_preflight": preflight,
                "runtime_verified": False,
                "note": "This archive is a source project scaffold, not a .cs3 plugin. App-specific mappings and Cloudstream acceptance are required.",
            }, indent=2))
        update_job(job_id, status="completed", stage="completed", progress=100,
                   artifact_path=str(package))
    except subprocess.TimeoutExpired:
        update_job(job_id, status="failed", stage="timeout", error="ANALYSIS_TIMEOUT")
    except Exception as exc:
        update_job(job_id, status="failed", stage="failed", error=redact_text(str(exc))[:2000])


@app.on_event("startup")
def recover_interrupted_jobs() -> None:
    """Requeue uploads accepted before a restart; mark interrupted workers honestly."""
    cleanup_expired_jobs()
    with db() as conn:
        conn.execute(
            "UPDATE jobs SET status='failed', stage='interrupted', error='SERVICE_RESTARTED_DURING_ANALYSIS', updated=strftime('%s','now') "
            "WHERE status='running'"
        )
        conn.execute(
            "UPDATE jobs SET status='failed', stage='interrupted', error='UPLOAD_INTERRUPTED_BY_SERVICE_RESTART', updated=strftime('%s','now') "
            "WHERE status='uploading'"
        )
        queued = conn.execute(
            "SELECT id, workdir FROM jobs WHERE status='queued'"
        ).fetchall()
    for row in queued:
        workdir = Path(row["workdir"])
        apk_path = workdir / "input.apk"
        if apk_path.is_file():
            POOL.submit(run_job, row["id"], workdir, apk_path)
        else:
            update_job(row["id"], status="failed", stage="interrupted", error="QUEUED_APK_MISSING")


@app.get("/v1/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "hama-cs3-analyzer", "analysis_mode": "static_only"}


@app.post("/v1/jobs")
async def create_job(file: UploadFile = File(...), owner: str = Depends(owner_from_token)) -> dict[str, Any]:
    import time
    cleanup_expired_jobs()
    filename = Path(file.filename or "upload.apk").name
    if not filename.lower().endswith(".apk"):
        raise HTTPException(415, "Only .apk files are accepted by this endpoint")
    job_id = str(uuid.uuid4())
    workdir = DATA / job_id
    workdir.mkdir(parents=True, exist_ok=False)
    apk_path = workdir / "input.apk"
    reserved = False
    size = 0
    try:
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            global_pending = conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE status IN ('uploading','queued','running')"
            ).fetchone()[0]
            owner_pending = conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE owner=? AND status IN ('uploading','queued','running')",
                (owner,),
            ).fetchone()[0]
            if global_pending >= MAX_PENDING_JOBS or owner_pending >= MAX_PENDING_PER_OWNER:
                raise HTTPException(429, "Analyzer queue is full; retry after an existing job completes")
            conn.execute(
                "INSERT INTO jobs(id,owner,status,stage,progress,filename,workdir,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
                (job_id, owner, "uploading", "uploading", 0, filename, str(workdir), time.time(), time.time()),
            )
            reserved = True
        with apk_path.open("wb") as target:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD:
                    raise HTTPException(413, "APK exceeds upload size limit")
                target.write(chunk)
        if size < 22:
            raise HTTPException(400, "Uploaded file is too small to be a valid APK archive")
        if not zipfile.is_zipfile(apk_path):
            raise HTTPException(400, "Uploaded file is not a valid ZIP-based APK")
        update_job(job_id, status="queued", stage="queued", progress=0)
        POOL.submit(run_job, job_id, workdir, apk_path)
        return {"job_id": job_id, "status": "queued", "status_url": f"/v1/jobs/{job_id}"}
    except Exception:
        if reserved:
            with db() as conn:
                conn.execute("DELETE FROM jobs WHERE id=?", (job_id,))
        shutil.rmtree(workdir, ignore_errors=True)
        raise
    finally:
        await file.close()


def owned_job(job_id: str, owner: str):
    try:
        uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(404, "Job not found")
    with db() as conn:
        row = conn.execute("SELECT * FROM jobs WHERE id=? AND owner=?", (job_id, owner)).fetchone()
    if row is None:
        raise HTTPException(404, "Job not found")
    return row


@app.get("/v1/jobs/{job_id}")
def get_job(job_id: str, owner: str = Depends(owner_from_token)) -> dict[str, Any]:
    row = owned_job(job_id, owner)
    return {key: row[key] for key in ("id", "status", "stage", "progress", "filename", "error")}


@app.get("/v1/jobs/{job_id}/report")
def get_report(job_id: str, owner: str = Depends(owner_from_token)):
    row = owned_job(job_id, owner)
    if row["status"] != "completed" or not row["report_path"]:
        raise HTTPException(409, "Analysis report is not ready")
    return FileResponse(row["report_path"], media_type="application/json", filename="universal_analysis.json")


@app.get("/v1/jobs/{job_id}/artifact")
def get_artifact(job_id: str, owner: str = Depends(owner_from_token)):
    row = owned_job(job_id, owner)
    if row["status"] != "completed" or not row["artifact_path"]:
        raise HTTPException(409, "Preparation archive is not ready")
    return FileResponse(row["artifact_path"], media_type="application/zip", filename="HAMA-CS3-PREPARATION.zip")


@app.delete("/v1/jobs/{job_id}")
def delete_job(job_id: str, owner: str = Depends(owner_from_token)) -> dict[str, bool]:
    row = owned_job(job_id, owner)
    shutil.rmtree(row["workdir"], ignore_errors=True)
    with db() as conn:
        conn.execute("DELETE FROM jobs WHERE id=? AND owner=?", (job_id, owner))
    return {"deleted": True}
