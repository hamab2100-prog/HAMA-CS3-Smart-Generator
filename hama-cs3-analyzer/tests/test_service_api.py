from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from service import app as service


class NoopPool:
    def submit(self, *args, **kwargs):
        return None


class ServiceApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        service.DATA = root
        service.DB = root / "jobs.sqlite3"
        service.TOKENS = ["test-token-user-a", "test-token-user-b"]
        self.pool_patch = patch.object(service, "POOL", NoopPool())
        self.pool_patch.start()
        self.client = TestClient(service.app)

    def tearDown(self):
        self.pool_patch.stop()
        self.temp.cleanup()

    def apk_bytes(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("AndroidManifest.xml", "<manifest/>")
        return stream.getvalue()

    def test_health_is_public_and_static_only(self):
        response = self.client.get("/v1/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["analysis_mode"], "static_only")

    def test_upload_requires_authentication(self):
        response = self.client.post(
            "/v1/jobs", files={"file": ("sample.apk", self.apk_bytes(), "application/vnd.android.package-archive")}
        )
        self.assertEqual(response.status_code, 401)

    def test_job_is_scoped_to_uploading_token(self):
        created = self.client.post(
            "/v1/jobs",
            headers={"Authorization": "Bearer test-token-user-a"},
            files={"file": ("sample.apk", self.apk_bytes(), "application/vnd.android.package-archive")},
        )
        self.assertEqual(created.status_code, 200, created.text)
        job_id = created.json()["job_id"]
        own = self.client.get(
            f"/v1/jobs/{job_id}", headers={"Authorization": "Bearer test-token-user-a"}
        )
        other = self.client.get(
            f"/v1/jobs/{job_id}", headers={"Authorization": "Bearer test-token-user-b"}
        )
        self.assertEqual(own.status_code, 200)
        self.assertEqual(own.json()["status"], "queued")
        self.assertEqual(other.status_code, 404)

    def test_worker_runs_both_cli_stages_and_labels_output_as_scaffold(self):
        import json
        import time
        from unittest.mock import patch
        import zipfile

        workdir = service.DATA / "worker-job"
        workdir.mkdir()
        apk = workdir / "input.apk"
        apk.write_bytes(self.apk_bytes())
        with service.db() as conn:
            conn.execute(
                "INSERT INTO jobs(id,owner,status,stage,progress,filename,workdir,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
                ("worker-job", "owner-a", "queued", "queued", 0, "sample.apk", str(workdir), time.time(), time.time()),
            )

        calls = []
        def fake_run(command, **kwargs):
            calls.append(command)
            if "analyze-artifact" in command:
                out_dir = Path(command[command.index("--out-dir") + 1])
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "universal_analysis.json").write_text(
                    json.dumps({"schema": "hama.cs3.universal-analysis/v1", "artifact": {"kind": "ANDROID_APK"}}),
                    encoding="utf-8",
                )
            else:
                out_dir = Path(command[command.index("--out-dir") + 1])
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "provider_contract.json").write_text("{}", encoding="utf-8")
                (out_dir / "integration_preflight.json").write_text(
                    json.dumps({"integration_ready": False, "status": "BLOCKED"}), encoding="utf-8"
                )
                (out_dir / "GeneratedProvider.kt").write_text("// synthetic scaffold", encoding="utf-8")
            return type("Completed", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

        with patch.object(service.subprocess, "run", side_effect=fake_run):
            service.run_job("worker-job", workdir, apk)

        with service.db() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=?", ("worker-job",)).fetchone()
        self.assertEqual("completed", row["status"])
        self.assertEqual("completed", row["stage"])
        self.assertEqual(100, row["progress"])
        self.assertEqual(2, len(calls))
        with zipfile.ZipFile(row["artifact_path"]) as archive:
            status = json.loads(archive.read("HAMA_GENERATION_STATUS.json"))
        self.assertEqual("CLOUDSTREAM_PROJECT_SCAFFOLD_NOT_INSTALLABLE_CS3", status["artifact_type"])
        self.assertFalse(status["runtime_verified"])

    def test_rejects_non_apk_and_non_zip(self):
        wrong_extension = self.client.post(
            "/v1/jobs", headers={"Authorization": "Bearer test-token-user-a"},
            files={"file": ("payload.txt", b"hello world", "text/plain")},
        )
        invalid_zip = self.client.post(
            "/v1/jobs", headers={"Authorization": "Bearer test-token-user-a"},
            files={"file": ("payload.apk", b"not a zip archive", "application/octet-stream")},
        )
        self.assertEqual(wrong_extension.status_code, 415)
        self.assertEqual(invalid_zip.status_code, 400)


if __name__ == "__main__":
    unittest.main()
