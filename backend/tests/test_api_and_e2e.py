import base64
import io
import os
import sys
from pathlib import Path
from uuid import UUID

import pymupdf
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw
from sqlalchemy import event
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

os.environ["SCAN_WORKER_PROCESS"] = "1"
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["SUPABASE_URL"] = "https://example.supabase.co"
os.environ["SUPABASE_KEY"] = "test-key-not-a-secret"
os.environ["ENCRYPTION_KEY"] = base64.b64encode(b"k" * 32).decode()
os.environ["SECRET_KEY"] = "test-secret-key-for-jwt-signing-1234567890"
os.environ["ALGORITHM"] = "HS256"
os.environ["TOKEN_EXPIRATION_TIME_MINUTS"] = "60"
os.environ["DEBUG"] = "True"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import controllers.auditController as audit_ctrl
import controllers.dashboardController as dash_ctrl
import controllers.detectionController as det_ctrl
import controllers.documentController as doc_ctrl
import controllers.healthController as health_ctrl
import controllers.notificationController as notif_ctrl
import controllers.originalDocumentController as orig_ctrl
import controllers.piiTypeController as pii_ctrl
import controllers.policyController as pol_ctrl
import controllers.privacyScannerController as ps_ctrl
import controllers.redactionController as red_ctrl
import controllers.scanJobController as scan_ctrl
import main as app_main
import utils.db as db_mod
from app.worker.config import WorkerSettings
from app.worker.job_processor import JobProcessor
from app.worker.storage_service import StorageService
from models.scans import (
    DocumentStatus,
    Notifications,
    PiiSeverity,
    PiiTypes,
    PiiValidator,
    Redactions,
    ScanJobStatus,
    ScanJobs,
)


class _FakeBucket:
    def __init__(self, store: dict[str, bytes]):
        self.store = store

    def upload(self, path: str, file: bytes, file_options=None):
        self.store[path] = bytes(file)
        return {"path": path}

    def download(self, path: str) -> bytes:
        if path not in self.store:
            err = RuntimeError("Not found")
            err.status_code = 404
            raise err
        return self.store[path]

    def remove(self, paths: list[str]):
        for path in paths:
            self.store.pop(path, None)


class _FakeStorage:
    def __init__(self):
        self.buckets: dict[str, dict[str, bytes]] = {}

    def from_(self, name: str) -> _FakeBucket:
        return _FakeBucket(self.buckets.setdefault(name, {}))


class _FakeSupabase:
    def __init__(self):
        self.storage = _FakeStorage()


@pytest.fixture()
def api_env(tmp_path: Path):
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _conn_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    SQLModel.metadata.create_all(engine)
    fake_supabase = _FakeSupabase()

    old_engine = db_mod.engine
    old_supabase = db_mod.supabase
    db_mod.engine = engine
    db_mod.supabase = fake_supabase
    for mod in (
        doc_ctrl, ps_ctrl, orig_ctrl, scan_ctrl, red_ctrl,
        det_ctrl, pol_ctrl, pii_ctrl, notif_ctrl, dash_ctrl, audit_ctrl, health_ctrl,
    ):
        if hasattr(mod, "supabase"):
            mod.supabase = fake_supabase

    app_main.rateLimiter.reset()
    app_main.app.dependency_overrides[db_mod.getSession] = lambda: Session(engine)

    with Session(engine) as session:
        session.add_all([
            PiiTypes(
                id=1, code="EMAIL", text="Email address", name="Email",
                validator=PiiValidator.Regex, severity=PiiSeverity.Medium, enabled=True,
            ),
            PiiTypes(
                id=2, code="PHONE", text="Phone number", name="Phone",
                validator=PiiValidator.Regex, severity=PiiSeverity.Medium, enabled=True,
            ),
            PiiTypes(
                id=3, code="PAN", text="PAN Card", name="PAN",
                validator=PiiValidator.Regex, severity=PiiSeverity.High, enabled=True,
            ),
        ])
        session.commit()

    client = TestClient(app_main.app, raise_server_exceptions=False)
    settings = WorkerSettings(tempDirectory=tmp_path)
    processor = JobProcessor(settings, engine, StorageService(settings, fake_supabase))

    try:
        yield client, engine, fake_supabase, processor
    finally:
        app_main.app.dependency_overrides.clear()
        db_mod.engine = old_engine
        db_mod.supabase = old_supabase
        for mod in (
            doc_ctrl, ps_ctrl, orig_ctrl, scan_ctrl, red_ctrl,
            det_ctrl, pol_ctrl, pii_ctrl, notif_ctrl, dash_ctrl, audit_ctrl, health_ctrl,
        ):
            if hasattr(mod, "supabase"):
                mod.supabase = old_supabase
        engine.dispose()


def _auth_headers(client: TestClient, email: str = "alice@example.com") -> dict[str, str]:
    signup = client.post(
        "/auth/signup",
        json={"Name": "Alice", "Email": email, "Password": "password123"},
    )
    assert signup.status_code == 200
    assert "password_hash" not in signup.json()
    login = client.post(
        "/auth/login",
        json={"Email": email, "Password": "password123"},
    )
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_auth_validation_and_duplicate_conflict(api_env):
    client, *_ = api_env
    assert client.get("/health").status_code == 200
    assert client.get("/health/db").status_code == 200

    bad = client.post("/auth/signup", json={"Name": "   ", "Email": "not-an-email", "Password": "123"})
    assert bad.status_code == 422

    headers = _auth_headers(client, "Alice@Example.com")
    me = client.get("/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "alice@example.com"
    assert "password_hash" not in me.json()
    assert "fcm_token" not in me.json()

    dup = client.post(
        "/auth/signup",
        json={"Name": "Alice Two", "Email": "alice@example.com", "Password": "password123"},
    )
    assert dup.status_code == 409


def test_policy_crud_validation_and_fk_delete(api_env):
    client, *_ = api_env
    headers = _auth_headers(client)

    created = client.post(
        "/policies",
        headers=headers,
        json={"name": "Email Only", "min_confidence": 0.7, "pii_type_ids": [1, 1]},
    )
    assert created.status_code == 201
    pol_id = created.json()["id"]
    assert created.json()["pii_type_ids"] == [1]
    listed = client.get("/policies", headers=headers)
    assert listed.status_code == 200
    assert listed.json()[0]["pii_type_ids"] == [1]

    bad_ws = client.patch(f"/policies/{pol_id}", headers=headers, json={"name": "   "})
    assert bad_ws.status_code == 422

    updated = client.patch(f"/policies/{pol_id}", headers=headers, json={"pii_type_ids": [1, 2, 1]})
    assert updated.status_code == 200
    assert updated.json()["pii_type_ids"] == [1, 2]
    assert client.get("/policies", headers=headers).json()[0]["pii_type_ids"] == [1, 2]

    deleted = client.delete(f"/policies/{pol_id}", headers=headers)
    assert deleted.status_code == 204


def test_chunked_document_upload_stays_encrypted_and_joins_parts(api_env):
    client, _engine, fake_supabase, _processor = api_env
    headers = _auth_headers(client, "chunked@example.com")
    content = b"%PDF-1.4\n" + (b"private document data\n" * 60000)

    started = client.post("/documents/uploads", headers=headers, json={})
    assert started.status_code == 200
    upload = started.json()
    upload_id = upload["upload_id"]
    chunk_size = upload["chunk_size"]
    parts = [content[pos : pos + chunk_size] for pos in range(0, len(content), chunk_size)]

    for part_index, part in enumerate(parts):
        response = client.put(
            f"/documents/uploads/{upload_id}/parts/{part_index}",
            headers={**headers, "Content-Type": "application/octet-stream"},
            content=part,
        )
        assert response.status_code == 200

    stored = fake_supabase.storage.buckets["scan files"]
    staged_keys = [key for key in stored if key.startswith("upload-parts/")]
    assert len(staged_keys) == len(parts)
    assert all(doc_ctrl.decryptFile(stored[key]) == part for key, part in zip(sorted(staged_keys), parts))

    completed = client.post(
        f"/documents/uploads/{upload_id}/complete",
        headers=headers,
        json={
            "filename": "large-report.pdf",
            "mime_type": "application/pdf",
            "size_bytes": len(content),
            "part_count": len(parts),
        },
    )
    assert completed.status_code == 200
    document = completed.json()["document"]
    final_key = next(key for key in stored if key.endswith("/large-report.pdf/enc"))
    assert doc_ctrl.decryptFile(stored[final_key]) == content
    assert not any(key.startswith("upload-parts/") for key in stored)
    assert document["filename"] == "large-report.pdf"


def test_upload_validation_scan_review_redact_and_delete_cascade(api_env):
    client, engine, fake_supabase, processor = api_env
    headers = _auth_headers(client)

    bad_upload = client.post(
        "/documents/",
        headers=headers,
        files={"file": ("malware.txt", b"hello world", "text/plain")},
    )
    assert bad_upload.status_code == 415

    # Upload PDF with PII
    pdf_buf = io.BytesIO()
    pdf = pymupdf.open()
    page = pdf.new_page(width=400, height=200)
    page.insert_text((30, 50), "Email: alice.secret@example.com")
    page.insert_text((30, 80), "PAN: ABCPE1234F")
    pdf.save(pdf_buf)
    pdf.close()

    up = client.post(
        "/documents/",
        headers=headers,
        files={"file": ("report.pdf", pdf_buf.getvalue(), "application/pdf")},
    )
    assert up.status_code == 200
    doc_id = up.json()["document"]["id"]

    # Upload JPEG with image/jpg alias
    img_buf = io.BytesIO()
    img = Image.new("RGB", (400, 150), "white")
    ImageDraw.Draw(img).text((20, 40), "Test", fill="black")
    img.save(img_buf, format="JPEG")
    up_jpg = client.post(
        "/documents/",
        headers=headers,
        files={"file": ("photo.jpg", img_buf.getvalue(), "image/jpg")},
    )
    assert up_jpg.status_code == 200
    assert up_jpg.json()["document"]["mime_type"] == "image/jpeg"

    pol_id = client.post(
        "/policies",
        headers=headers,
        json={"name": "Regex Policy", "min_confidence": 0.7, "pii_type_ids": [1, 2, 3]},
    ).json()["id"]

    scan_resp = client.post(f"/documents/{doc_id}/scan", headers=headers, json={"policy_id": pol_id})
    assert scan_resp.status_code == 202
    job_id = scan_resp.json()["id"]

    with Session(engine) as session:
        job = session.get(ScanJobs, UUID(job_id))
        job.status = ScanJobStatus.Running
        job.worker_id = "test-worker"
        job.attempt_count = 1
        session.add(job)
        session.commit()

    scan_res = processor.process(UUID(job_id))
    assert len(scan_res.detections) == 2

    with Session(engine) as session:
        job = session.get(ScanJobs, UUID(job_id))
        doc = session.get(type(session.get(ScanJobs, UUID(job_id)).__class__) if False else __import__("models.scans").scans.Documents, job.document_id)
        for det in scan_res.detections:
            session.add(det)
        job.status = ScanJobStatus.Done
        job.pii_count = len(scan_res.detections)
        doc.status = DocumentStatus.Scanned
        session.add(Notifications(user_id=doc.user_id, title="Scan completed", body="2 PII found", scan_job_id=job.id))
        session.add_all([job, doc])
        session.commit()

    detections = client.get(f"/scan-jobs/{job_id}/detections", headers=headers)
    assert detections.status_code == 200
    det_rows = detections.json()
    assert len(det_rows) == 2
    assert {row["pii_type_code"] for row in det_rows} == {"EMAIL", "PAN"}
    assert {row["pii_type_name"] for row in det_rows} == {"Email", "PAN"}

    det_ids = [row["id"] for row in det_rows]
    bulk = client.patch(
        f"/scan-jobs/{job_id}/detections/bulk",
        headers=headers,
        json={"detection_ids": det_ids, "action": "redact"},
    )
    assert bulk.status_code == 200

    red_resp = client.post(f"/scan-jobs/{job_id}/redactions", headers=headers, json={"mode": "blackout"})
    assert red_resp.status_code == 202
    red_id = red_resp.json()["redaction"]["id"]
    red_job_id = red_resp.json()["job"]["id"]

    with Session(engine) as session:
        rj = session.get(ScanJobs, UUID(red_job_id))
        rj.status = ScanJobStatus.Running
        rj.worker_id = "test-worker"
        rj.attempt_count = 1
        session.add(rj)
        session.commit()

    red_res = processor.process(UUID(red_job_id))
    assert red_res.redactionCount == 2

    with Session(engine) as session:
        rj = session.get(ScanJobs, UUID(red_job_id))
        red_row = session.get(Redactions, UUID(red_id))
        doc = session.get(__import__("models.scans").scans.Documents, rj.document_id)
        red_row.output_storage_key = red_res.sanitizedStorageKey
        rj.status = ScanJobStatus.Done
        rj.pii_count = red_res.redactionCount
        doc.status = DocumentStatus.Redacted
        session.add_all([rj, red_row, doc])
        session.commit()

    listed_red = client.get(f"/scan-jobs/{job_id}/redactions", headers=headers)
    assert listed_red.status_code == 200
    assert listed_red.json()[0]["output_file_name"] == "sanitized-report.pdf"
    assert listed_red.json()[0]["redacted_count"] == 2

    dl = client.get(f"/redactions/{red_id}/download", headers=headers)
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("application/pdf")
    sanitized_pdf = pymupdf.open(stream=dl.content, filetype="pdf")
    text = sanitized_pdf[0].get_text()
    sanitized_pdf.close()
    assert "alice.secret@example.com" not in text
    assert "ABCPE1234F" not in text

    # Deleting the document cascades DB records & cleans storage without 500
    bucket = fake_supabase.storage.from_("scan files").store
    assert len(bucket) == 3  # PDF + JPG + sanitized PDF
    deleted = client.delete(f"/documents/{doc_id}", headers=headers)
    assert deleted.status_code == 200
    assert len(bucket) == 1  # Only photo.jpg remains
