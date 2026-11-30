# Background scan worker

The worker runs as a separate process from FastAPI. It claims rows from the
existing PostgreSQL `scan_jobs` queue using row locks with `SKIP LOCKED`; no
public worker endpoint, Redis service, or Celery broker is involved.

## Before first start

1. Back up the database and apply `migrations/0001_scan_worker_queue.sql` once.
   This reconciles the legacy compact table names with the API's snake-case
   tables, adds lease/retry metadata, and adds the redaction job fields. The
   worker deliberately skips the shared API helper's automatic `create_all`
   behavior; it does not apply migrations itself.
2. Install the backend's locked Python dependencies with the worker extra and the system Tesseract
   executable. Install the matching local spaCy model for NER:

   ```bash
   cd /opt/doc-scaner/backend
   uv sync --extra worker
   python -m spacy download en_core_web_sm
   ```

   Tesseract needs the language data named by `SCAN_OCR_LANG` (default `eng`).
   The worker uses local OCR and local NER; it does not send document content
   to third-party APIs. If the Tesseract binary or configured spaCy model is
   missing, jobs requiring that capability fail visibly instead of silently
   omitting detections.
3. Provide the same database and private Supabase Storage configuration used by
   the backend in the worker environment file. Existing project names are
   `DATABASE_URL`, `SUPABASE_URL`, and `SUPABASE_KEY`; do not put the service
   key in the mobile app. Restrict this file to the worker's service account.

Optional settings:

| Setting | Default | Meaning |
| --- | ---: | --- |
| `SCAN_WORKER_POLL_INTERVAL` | `5` | Seconds between empty queue polls |
| `SCAN_WORKER_MAX_RETRIES` | `3` | Retries after the initial attempt |
| `SCAN_WORKER_BATCH_SIZE` | `1` | Jobs claimed per polling batch |
| `SCAN_WORKER_STALE_AFTER` | `300` | Seconds before a lost worker lease is recovered |
| `SCAN_WORKER_HEARTBEAT_INTERVAL` | `30` | Seconds between lease heartbeats; must be below stale timeout |
| `SCAN_WORKER_MAX_FILE_BYTES` | `26214400` | Maximum decrypted document size |
| `SCAN_TEMP_DIR` | `/tmp/doc-scaner` | Private temporary processing directory |
| `SCAN_OCR_DPI` | `200` | Resolution for scanned PDF pages |
| `SCAN_OCR_LANG` | `eng` | Tesseract language data identifier |
| `SCAN_NER_MODEL` | `en_core_web_sm` | Installed spaCy pipeline |

The existing uploader stores encrypted bytes. The worker validates the stored
size and checksum, decrypts into a private temporary directory, processes the
document, encrypts sanitized output, and uploads it to the same private bucket.
Original storage objects are never overwritten. Supported formats are PDF,
PNG, and JPEG. PDFs use text extraction first and OCR for sparse pages; images
use Tesseract OCR. PII detections store only a masked value and a SHA-256 hash.

When no policy is attached, all enabled configured PII types are selected with
a `0.7` confidence threshold. An explicit policy selects only its linked,
enabled types and uses its own threshold. A selected type with an unsupported
detector fails that job with a safe configuration error.

## Run locally

From the backend folder (after applying the migration and configuring the
environment):

```bash
uv run python -m app.worker.scan_worker
```

SIGINT and SIGTERM stop new polling; an active job is allowed to finish. The
older `python worker/scanWorker.py` launcher remains available from the repo
root for compatibility.

## systemd on a VPS

Install `deploy/doc-scaner-worker.service` as
`/etc/systemd/system/doc-scaner-worker.service`. The example expects the
application at `/opt/doc-scaner`, a locked virtual environment at
`backend/.venv`, and a dedicated `docscaner` Linux account. Create the account,
environment file, and private temp directory before starting the service:

```bash
sudo useradd --system --home /opt/doc-scaner --shell /usr/sbin/nologin docscaner
sudo install -d -o docscaner -g docscaner -m 0700 /tmp/doc-scaner
sudo install -d -o root -g docscaner -m 0750 /etc/doc-scaner
sudo install -o root -g docscaner -m 0640 /dev/null /etc/doc-scaner/worker.env
sudoedit /etc/doc-scaner/worker.env
sudo install -m 0644 backend/deploy/doc-scaner-worker.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now doc-scaner-worker
```

Add the existing `DATABASE_URL`, `SUPABASE_URL`, and `SUPABASE_KEY` values to
`worker.env`, plus any optional settings above. Then manage and inspect it with:

```bash
sudo systemctl start doc-scaner-worker
sudo systemctl stop doc-scaner-worker
sudo systemctl restart doc-scaner-worker
sudo systemctl status doc-scaner-worker
sudo journalctl -u doc-scaner-worker -f
sudo systemctl enable doc-scaner-worker
```

## Tests

Run the credential-free component tests from the backend directory:

```bash
uv run --extra worker --group dev pytest
```

Tests use local PDFs/images and fakes; they do not connect to production
Supabase or PostgreSQL. Queue concurrency and end-to-end storage behavior must
also be verified against a disposable PostgreSQL/Supabase-compatible test
environment before production rollout.
