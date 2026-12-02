## Background worker

Install the worker dependencies, including the pinned local spaCy NER model,
and run the worker from this directory:

```bash
uv run --extra worker python -m app.worker.scan_worker
```

Using `--extra worker` keeps the detector model installed with the rest of the
worker environment. If a scan job previously failed because the model was
missing, retry that scan after syncing the dependencies.
