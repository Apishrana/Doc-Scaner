# Privacy Scanner

Privacy Scanner is a document privacy app built with Expo React Native and a
FastAPI backend. It supports account access, private document uploads, scan
reviews, policy selection, audit history, and sanitized file downloads.

## Start the mobile app

1. Install Node.js and the frontend dependencies:

   ```bash
   cd frontend
   npm install
   cp .env.example .env
   ```

2. Set `EXPO_PUBLIC_BACKEND_URL` in `frontend/.env` to the reachable FastAPI
   address. Use the computer's LAN address when testing on a physical phone;
   `localhost` on the phone points back to the phone itself.
3. Start Expo:

   ```bash
   npx expo start
   ```

Use the Expo terminal shortcuts to open an iOS simulator, Android emulator, or
Expo Go. JWTs are kept in SecureStore on mobile and sent as Bearer tokens to the
existing API. For Expo web, the API allows local origins on port `8081` by
default. Set the backend's `CORS_ORIGINS` variable to a comma-separated list of
the exact browser origins when hosting the web app or using a different port.

## Backend and worker

The FastAPI service lives in `backend/`. The separate document-processing
worker runs from that directory with `python -m app.worker.scan_worker` after
its database migration and local OCR dependencies are configured. See
[`backend/WORKER.md`](backend/WORKER.md) for environment, migration, and VPS
service setup.
