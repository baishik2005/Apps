# ScamShield: run guide

## 1. Backend (Flask, port 5000)
    cd backend
    python -m venv .venv && .venv\Scripts\activate      # Mac/Linux: source .venv/bin/activate
    pip install -r requirements.txt
    python app.py
Check: http://localhost:5000/api/health

## 2. Frontend
    cd frontend
    npm install        # (or: bun install)  – delete the old node_modules first, it holds Windows-only binaries
    npm run dev        # open the URL it prints
The API address lives in one place: `src/lib/api.ts` (`API_BASE`). Hosted? copy `.env.example` to `.env.local` and set `VITE_API_URL`.

## 3. Tests
    cd backend && python -m pytest tests -q     # API contract, history, errors, odd inputs
    cd frontend && npm test

## How it works
Any text goes to `POST /api/analyze` with mode `general | job | url`. Result = ML classifier (scikit-learn, or pure-Python
fallback) + regex rules + URL analysis → score 0-100 (Low <35, Medium 35-69, High ≥70; backend is the only source of thresholds).
Every scan is saved in SQLite (`backend/scans.db`); `GET /api/history`, `GET /api/scan/<id>`, `DELETE /api/history`.
The browser keeps a localStorage backup used only when the server is unreachable.

## Honest limits
Small training set (~87 examples); no live reputation lookup; cannot verify that a sender/company exists;
English-centric (Hinglish/regional text is weaker); screenshots are not read. Results are guidance, not a guarantee.
