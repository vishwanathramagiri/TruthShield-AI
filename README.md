# TruthShield AI

An AI-powered digital trust & security platform that analyzes **news articles/claims**, **emails**, and **URLs** to identify potentially misleading information, phishing attempts, and suspicious links.

It pairs a **Scikit-learn TF-IDF + Logistic Regression** pipeline with an explainable **TruthShield AI Agent** that performs URL structural checks, content red-flag heuristics, per-token feature attribution, and step-by-step reasoning — served via **FastAPI** with a **Next.js (TypeScript + Tailwind CSS)** dashboard and **PostgreSQL-ready** persistence (SQLite default locally).

---

## Project Structure

```
Trustshield AI/
├── ml/
│   ├── generate_dataset.py   # Generates curated demo dataset (news, email, url + duplicates)
│   ├── prepare_data.py       # Cleaning, EDA, normalized duplicate removal, stratified split
│   ├── train_model.py        # TF-IDF + LogReg pipeline, tuning, eval, error analysis
│   ├── run_pipeline.py       # One-command runner for dataset -> prepare -> train
│   ├── data/                 # Raw CSV dataset
│   └── artifacts/            # Generated .joblib model + EDA / evaluation / error JSON reports
├── backend/
│   ├── requirements.txt
│   ├── .env.example          # SQLite default; uncomment for PostgreSQL
│   ├── app/
│   │   ├── main.py           # FastAPI app, CORS, lifespan model loader
│   │   ├── agent.py          # TruthShield AI Agent (ML + URL/content heuristics + reasoning)
│   │   ├── ml_service.py     # Joblib pipeline inference + TF-IDF * coef token attribution
│   │   ├── database.py       # SQLAlchemy 2.0 (PostgreSQL ready; SQLite fallback)
│   │   ├── models.py         # ScanRecord ORM table
│   │   ├── schemas.py        # Pydantic request/response schemas
│   │   └── routers/          # /api/predict, /api/agent/analyze, /api/history, /api/model/*
│   └── tests/test_api.py     # Automated API tests
├── frontend/                 # Next.js 15 + TypeScript + Tailwind CSS
│   └── src/
│       ├── app/page.tsx
│       ├── components/       # AnalyzerView, ResultCard, RiskGauge, ModelLabView, HistoryView
│       └── lib/              # Typed API client
└── docker-compose.yml        # Optional PostgreSQL 16 service
```

---

## Quick Start (Windows PowerShell)

### 1. Python Environment & ML Pipeline

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\.venv\Scripts\python.exe ml\run_pipeline.py
```

This generates the built-in curated demonstration dataset (including intentional duplicates and blank rows to demonstrate data cleaning), removes duplicates before splitting (70% train / 15% val / 15% test), tunes Logistic Regression `C` on the validation set, evaluates on the test split, runs misclassification error analysis, and saves artifacts under `ml/artifacts/`.

**Using your own dataset:** pass any CSV containing `text` and `label` (`0` = legitimate, `1` = suspicious), plus optional `content_type` (`news` / `email` / `url`):

```powershell
.\.venv\Scripts\python.exe ml\run_pipeline.py --input-csv path\to\your_dataset.csv
```

> **Note:** The included starter CSV is a curated demonstration dataset intended to verify the full ML workflow end-to-end. For production accuracy, retrain on larger real-world corpora (e.g., ISOT/WELFake/LIAR for news, SpamAssassin/Enron for email, PhishTank/URLhaus for URLs).

### 2. Start the FastAPI Backend

```powershell
.\.venv\Scripts\uvicorn.exe app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

Interactive OpenAPI docs: http://127.0.0.1:8000/docs

### 3. Start the Next.js Frontend

```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```

Open http://localhost:3000

*(If PowerShell allows script execution on your machine, `npm` works directly too.)*

---

## Switching from SQLite to PostgreSQL

1. Start PostgreSQL:
   ```powershell
   docker compose up -d
   ```
2. Uncomment `psycopg2-binary` in `backend/requirements.txt` and install it:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install psycopg2-binary
   ```
3. Copy `backend/.env.example` to `backend/.env` and uncomment:
   ```env
   DATABASE_URL=postgresql://truthshield:truthshield_dev_password@localhost:5432/truthshield
   ```
4. Restart FastAPI — SQLAlchemy creates the `scan_records` table automatically.

---

## Key API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/health` | API status, loaded model version, active DB dialect |
| `POST` | `/api/predict` | Classify text/email/URL (alias of `/api/agent/analyze`) |
| `POST` | `/api/agent/analyze` | Full TruthShield AI Agent analysis with reasoning trace & intimation alert |
| `POST` | `/api/url/check` | Deep URL fake/real & harmfulness check (brand impersonation, Punycode, raw IP, `@` trick, optional SSRF-safe DNS/TLS verification) |
| `POST` | `/api/screenshot/analyze` | Upload a screenshot (`PNG/JPG/WEBP/BMP`), extract text offline with RapidOCR, spot URLs inside, and verify if the content is fake or harmful |
| `POST` | `/api/predict/batch` | Analyze up to 25 items in one request |
| `GET` | `/api/model/eda` | Dataset cleaning, duplicate removal, and split stats |
| `GET` | `/api/model/metrics` | Validation/test metrics, confusion matrix, top TF-IDF weights |
| `GET` | `/api/model/errors` | False positives, false negatives, and error insights |
| `GET` | `/api/history` | Filterable list of saved scans |
| `PATCH` | `/api/history/{id}/feedback` | Mark a scan as `accurate`, `false_positive`, or `false_negative` |
| `DELETE` | `/api/history/{id}` | Delete a scan record |

---

## Running Tests

```powershell
.\.venv\Scripts\pytest.exe backend\tests -v
```
