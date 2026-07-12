# 🛡️ SHIELD
### Supervised HTTP Inspection and Exploit-Layer Detection
**Defence Electronics Applications Laboratory (DEAL), DRDO — Internship Project 2026**

---

## What It Does
SHIELD is a hybrid web application security monitoring tool that:
- Detects SQLi, XSS, Path Traversal, Command Injection, CSRF, SSRF attacks
- Uses **rule-based detection** (Layer 1) + **ML classification** (Layer 2)
- Displays everything on a **real-time analyst dashboard**
- Generates **PDF incident reports**
- Maintains a full **audit log** of analyst actions

---

## Setup & Run

### Step 1 — Install dependencies
```bash
pip install -r requirements.txt
```

### Step 2 — Train the ML model
```bash
python backend/data/train.py
```
This generates `models/shield_model.pkl`

### Step 3 — Start the server
```bash
python backend/app.py
```

### Step 4 — Open the dashboard
Open your browser → `http://localhost:5000`

---

## Project Structure
```
shield/
├── backend/
│   ├── app.py          # Flask API server
│   ├── detector.py     # Rule-based detection engine
│   ├── classifier.py   # ML classifier (RandomForest)
│   ├── logger.py       # SQLite audit logger
│   ├── report.py       # PDF report generator
│   └── data/
│       └── train.py    # Model training script
├── frontend/
│   ├── index.html      # Dashboard UI
│   ├── style.css       # Dark theme styles
│   └── app.js          # Dashboard logic
├── models/
│   └── shield_model.pkl
├── logs/
│   └── alerts.db
├── reports/            # Generated PDFs saved here
└── requirements.txt
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/analyze` | Analyze a single HTTP request |
| POST | `/api/analyze/batch` | Analyze multiple requests |
| GET  | `/api/alerts` | Get all alerts |
| PATCH| `/api/alerts/<id>` | Update alert status |
| GET  | `/api/stats` | Dashboard statistics |
| GET  | `/api/audit` | Audit log |
| GET  | `/api/report` | Download PDF report |
| POST | `/api/demo/<type>` | Fire demo attack |

---

## Attack Types Detected
- `sqli` — SQL Injection
- `xss` — Cross-Site Scripting
- `path_traversal` — Directory Traversal
- `cmd_injection` — Command Injection
- `csrf` — Cross-Site Request Forgery
- `ssrf` — Server-Side Request Forgery

---

*Tamanna Khurana — NFSU, Delhi Campus (Batch 2027)*
*Internship Division: AI & TNACS, DEAL DRDO*
