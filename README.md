# SentinelAI

SentinelAI is an autonomous AI security engineer for Python projects. It combines repository intelligence, Bandit, Semgrep, pip-audit, Safety, GPT-5.6-style reasoning, Codex-style secure code generation, scan history, charts, chat, scoring, and PDF reports in a deployable SaaS MVP.

## Architecture

```mermaid
flowchart LR
  UI["React + TypeScript UI"] --> API["Flask REST API"]
  API --> Auth["Auth + SQLite/Postgres"]
  API --> Scanner["Bandit + Semgrep + pip-audit + Safety + Pattern Rules"]
  Scanner --> AI["OpenAI Responses API GPT-5.6"]
  AI --> Fix["Secure Fix Generator"]
  API --> Reports["PDF Report Service"]
  API --> History["Scan History"]
```

## Features

- Landing page, login, registration, dashboard, settings, and scan history.
- ZIP upload and built-in vulnerable sample project scanning.
- Vulnerability detection for SQL injection, XSS, command injection, hardcoded secrets, weak crypto, Flask debug mode, unsafe deserialization, and vulnerable dependencies.
- GPT-5.6-compatible OpenAI Responses API integration with offline fallback analysis for local demos.
- Codex-style "Generate Secure Fix" flow with before, after, and explanation.
- Repository intelligence that identifies framework, architecture, routes, database layer, auth signals, secrets, config, attack surface, and project complexity.
- Multi-agent review summaries for architecture, vulnerabilities, attack simulation, secure coding, and reviewer validation.
- Attack path intelligence, AI threat modeling, risk prioritization, secure pull request summary, business/developer reports, and phased security roadmap.
- Winning Edition AI layer: security consultant briefing, repository understanding timeline, explainable fixes, security posture evolution, reasoning panel, business impact cards, interactive attack graph, and executive one-page brief.
- Model switching UI for Gemini, ChatGPT, and Claude. Gemini 2.5 Flash is wired in the current setup; ChatGPT/OpenAI and Claude require their API keys and provider setup.
- AI chat over project scan context.
- Animated security score gauge and Recharts analytics.
- Downloadable PDF reports with executive summary, findings, OWASP mapping, and recommendations.
- Docker and Render-compatible deployment configuration.

## Folder Structure

- `backend/app.py`: Flask application factory and blueprint registration.
- `backend/routes/`: REST controllers for auth, scanning, AI, history, reports, and settings.
- `backend/services/`: scanner orchestration, AI integration, scoring, and PDF generation.
- `backend/models.py`: SQLAlchemy user, scan, and finding models.
- `frontend/src/components/`: reusable UI widgets including charts, gauge, findings, chat, and layout.
- `frontend/src/pages/`: landing, auth, dashboard, history, and settings pages.
- `sample-project/`: intentionally vulnerable Python app for demo scans.
- `examples/example-scan-results.json`: sample scan response for demos.
- `tests/`: automated tests for scoring and scanner pattern detection.

## Installation

```bash
cp .env.example .env
python -m venv .venv
. .venv/Scripts/activate
pip install -r backend/requirements.txt
cd frontend
npm install
```

## Run Locally

Start the backend:

```bash
cd backend
python app.py
```

Start the frontend:

```bash
cd frontend
npm run dev
```

Open `http://localhost:5173`, register an account, and run the sample scan from the dashboard.

## Environment Variables

- `AI_PROVIDER`: Defaults to `gemini`.
- `GEMINI_API_KEY`: API key used for Gemini live responses.
- `GEMINI_MODEL`: Defaults to `gemini-2.5-flash`.
- `OPENAI_API_KEY`: API key used by the OpenAI Responses API when `AI_PROVIDER=chatgpt`.
- `OPENAI_MODEL`: Defaults to `gpt-5.6`.
- `ANTHROPIC_API_KEY`: Reserved for Claude setup; the UI marks Claude as setup-required.
- `APP_SECRET`: Token signing secret.
- `DATABASE_URL`: SQLite locally or PostgreSQL in production.
- `CORS_ORIGINS`: Allowed frontend origins.
- `MAX_UPLOAD_MB`: Upload size limit.

## API Documentation

- `POST /register`: create user. Body: `name`, `email`, `password`.
- `POST /login`: authenticate user. Body: `email`, `password`.
- `POST /upload`: upload ZIP multipart file or JSON `{ "sample": true }`.
- `POST /scan`: run scanner. Body: `project_path`.
- `POST /chat`: ask AI about scan context. Body: `scan_id`, `messages`.
- `POST /fix`: generate secure fix. Body: `finding_id`.
- `GET /history`: list previous scans.
- `GET /report?scan_id=ID`: download PDF report.
- `POST /settings`: update profile/API key metadata.
- `DELETE /account`: delete account and scans.

Authenticated endpoints require `Authorization: Bearer <token>`.

## Testing

```bash
pytest
```

External scanners are optional for tests; SentinelAI's deterministic pattern scanner is covered directly.

## Deployment

### Docker

```bash
docker compose up --build
```

### Render

Use `render.yaml`. Set `OPENAI_API_KEY` as a secret and let Render provide the PostgreSQL connection string.

### Railway

Create a Docker service from this repository, add PostgreSQL, and set `DATABASE_URL`, `APP_SECRET`, `OPENAI_API_KEY`, and `CORS_ORIGINS`.

## Screenshots

Add screenshots of the landing page, dashboard, finding detail, chat panel, and PDF report to this section before final hackathon submission.
