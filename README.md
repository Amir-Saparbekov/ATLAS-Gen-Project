# ATLAS-Gen

ATLAS-Gen is a local SOC-oriented network-flow analysis prototype. It combines FastAPI, Streamlit, a Decision Tree classifier, MITRE ATT&CK/Neo4j context, Ollama-based explanation, PCAP/live-capture processing, and optional Telegram alert delivery.

## Research and Demo Scope

This repository is intended for academic research, education, and local demonstration. It is not a production IDS, SIEM, EDR, or managed detection platform. Do not use its verdicts as the only basis for security response.

## Architecture

- `backend/`: FastAPI API, prediction endpoints, live capture services, PCAP processing, incident storage, MITRE/Neo4j context, and LLM report services.
- `frontend/`: Streamlit SOC investigation workspace.
- `ml_models/final_decision_tree/`: trained Decision Tree artifacts and model metadata, included only if their license/provenance is acceptable for your release.
- `demo_samples/` and `demo_samples_csv/`: small demo inputs using synthetic, documentation-range, or private sample network values.
- `docker-compose.yml`: local Neo4j service definition using environment variables for authentication.
- `scripts/` and `tools/`: local setup, launch, and helper source files.

## Prerequisites

- Python 3.12
- Docker Desktop / Docker Compose for Neo4j
- Ollama for local LLM explanations
- Wireshark/Npcap or `dumpcap` for live/PCAP workflows

## Setup

1. Create and activate a local Python virtual environment.
2. Install dependencies:

```powershell
python -m pip install -r requirements-deploy.txt
```

3. Copy `.env.template` to `.env` locally.
4. Fill `ATLAS_NEO4J_PASSWORD` in `.env`.
5. Keep `.env` private and never commit it.

## Running Locally

Backend:

```powershell
python -m uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
```

Frontend:

```powershell
python -m streamlit run frontend/app.py
```

Neo4j:

```powershell
docker-compose up -d
```

Stop local services using your terminal, Docker Desktop, or reviewed local helper scripts. Do not commit runtime state produced by local runs.

## Environment Variables

- `ATLAS_NEO4J_URI`: Neo4j Bolt URI. Default: `bolt://127.0.0.1:7687`.
- `ATLAS_NEO4J_USER`: Neo4j username. Default: `neo4j`.
- `ATLAS_NEO4J_PASSWORD`: Neo4j password. Required for Neo4j/RAG features.
- `ATLAS_TELEGRAM_ENABLED`: optional Telegram notification toggle.
- `ATLAS_TELEGRAM_BOT_TOKEN`: optional Telegram bot token.
- `ATLAS_TELEGRAM_CHAT_ID`: optional Telegram chat ID.
- `ATLAS_TELEGRAM_TIMEOUT_SECONDS`: optional Telegram timeout.
- `ATLAS_TELEGRAM_COOLDOWN_SECONDS`: optional notification cooldown.

## Dataset Note

`NF-UQ-NIDS-v2.csv` and other large datasets are not included in this public export. Obtain datasets from their official sources and follow their licenses/terms. Keep datasets in local ignored folders such as `data/`.

## Model Note

The included model artifacts, if present, are for local research/demo use. Verify dataset provenance, license compatibility, and model limitations before publishing. If you choose not to publish model binaries, document how to obtain or regenerate them.

## Telegram

Telegram notifications are optional and should be disabled unless local environment values are provided. Never commit real bot tokens, chat IDs, runtime config files, logs, or screenshots containing secrets.

## Security and Privacy Limits

PCAP/live capture may contain sensitive traffic metadata or payload-derived evidence. Keep `runtime_data/`, `tmp/`, captures, exports, databases, logs, and generated reports out of Git. Review all demo samples before sharing.

## GitHub Hygiene

Users must create local `.env` from `.env.template`. Do not commit:

- `.env`
- `runtime_data/`
- `tmp/`
- `data/`
- `artifacts/`
- `venv/`
- `*.db`, `*.sqlite*`, `*.log`, `*.pcap*`, `*.exe`, `*.zip`, `*.bak*`
- build artifacts

Run a forbidden-file scan and secret scan before any public push.

## License

This public export includes the MIT License. Model artifacts and datasets may have separate provenance or usage constraints; review them before redistribution.
