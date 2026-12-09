---
title: Personal Computer Guard
emoji: 🛡️
colorFrom: blue
colorTo: blue
sdk: docker
app_port: 7860
pinned: false
---

# Personal Computer Guard | Docker deployment package

**Status: runnable integration prototype, NOT production-ready endpoint security.**

Includes Flask REST API, blue-glass HTML/CSS/JS frontend, SQLite-based user/device/mailbox registration, password hashing, session and CSRF protection, integrity status, preview-only email classification, Dockerfile, tests, and a desktop launcher. No real laptop monitoring, mailbox OAuth, SMS, firewall enforcement, or trained-model inference is enabled.

## Local Docker

1. Create a private `.env` file based on `.env.example` and set `PCG_SESSION_SECRET` to a random 32+ character value.
2. `docker build -t pcg .`
3. `docker run --rm -p 7860:7860 --env-file .env -v pcg_data:/data pcg`
4. For local HTTP-only testing, set `PCG_LOCAL_HTTP=1` in your private `.env` file, then open `http://localhost:7860`. Never set this flag on a public deployment.

For a public Space, configure `PCG_SESSION_SECRET` as a **Space Secret** and mount persistent storage at `/data`. A Space without persistent storage can lose its SQLite data. Do not expose real user accounts publicly before a security audit, HTTPS proxy configuration, MFA, backup and restore, and distributed rate limiting. The container uses secure cookies in non-test mode, so public access must use HTTPS.

## Test

`python -m unittest discover -s tests -v`

## Model checkpoints

Copy only trusted checkpoints privately from Colab to a secure model store. This package reports their presence via `PCG_MODEL_DIR` but deliberately does **not** deserialize or serve unvalidated checkpoints. It does not re-train models. Never commit model integrity keys, tokens, private mail, or user databases.

## Desktop

`desktop/personal_guard_desktop_companion.py` is a separate user-installed floating launcher. It opens the hosted dashboard and does not install an endpoint security collector.

## Deploy targets

- GitHub: `Raymuz/PCG`
- Hugging Face Space: `raymuz/PCG` (Docker SDK)

Review and back up the current repositories before replacing their files. This package has **not** been pushed to either destination.

## Production gaps

OAuth authorization for Gmail, Outlook, Hostinger; secure multi-tenant database and migrations; MFA and password recovery; per-user telemetry ingestion; real endpoint collector; verified model serving; independent security assessment; notification provider integration; secret management and key rotation; rate limiting across replicas; operational monitoring and backups.
