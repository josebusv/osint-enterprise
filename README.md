# OSINT Enterprise — Digital Footprint Monitoring Platform

[![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](https://python.org)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.35-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)](https://docker.com)
[![SQLite](https://img.shields.io/badge/SQLite-3-003B57?logo=sqlite&logoColor=white)](https://sqlite.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](LICENSE)

Modular platform to **audit, monitor and analyze the digital footprint** of one or more identities using OSINT (Open Source Intelligence) techniques.

Built as an engineering lab focused on proactive security, digital exposure analysis and observable data pipelines. Includes a **demo mode** — no external tools needed to run it locally or in Docker.

---

## Dashboard Preview

```
┌─────────────────────────────────────────────────────────────────────┐
│  🔍 OSINT Enterprise — professional                                  │
├──────────┬──────────┬──────────────────┬─────────────────┬──────────┤
│ Score 63 │ HIGH     │ Email: 7 svcs    │ Platforms: 8    │Secrets: 2│
├──────────┴──────────┴──────────────────┴─────────────────┴──────────┤
│  Risk Trend                  │  Category Breakdown                   │
│  ▁▃▅▆▇█  (30d)              │  Email ████████ 28pts                 │
│                              │  Username ██████ 16pts                │
│                              │  Secrets ████████████ 40pts           │
├──────────────────────────────┴───────────────────────────────────────┤
│  Audit History Table  ·  Expandable Detail per Audit                 │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Architecture

```
osint-enterprise/
│
├── core/
│   ├── collectors.py   # CLI wrappers + demo mode mock data
│   ├── parsers.py      # Structured output parsers (holehe, sherlock, trufflehog, whois)
│   ├── auditor.py      # Per-identity audit orchestration → AuditData
│   ├── scorer.py       # Count-based risk scoring 0-100 → ScoreBreakdown
│   ├── reporter.py     # SQLite persistence (multi-identity v2 schema)
│   └── monitor.py      # Audit cycle coordinator
│
├── dashboard/
│   └── app.py          # Streamlit dashboard (multi-identity, category charts)
│
├── storage/
│   └── results.db      # SQLite (auto-created, gitignored)
│
├── config.yaml         # demo_mode, schedule_hours, risk weights
├── identities.yaml     # Identities to audit
└── run_monitor.py      # Entry point
```

**Key design decisions:**

- **Parsers as a separate layer** (`core/parsers.py`) — CLI output is structured into typed dataclasses before scoring, enabling unit testing and future tool swaps without touching the scorer.
- **Count-based scoring** — risk score uses actual finding counts (services, platforms, secrets) rather than binary presence, giving a continuous 0-100 scale.
- **Multi-identity DB schema** — `identity_name` + category score columns stored per row enable per-identity trend charts without re-parsing JSON blobs.
- **Demo mode** — `OSINT_DEMO=true` (or `demo_mode: true` in config) returns realistic mock data, so the full stack runs without installing holehe/sherlock/trufflehog.

---

## Risk Scoring Model

| Category | Max pts | Logic |
|---|---|---|
| Email exposure | 35 | 0 → 0 · 1-2 → 10 · 3-5 → 20 · 6-10 → 28 · 11+ → 35 |
| Username exposure | 25 | 0 → 0 · 1-3 → 8 · 4-10 → 16 · 11-20 → 21 · 21+ → 25 |
| Secrets exposure | 40 | `min(count×8, 30)` + `min(high_severity×5, 10)` |

Risk levels: **LOW** < 20 · **MEDIUM** 20-44 · **HIGH** 45-69 · **CRITICAL** ≥ 70

---

## Quick Start

### Option 1 — Docker (recommended, no deps)

```bash
git clone https://github.com/josebusv/osint-enterprise.git
cd osint-enterprise
docker compose up
```

Opens at **http://localhost:8501** — demo data generated automatically.

### Option 2 — Local Python

```bash
git clone https://github.com/josebusv/osint-enterprise.git
cd osint-enterprise

python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Run audit (demo mode on by default)
python run_monitor.py

# Launch dashboard
streamlit run dashboard/app.py
```

### Option 3 — Real OSINT tools

```bash
# Install tools
pip install holehe
pip install sherlock-project
pip install trufflehog

# Switch to live mode
# In config.yaml: demo_mode: false
# Edit identities.yaml with real targets

python run_monitor.py
```

---

## Stack

| Layer | Tech |
|---|---|
| Language | Python 3.11 |
| Dashboard | Streamlit + Pandas |
| Persistence | SQLite |
| OSINT Tools | holehe · sherlock · trufflehog · whois |
| Container | Docker · docker compose |
| Config | YAML |

---

## Use Cases

- Personal digital footprint audit
- Developer security self-assessment
- Organizational exposure baseline
- Foundation for SaaS digital monitoring platform

---

## Roadmap

- [ ] Async collectors (run all tools concurrently per identity)
- [ ] Scheduled monitoring via cron/APScheduler
- [ ] Email/Slack alert on score delta > threshold
- [ ] REST API layer (FastAPI) for external integrations
- [ ] Multi-user support with auth
- [ ] SIEM integration (Splunk / Elastic)

---

## Author

**José Luis Bustos Valencia**
Software Engineer · AI/ML · Architecture · Security

[GitHub](https://github.com/josebusv) · [Portfolio](https://josebusv.github.io)

---

## License

MIT — see [LICENSE](LICENSE)
