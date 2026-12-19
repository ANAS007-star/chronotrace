# ChronoTrace — AI Alibi & Timeline Contradiction Engine

A hackathon-grade **full-stack forensic investigation platform** that ingests suspect text messages, Uber receipts, Wi-Fi connection logs, and real photo EXIF metadata, then reconstructs a synchronized timeline and mathematically proves physical impossibilities.

## Key Features

- **Real Multi-Source Forensic Ingestion**: Drag-and-drop `.csv`, `.json`, `.txt`, `.log`, and real `.jpg`/`.png` photos (with **Pillow EXIF GPS / Camera / Tamper Flag extraction**) or paste raw logs directly.
- **Spacetime Physics Engine**: Computes exact **Haversine great-circle distances**, required transit speeds (mph/km/h), clock-drift tolerances, and **impossible travel / teleportation alerts**.
- **NLP Alibi Claim Extractor**: Automatically identifies self-reported location and offline claims (`"I was asleep at home"`, `"phone died"`, `"still at dinner"`) and cross-checks them against high-reliability digital logs.
- **5 Interactive Vector Visualizations (100% offline-capable SVG)**:
  - **Multi-Track Swimming-Lane Timeline** with animated contradiction arcs
  - **Geo-Forensic Spatial Map** with WGS-84 coordinate projection & impossible-jump vectors
  - **Spacetime Minkowski Feasibility Cone** (Distance × Time speed-limit proof!)
  - **NetworkX Contradiction Knowledge Graph** with degree centrality metrics
  - **Alibi Credibility Gauge** (0–100) + **Live Incident Reconstruction Playback Scrubber**
- **Real-Time Sensitivity Sliders**: Adjust *Max Plausible Speed*, *Clock Drift Tolerance*, and *Alibi Window* to re-run physics checks live on the backend.
- **Responsible-AI & Courtroom Brief**: Generates tailored cross-examination questions, **benign alternative hypotheses** (MAC spoofing, guest Uber trips, NTP skew), immutable **SHA-256 chain-of-custody logs**, and printable **HTML/PDF, JSON, and CSV** reports.
- **Optional Gemini Live Synthesis**: Set `GEMINI_API_KEY` to enhance executive summaries with Gemini 2.0 Flash (runs cleanly offline without any key).

## Quickstart

```bash
pip install -r requirements.txt
python run.py
```

Open **http://127.0.0.1:5055** in your browser.

## Run Automated Tests

```bash
pytest -v
```

## Architecture

```
chronotrace/
├── backend/
│   ├── server.py        # Werkzeug REST API + static SPA server
│   ├── db.py            # SQLite persistence + SHA-256 custody ledger
│   ├── forensics.py     # Haversine physics, NLP claims, NetworkX graph & AI brief
│   ├── parsers.py       # CSV / JSON / TXT / LOG / Pillow EXIF image parser
│   └── seed_cases.py    # 3 pre-loaded hackathon demo cases
├── frontend/
│   ├── index.html       # Single-page forensic workspace
│   ├── styles.css       # Obsidian command-center design system
│   └── js/              # Modular ES frontend (api, charts, views, app, utils)
├── sample_evidence/     # Drag-and-drop sample CSV/JSON/LOG + EXIF-tagged JPEG
├── tests/
│   └── test_chronotrace.py
└── run.py
```
