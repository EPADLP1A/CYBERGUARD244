# CyberGuard AI

A digital security platform that analyzes URLs, messages, and files for threats using the VirusTotal API and local heuristic analysis.

## Features

- **URL Analysis** — checks suspicious links via VirusTotal (72+ engines)
- **Message Analysis** — detects phishing, fake urgency, and shortened links
- **File Analysis** — upload and scan with SHA-256 hash + VirusTotal
- **Scan History** — local log of recent scans (localStorage)
- **Heuristic Fallback** — offline analysis when the API is unavailable

## Tech Stack

| Layer | Technology |
|-------|------------|
| Frontend | HTML + CSS + JS (single-file) |
| External API | VirusTotal v3 |
| Backend (optional) | Python / Flask |

## Project Structure

```
/
├── index.html          # Full frontend app
├── cyberguard-ai/
│   ├── app.py          # Flask server
│   ├── requirements.txt
│   ├── services/
│   │   ├── url_analyzer.py
│   │   ├── message_analyzer.py
│   │   ├── file_analyzer.py
│   │   └── claude_service.py
│   └── tests/
│       ├── test_url_analyzer.py
│       └── test_message_analyzer.py
```

## Running Locally

### Frontend (open directly in browser)
```bash
open index.html
```

### Backend Flask (optional)
```bash
cd cyberguard-ai
cp .env.example .env
# Edit .env and add your VIRUSTOTAL_API_KEY (never commit .env)
pip install -r requirements.txt
python app.py
```

## Presentation & Demo

- **Slides:** [`docs/apresentacao/slides.html`](docs/apresentacao/slides.html) (open in any browser, navigate with `←` / `→` / `Space` and press `F` for fullscreen)
- **Live Demo Script:** [`docs/apresentacao/guiao_demo.md`](docs/apresentacao/guiao_demo.md)

## Design

Dark editorial aesthetic with animated wave background (red & white), Liquid Glass panels, Instrument Serif typography, and VirusTotal API integration.

---

Projeto Escolar 2024/25 · 10.º ano · Programação e Sistemas de Informação
