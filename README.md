# CyberGuard AI

Plataforma de segurança digital que analisa URLs, mensagens e ficheiros em busca de ameaças, combinando a API VirusTotal com análise heurística local.

## Funcionalidades

| Funcionalidade | Descrição |
|----------------|-----------|
| **Análise de URL** | Verifica links suspeitos via VirusTotal (72+ motores) + heurística local |
| **Análise de Mensagem** | Deteta phishing, urgência falsa e links encurtados |
| **Análise de Ficheiro** | Upload + hash SHA-256 + verificação VirusTotal |
| **Histórico de Scans** | Registo persistente com filtros e exportação CSV |
| **Modo Offline** | Análise heurística funciona sem API |
| **Dark/Light Mode** | Alternância de tema persistida localmente |

## Arquitetura

```
┌─────────────────────────────────────────────────────────┐
│                     Utilizador                          │
└───────────────────────┬─────────────────────────────────┘
                        │ HTTP
┌───────────────────────▼─────────────────────────────────┐
│              Flask (app.py) — porta 5000                │
│                                                         │
│  GET  /                   → index.html (dashboard)      │
│  GET  /url-analysis       → formulário de URL           │
│  GET  /message-analysis   → formulário de mensagem      │
│  GET  /file-analysis      → formulário de ficheiro      │
│  GET  /history            → histórico de análises       │
│  GET  /about              → equipa e projeto            │
│                                                         │
│  POST /api/analyze/url    → url_analyzer.py             │
│  POST /api/analyze/message→ message_analyzer.py         │
│  POST /api/analyze/file   → file_analyzer.py            │
│  GET  /api/history        → database/db.py              │
│  DELETE /api/history      → database/db.py              │
│  GET  /api/history/export/csv → CSV download            │
└───────┬────────────────────────────────┬────────────────┘
        │                                │
┌───────▼────────┐              ┌────────▼────────────────┐
│  SQLite (db)   │              │   VirusTotal API v3      │
│  database/db.py│              │   (opcional, via key)    │
└────────────────┘              └─────────────────────────┘
```

## Fluxo de Análise

```
Pedido do utilizador
        │
        ▼
   Validação de input (Flask)
        │
        ├─── Análise heurística local ──────► resultado imediato
        │         (url/message/file_analyzer.py)
        │
        └─── API VirusTotal (se key configurada) ─► enriquecimento
                        │
                        ▼
                 Guardar em SQLite
                        │
                        ▼
                 Resposta JSON ao cliente
```

## Stack Tecnológica

| Camada | Tecnologia |
|--------|------------|
| Frontend | HTML5 + CSS3 (variáveis CSS) + JavaScript |
| Backend | Python 3.11 / Flask |
| Base de dados | SQLite (via módulo `database/db.py`) |
| API externa | VirusTotal v3 |
| CI/CD | GitHub Actions |
| Testes | pytest + testes unitários e de integração |

## Estrutura do Projeto

```
/
├── index.html                    # App frontend standalone
├── .github/
│   └── workflows/
│       └── ci.yml                # Pipeline CI/CD
├── cyberguard-ai/
│   ├── app.py                    # Servidor Flask (rotas + API)
│   ├── requirements.txt
│   ├── .env.example              # Exemplo de variáveis de ambiente
│   ├── database/
│   │   └── db.py                 # Inicialização e queries SQLite
│   ├── services/
│   │   ├── url_analyzer.py       # Heurística + cache de URLs
│   │   ├── message_analyzer.py   # Deteção de phishing em mensagens
│   │   ├── file_analyzer.py      # Metadados + integração VirusTotal
│   │   └── claude_service.py     # Explicações AI (opcional)
│   ├── templates/
│   │   ├── base.html             # Layout com sidebar e dark/light mode
│   │   ├── index.html            # Dashboard
│   │   ├── url_analysis.html
│   │   ├── message_analysis.html
│   │   ├── file_analysis.html
│   │   ├── history.html          # Histórico com filtros
│   │   └── about.html            # Equipa
│   └── tests/
│       ├── test_url_analyzer.py
│       ├── test_message_analyzer.py
│       └── test_integration.py   # Testes de integração Flask
```

## Variáveis de Ambiente

| Variável | Descrição | Default |
|----------|-----------|---------|
| `VIRUSTOTAL_API_KEY` | Chave da API VirusTotal | *(vazio = modo offline)* |
| `MAX_UPLOAD_SIZE` | Tamanho máximo de upload em bytes | `1048576` (1 MB) |

Copia `.env.example` para `.env` e preenche os valores.

## Executar Localmente

```bash
cd cyberguard-ai
pip install -r requirements.txt
cp .env.example .env        # configurar VIRUSTOTAL_API_KEY
python app.py
# → http://localhost:5000
```

## Correr os Testes

```bash
cd cyberguard-ai
pip install pytest
pytest tests/ -v
```

## CI/CD

O pipeline GitHub Actions (`.github/workflows/ci.yml`) corre automaticamente em cada push e pull request:
- **Job `test`**: instala dependências e corre todos os testes com pytest
- **Job `lint`**: verifica estilo do código Python com flake8

---

*Projeto Escolar 2024/25 · 10.º ano · Programação e Sistemas de Informação · EPAD LP1A*
