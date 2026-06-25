# AI API Security Auditor Agent

An autonomous AI agent that performs **safe, read-only security analysis** on REST APIs. Given an OpenAPI/Swagger URL or API base URL, it reasons about potential vulnerabilities, designs validation experiments, collects evidence, and produces a professional security report.

Built with **LangGraph**, **OpenAI**, **FastAPI**, and **Streamlit** — designed as a portfolio-grade project demonstrating LLM reasoning, multi-agent workflows, and API security expertise.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![LangGraph](https://img.shields.io/badge/LangGraph-Multi--Agent-green)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688)
![Streamlit](https://img.shields.io/badge/Streamlit-UI-FF4B4B)
![License](https://img.shields.io/badge/License-MIT-yellow)

---

## Project Overview

Traditional API security testing requires manual expertise and time-consuming checklists. This project automates the **reasoning and validation loop**:

1. **Reads** OpenAPI/Swagger documentation
2. **Discovers** endpoints, parameters, and auth requirements
3. **Generates** security hypotheses using LLM reasoning
4. **Plans** safe, non-destructive validation experiments
5. **Executes** HTTP tests and collects evidence
6. **Analyzes** results to confirm or refute findings
7. **Produces** a professional Markdown security report with risk scores

> **Safety First:** This tool never performs destructive actions. No DELETE requests, no data modification, no exploitation payloads — only read-only validation.

---

## Architecture Diagram

```mermaid
flowchart TB
    subgraph UI["Streamlit UI"]
        Input[API URL Input]
        Dashboard[Security Dashboard]
        Report[Report Viewer]
    end

    subgraph API["FastAPI Backend"]
        REST["/audit endpoints"]
        History[Scan History DB]
    end

    subgraph Workflow["LangGraph Pipeline"]
        A1[📄 Doc Reader]
        A2[🔍 Endpoint Discovery]
        A3[💡 Hypothesis Generator]
        A4[🧪 Experiment Planner]
        A5[✅ Validation Agent]
        A6[🔬 Evidence Analyzer]
        A7[📋 Report Generator]
    end

    subgraph External["External Services"]
        OpenAI[OpenAI API]
        Target[Target REST API]
        SQLite[(SQLite DB)]
    end

    Input --> Workflow
    Workflow --> Dashboard
    A1 --> A2 --> A3 --> A4 --> A5 --> A6 --> A7
    A3 & A4 & A6 & A7 --> OpenAI
    A5 --> Target
    A7 --> Report
    REST --> Workflow
    Workflow --> SQLite
    History --> SQLite
```

---

## Workflow Diagram

```mermaid
sequenceDiagram
    participant User
    participant UI as Streamlit UI
    participant Graph as LangGraph
    participant LLM as OpenAI
    participant API as Target API

  User->>UI: Enter OpenAPI URL / Base URL
    UI->>Graph: Start Audit

    Graph->>Graph: 1. Fetch & Parse OpenAPI Spec
    Graph->>Graph: 2. Extract Endpoints & Auth
    Graph->>LLM: 3. Generate Security Hypotheses
    LLM-->>Graph: Hypotheses (IDOR, Missing Auth, etc.)
    Graph->>LLM: 4. Plan Safe Experiments
    LLM-->>Graph: Experiment Plans

    loop For each experiment
        Graph->>API: 5. Execute Safe HTTP Request
        API-->>Graph: Status, Headers, Body
    end

    Graph->>LLM: 6. Analyze Evidence
    LLM-->>Graph: Findings (Confirmed/Likely/Not Confirmed)
    Graph->>LLM: 7. Generate Security Report
    LLM-->>Graph: Markdown Report

    Graph-->>UI: Report + Score + Evidence
    UI-->>User: Dashboard & Export Options
```

---

## Features

| Feature | Description |
|---------|-------------|
| **Multi-Agent Pipeline** | 7 specialized LangGraph agents with distinct responsibilities |
| **LLM Reasoning** | OpenAI-powered hypothesis generation and evidence analysis |
| **Safe Validation** | Guardrails block destructive methods and dangerous payloads |
| **OpenAPI Support** | Swagger 2.0 and OpenAPI 3.x parsing |
| **Auto-Discovery** | Finds OpenAPI specs from API base URLs |
| **Security Score** | 0–100 score based on confirmed findings |
| **Report Export** | Download Markdown or PDF reports |
| **Agent Reasoning Log** | Transparent view of each agent's decisions |
| **Dark Mode UI** | Streamlit dashboard with dark/light themes |

### Security Categories Tested

- Missing Authentication
- Broken Authorization / IDOR
- Sensitive Data Exposure
- Missing Rate Limiting
- HTTP Verb Tampering
- Input Validation Issues
- Information Disclosure (Error Messages)
- Excessive Data Exposure
- Weak Security Headers / CORS

---

## Installation

### Prerequisites

- Python 3.10+
- OpenAI API key

### Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/ai-api-security-auditor.git
cd ai-api-security-auditor

# Create virtual environment
python -m venv venv
source venv/bin/activate        # Linux/macOS
# venv\Scripts\activate         # Windows

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env and add your OPENAI_API_KEY
```

### Run the Streamlit UI

```bash
streamlit run app.py
```

Open [http://localhost:8501](http://localhost:8501)

### Run the FastAPI Backend (optional)

```bash
uvicorn api_server:app --reload --port 8000
```

API docs at [http://localhost:8000/docs](http://localhost:8000/docs)

---

## Usage

### Streamlit UI

1. Enter an **OpenAPI/Swagger URL** or **API Base URL**
2. Optionally provide a **Bearer Token** for authenticated testing
3. Click **Start Security Audit**
4. Watch real-time progress and agent reasoning
5. Review findings, evidence, and the security report
6. Export as Markdown or PDF

### Demo APIs

Try these public OpenAPI specs:

- `https://petstore.swagger.io/v2/swagger.json`
- `https://petstore3.swagger.io/api/v3/openapi.json`

### FastAPI Endpoints

```bash
# Synchronous audit
curl -X POST http://localhost:8000/audit \
  -H "Content-Type: application/json" \
  -d '{"url": "https://petstore.swagger.io/v2/swagger.json", "input_type": "openapi_url"}'
```

---

## Project Structure

```
ai-api-security-auditor/
├── app.py                  # Streamlit UI
├── api_server.py           # FastAPI REST backend
├── config.py               # Environment configuration
├── agents/                 # LangGraph agent nodes
│   ├── doc_reader.py       # Agent 1: Documentation Reader
│   ├── endpoint_discovery.py  # Agent 2: Endpoint Discovery
│   ├── hypothesis_generator.py  # Agent 3: Security Hypotheses
│   ├── experiment_planner.py  # Agent 4: Experiment Planner
│   ├── validation_agent.py    # Agent 5: Validation Executor
│   ├── evidence_analyzer.py   # Agent 6: Evidence Analyzer
│   └── report_generator.py    # Agent 7: Report Generator
├── workflows/
│   ├── state.py            # LangGraph shared state
│   └── audit_graph.py      # Pipeline orchestration
├── models/
│   └── schemas.py          # Pydantic data models
├── prompts/                # LLM prompt templates
├── utils/                  # OpenAPI parser, HTTP client, safety
├── reports/                # Generated reports
├── tests/                  # pytest test suite
├── requirements.txt
├── .env.example
└── README.md
```

---

## Screenshots

> _Add screenshots after running the app locally._

| Dashboard | Findings | Report |
|-----------|----------|--------|
| _Security score dashboard_ | _Finding details with evidence_ | _Markdown security report_ |

## Demo GIF

> _Record a demo GIF showing: URL input → progress bar → agent log → findings → report export._

---

## Running Tests

```bash
pytest tests/ -v
```

Tests cover safety guardrails, OpenAPI parsing, and the agent pipeline (with LLM calls mocked).

---

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENAI_API_KEY` | — | Your OpenAI API key |
| `OPENAI_MODEL` | `gpt-4o-mini` | LLM model for reasoning |
| `MAX_ENDPOINTS` | `50` | Max endpoints to analyze |
| `MAX_EXPERIMENTS_PER_ENDPOINT` | `5` | Experiments per endpoint |
| `REQUEST_TIMEOUT_SECONDS` | `10` | HTTP request timeout |

---

## Future Improvements

- [ ] Support for GraphQL API introspection
- [ ] OAuth2 flow testing (authorization code, client credentials)
- [ ] Integration with OWASP API Security Top 10 checklist
- [ ] CI/CD GitHub Action for automated API scanning
- [ ] Multi-tenant scan scheduling
- [ ] Comparison reports across scan versions
- [ ] Custom security policy rules engine
- [ ] WebSocket endpoint analysis
- [ ] SARIF export for GitHub Code Scanning
- [ ] Rate limiting detection with statistical analysis

---

## Disclaimer

This tool is intended for **authorized security testing only**. Always obtain permission before scanning APIs you do not own. Findings require manual verification — automated analysis may produce false positives. The authors are not responsible for misuse.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
