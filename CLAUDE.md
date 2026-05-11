# Project Instructions for Claude Code

You are building a high-quality portfolio project for a junior AI Engineer role in a Security team.

Project name:
Attack Narrative AI — GenAI SOC Copilot

Core goal:
Build a safe, local, portfolio-ready AI system that analyzes security logs, detects suspicious cyber events, correlates them into attack narratives, assigns risk scores, and generates GenAI-style analyst summaries and recommended response actions.

Important constraints:
- Do not build malware.
- Do not perform real attacks.
- Do not scan real networks.
- Do not collect data from private computers.
- Use only sample logs, simulated logs, or local honeypot logs.
- Automation actions must be simulated only.
- The project must run locally and be safe to present in a job interview.

Preferred stack:
- Python
- pandas
- scikit-learn
- FastAPI
- Streamlit
- Pydantic
- pytest
- Docker
- optional LLM provider abstraction

Quality requirements:
- Clean folder structure.
- Clear README.
- Good dashboard UX.
- Sample data included.
- Evaluation included.
- Tests included.
- No secrets committed.
- Use .env.example for configuration.
- App should run even without an external LLM API by using a mock/local GenAI summarizer.