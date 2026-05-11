# Interview Explanation Guide

## 30-Second Elevator Pitch

"I built a GenAI-powered SOC copilot that takes raw SSH honeypot logs, runs a hybrid rule-based and ML detection pipeline to find suspicious events, correlates them into attack chains mapped to MITRE ATT&CK stages, scores each chain with a weighted risk formula, and then generates structured analyst-quality summaries — all offline, no external API. The dashboard shows the full narrative from first failed login to C2 connection, with risk gauge, playbook recommendations, and simulated SOC response actions."

---

## Technical Walkthrough

### Module 1 — Data Layer (`src/data/`)
Synthetic Cowrie SSH honeypot logs (JSONL) and a broader CSV event set. I designed the data to cover the full attack lifecycle: brute force → login → recon → payload download → C2. The `sample_generator.py` creates deterministic but realistic data programmatically, so the demo always works.

### Module 2 — Log Parser (`src/parsing/log_parser.py`)
Normalizes heterogeneous log formats (Cowrie JSONL, CSV) into a unified `NormalizedEvent` Pydantic model. Key design decision: severity_hint inference runs on raw text so the system degrades gracefully on novel log formats.

### Module 3 — Detection (`src/detection/`)
Two layers:
- **Rule engine** (`rules.py`): 6 named rules, each with a clear severity, threshold, and evidence list. The most important is `RULE_POSSIBLE_COMPROMISE` — it fires only when the full attack sequence is confirmed (failures → success → suspicious cmd), reducing false positives.
- **IsolationForest** (`anomaly_model.py`): extracts 6 numeric features per session (events/min, unique commands, failed ratio, payload keyword count, unique targets, total events), trains on all sessions, and flags statistical outliers. This catches novel attack patterns that rules miss.

### Module 4 — Attack Chain Builder (`src/correlation/attack_chain_builder.py`)
This is the core differentiator. It groups events by source IP, splits them into sessions using a 30-minute gap window, then infers MITRE-inspired stages for each event. The result is a `stage_timeline` — an ordered narrative of *what happened when* — which becomes the direct input to the GenAI summary generator.

### Module 5 — Risk Score (`src/risk/risk_score.py`)
A transparent, explainable scoring formula with 7 weighted factors summing to a 0–10 score. Every factor contribution is surfaced in the UI, so an analyst can understand exactly *why* a chain scored 9.2.

### Module 6 — Mock GenAI Provider (`src/genai/`)
The mock provider generates realistic summaries by filling structured templates with real data from the chain. Instead of `"suspicious activity detected"`, it produces `"Between 14:32 and 14:58, source IP 192.168.10.55 made 47 failed SSH login attempts..."`. This demonstrates understanding of GenAI prompt design and grounded generation — without requiring any API key.

### Module 7 — Playbook Engine (`src/playbooks/`)
A priority-ordered rule-to-playbook mapping. The most severe applicable playbook wins. Each playbook is a structured incident response guide (containment, investigation, remediation, escalation).

### Module 8 — FastAPI Backend (`src/api/`)
Production-oriented REST API with API key auth (`X-API-Key` header), Pydantic v2 request/response validation, proper HTTP error codes, and structured logging.

---

## What Makes It AI / ML

| Component | Type | Why |
|-----------|------|-----|
| IsolationForest | Classical ML (unsupervised) | Detects statistical anomalies in session feature space without labeled data |
| Feature engineering | ML fundamentals | Transforms raw events into numeric vectors that capture attacker behaviour |
| Session windowing | Time-series technique | Groups events into meaningful behavioral units |
| Rule engine | Expert system | Encodes domain knowledge efficiently |
| Mock GenAI provider | Template-based NLG | Structured generation grounded in data |

---

## What Makes It GenAI

- **Structured generation**: the output isn't a raw string — it's a typed `AnalystSummary` schema with sections (executive summary, timeline, intent, recommendations)
- **Data-grounded output**: every sentence in the summary references actual values from the chain (IP, timestamp, command, risk score) — no hallucination
- **Prompt template design**: `prompt_templates.py` demonstrates template engineering, the same skill used with real LLMs
- **Provider abstraction**: `GenAIProvider` ABC means swapping mock → OpenAI/Anthropic is a one-line config change

---

## What Makes It Security-Relevant

- MITRE ATT&CK stage mapping (Reconnaissance → Credential Access → Initial Access → Execution → Payload Download → C2 → Compromise)
- Detection rules based on real-world attacker TTP patterns
- Incident response playbooks following SOC best practices
- Risk scoring methodology inspired by CVSS and NIST risk frameworks

---

## How It Maps to Real Tools

| This Project | Real-World Equivalent |
|---|---|
| Rule engine | Sigma rules in Microsoft Sentinel / Splunk SPL |
| Attack chain builder | Sentinel Incident correlation / Splunk ES |
| Risk score | Microsoft Secure Score / CVSS |
| GenAI summary | Microsoft Security Copilot / Splunk AI Assistant |
| Playbook engine | Microsoft Sentinel Playbooks / SOAR automation |
| FastAPI backend | SIEM REST API / webhook integration |

---

## What I Would Build Next

1. **Real LLM integration** — swap mock provider with Claude or GPT-4 via the `GenAIProvider` ABC (already designed for this)
2. **Streaming log ingestion** — Kafka/Redis queue feeding real-time events instead of batch files
3. **SOAR hooks** — real `block_ip()` via firewall API, real ticket creation via Jira/ServiceNow
4. **Multi-tenant** — per-organisation baseline for anomaly detection
5. **Fine-tuned model** — train a security-domain LLM on labeled SOC analyst reports
