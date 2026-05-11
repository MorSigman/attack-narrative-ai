# Architecture

## Component Diagram (Mermaid)

```mermaid
graph TD
    A[Sample Logs\ncowrie.jsonl + events.csv] --> B[loader.py]
    B --> C[log_parser.py\nNormalizedEvent]
    C --> D[rules.py\n6 Detection Rules]
    C --> E[anomaly_model.py\nIsolationForest]
    D --> F[attack_chain_builder.py\nAttackChain + Stage Timeline]
    E --> F
    F --> G[risk_score.py\nWeighted 0-10 Score]
    F --> H[mock_provider.py\nAnalystSummary]
    G --> H
    F --> I[playbook_engine.py\nPlaybook Match]
    H --> J[dashboard.py\nStreamlit UI]
    G --> J
    I --> J
    F --> K[api/main.py\nFastAPI]
    G --> K
    H --> K
```

## Data Flow

```
Raw JSONL/CSV
     │
     ▼ loader.py (no transformation)
List[Dict[str, Any]]
     │
     ▼ log_parser.py
List[NormalizedEvent]   ← Pydantic v2, validated, typed
     │
     ├──▶ rules.py ──────────────────────────────┐
     │    per source_ip: 6 DetectionResult objs  │
     │                                           │
     ├──▶ anomaly_model.py                       │
     │    per source_ip: AnomalyResult            │
     │                                           │
     ▼                                           │
attack_chain_builder.py ◄───────────────────────┘
     │  groups by IP, sessions, infers stages
     ▼
List[AttackChain]
     │
     ├──▶ risk_score.py → Dict[chain_id, RiskScore]
     │
     ├──▶ summary_service.py → Dict[chain_id, AnalystSummary]
     │    (uses MockGenAIProvider by default)
     │
     └──▶ playbook_engine.py → List[PlaybookMatch]
```

## Design Decisions

### Why IsolationForest?
- Unsupervised — no need for labeled attack/normal data
- Handles high-dimensional feature spaces well
- Fast inference — suitable for real-time use
- Interpretable contamination parameter

### Why session windowing (30 min)?
Mirrors real SOC practice — events with >30 min gaps are unlikely to be the same attack session. Configurable via `SESSION_WINDOW_MINUTES` env var.

### Why a mock GenAI provider?
- Zero dependencies — works offline, in Docker, in CI
- Demonstrates the same structured generation principles as a real LLM
- Avoids API costs for a portfolio demo
- The `GenAIProvider` ABC makes swapping to Claude/GPT-4 a config change

### Why Pydantic v2?
- Runtime type validation at every system boundary
- Automatic JSON serialisation for the API
- IDE autocompletion reduces development errors

## Production Considerations

| Concern | Current | Production Path |
|---------|---------|----------------|
| Log ingestion | Batch file load | Kafka consumer / Fluent Bit |
| Storage | In-memory | PostgreSQL + TimescaleDB |
| Auth | Simple header key | OAuth2 / JWT + RBAC |
| Scalability | Single process | Async FastAPI + worker pool |
| Real-time | Not supported | Redis pub/sub + SSE streaming |
| LLM provider | Mock | Claude API with caching |
| Monitoring | Logging only | Prometheus + Grafana |
