# Limitations

## Intentional Limitations (Demo / Portfolio Scope)

### 1. Synthetic data only
All logs are generated programmatically. The detection rules are tuned to this synthetic data and may not generalise to production log formats without re-tuning.

### 2. Mock GenAI provider — not a real LLM
The mock provider fills structured templates with real data. It does not:
- Reason about novel attack patterns it hasn't seen
- Adapt tone to analyst expertise level
- Generate novel threat intelligence

A real integration (Claude API, GPT-4) would require `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` and a real `GenAIProvider` subclass. The architecture is designed for this — see `src/genai/base.py`.

### 3. Batch processing only
The current system loads a static log file. It does not support streaming real-time ingestion. Adding Kafka or a WebSocket listener would be the next step.

### 4. IsolationForest requires a minimum session count
With fewer than 2 source IPs, anomaly training is skipped. In practice, a model pre-trained on a large normal-behaviour baseline would be loaded from disk.

### 5. No persistent storage
All analysis state lives in memory / Streamlit session state. Reloading the page clears results. A real system would persist chains and summaries to a database.

### 6. Single-node only
No distributed processing. A real SOC ingesting millions of events/day would need Spark, Flink, or similar.

### 7. No authentication on the dashboard
The Streamlit app has no login. The FastAPI backend has a simple API key check (`X-API-Key: demo-key`). Neither is suitable for production without proper OAuth2/RBAC.
