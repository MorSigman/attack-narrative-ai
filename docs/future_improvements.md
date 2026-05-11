# Future Improvements

Ranked by impact × effort.

## High Impact, Low Effort

1. **Real LLM integration** (Complexity: S)
   Implement `AnthropicProvider` and `OpenAIProvider` subclasses of `GenAIProvider`.
   The architecture already supports provider switching via `GENAI_PROVIDER` env var.

2. **Sigma rule support** (Complexity: M)
   Parse standard Sigma YAML detection rules and translate them into the `DetectionResult` interface.
   Makes the system compatible with the community rule ecosystem.

3. **Persistent storage** (Complexity: M)
   Add SQLite/PostgreSQL backend. Store chains, risk scores, and summaries across sessions.
   Add `/chains` and `/summaries` GET endpoints to the API.

## High Impact, Higher Effort

4. **Real-time streaming ingestion** (Complexity: L)
   Kafka consumer → async event queue → live dashboard updates via SSE.
   Required for production SOC use.

5. **Fine-tuned LLM for security summarisation** (Complexity: XL)
   Collect labeled SOC analyst reports. Fine-tune a small LLM (Llama-3, Mistral) on (chain → analyst summary) pairs.
   Enables domain-specific reasoning beyond template filling.

6. **SOAR integration** (Complexity: M)
   Replace simulated response buttons with real API calls:
   - Block IP via pfSense/Palo Alto API
   - Create Jira/ServiceNow ticket
   - Send Slack/Teams alert
   - Trigger quarantine via EDR API (CrowdStrike, SentinelOne)

7. **Multi-tenant baseline** (Complexity: L)
   Per-organisation normal behaviour model. Train IsolationForest on each tenant's baseline
   separately to reduce false positives in heterogeneous environments.

## Lower Impact

8. **MITRE ATT&CK full mapping** (Complexity: M)
   Map each rule to official ATT&CK technique IDs (e.g., T1110 — Brute Force).
   Surface technique IDs in the UI and link to MITRE website.

9. **Threat intelligence feed integration** (Complexity: M)
   Enrich source IPs against local feed (MISP, AlienVault OTX export) at analysis time.

10. **Detection evaluation dashboard** (Complexity: S)
    Expose the evaluation metrics in the Streamlit UI as a tab, so users can see
    precision/recall in real time as they adjust detection thresholds.
