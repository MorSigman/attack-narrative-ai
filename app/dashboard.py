"""
Attack Narrative AI — Streamlit Dashboard
Dark-themed, production-quality SOC Copilot interface.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import json
import time
from datetime import datetime
from typing import Dict, List, Optional

import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
import streamlit as st

from src.config import settings
from src.correlation.attack_chain_builder import AttackChain, build_attack_chains
from src.data.sample_generator import generate_cowrie_jsonl, generate_synthetic_csv_rows
from src.detection.anomaly_model import train_and_score
from src.detection.rules import get_all_source_ips, get_triggered_rules, run_all_rules
from src.genai.summary_service import SummaryService
from src.parsing.log_parser import NormalizedEvent, parse_records
from src.playbooks.playbook_engine import get_primary_playbook, match_playbooks
from src.risk.risk_score import RiskScore, score_all_chains

# ─── Page config ─────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="Attack Narrative AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Custom CSS ──────────────────────────────────────────────────────────────

st.markdown("""
<style>
    /* Dark theme enhancements */
    .main { background-color: #0e1117; }

    .metric-card {
        background: linear-gradient(135deg, #1a1d27 0%, #242836 100%);
        border: 1px solid #2d3246;
        border-radius: 12px;
        padding: 20px 24px;
        margin: 4px;
    }
    .metric-card h3 { color: #8b96b0; font-size: 13px; font-weight: 500; margin: 0 0 8px 0; letter-spacing: 0.5px; text-transform: uppercase; }
    .metric-card .value { color: #e8eaf0; font-size: 32px; font-weight: 700; margin: 0; }
    .metric-card .delta { color: #5c8dff; font-size: 12px; margin-top: 4px; }

    .severity-critical { color: #ff4b4b; font-weight: 700; }
    .severity-high     { color: #ff8c00; font-weight: 700; }
    .severity-medium   { color: #ffd700; font-weight: 600; }
    .severity-low      { color: #00cc88; font-weight: 600; }

    .genai-card {
        background: linear-gradient(135deg, #1a1f35 0%, #1e2540 100%);
        border: 1px solid #3a4266;
        border-left: 4px solid #5c8dff;
        border-radius: 12px;
        padding: 24px;
        margin: 12px 0;
    }
    .genai-section-title { color: #8b96b0; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 8px; }
    .genai-text { color: #d0d5e8; font-size: 14px; line-height: 1.7; }

    .confidence-high   { background: #1a3a2a; color: #00cc88; border: 1px solid #00cc88; padding: 3px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }
    .confidence-medium { background: #3a2a10; color: #ffd700; border: 1px solid #ffd700; padding: 3px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }
    .confidence-low    { background: #3a1a1a; color: #ff8c00; border: 1px solid #ff8c00; padding: 3px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }

    .stage-badge { display: inline-block; margin: 2px 4px; padding: 4px 12px; border-radius: 16px; font-size: 12px; font-weight: 600; }
    .stage-recon        { background: #1e2a3a; color: #5c9eff; border: 1px solid #5c9eff; }
    .stage-credential   { background: #2a1a2a; color: #cc66ff; border: 1px solid #cc66ff; }
    .stage-access       { background: #2a2a1a; color: #ffd700; border: 1px solid #ffd700; }
    .stage-execution    { background: #3a2210; color: #ff8c00; border: 1px solid #ff8c00; }
    .stage-payload      { background: #3a1810; color: #ff5522; border: 1px solid #ff5522; }
    .stage-c2           { background: #3a1010; color: #ff2244; border: 1px solid #ff2244; }
    .stage-compromise   { background: #4a0000; color: #ff0000; border: 1px solid #ff0000; }

    .action-note { color: #5c6a80; font-size: 12px; font-style: italic; margin-top: 8px; }
    .divider { border: none; border-top: 1px solid #2d3246; margin: 20px 0; }
    stButton>button { border-radius: 8px; }
</style>
""", unsafe_allow_html=True)

# ─── Stage colour map ─────────────────────────────────────────────────────────

STAGE_COLORS = {
    "Reconnaissance":     "#5c9eff",
    "Credential Access":  "#cc66ff",
    "Initial Access":     "#ffd700",
    "Execution":          "#ff8c00",
    "Payload Download":   "#ff5522",
    "C2 Communication":   "#ff2244",
    "Possible Compromise":"#ff0000",
}

STAGE_CSS_CLASS = {
    "Reconnaissance":     "stage-recon",
    "Credential Access":  "stage-credential",
    "Initial Access":     "stage-access",
    "Execution":          "stage-execution",
    "Payload Download":   "stage-payload",
    "C2 Communication":   "stage-c2",
    "Possible Compromise":"stage-compromise",
}

SEVERITY_COLOR = {
    "Critical": "#ff4b4b",
    "High":     "#ff8c00",
    "Medium":   "#ffd700",
    "Low":      "#00cc88",
}

# ─── Session state ────────────────────────────────────────────────────────────

if "analysis_done" not in st.session_state:
    st.session_state.analysis_done = False
if "events" not in st.session_state:
    st.session_state.events = []
if "chains" not in st.session_state:
    st.session_state.chains = []
if "risk_scores" not in st.session_state:
    st.session_state.risk_scores = {}
if "summaries" not in st.session_state:
    st.session_state.summaries = {}
if "response_log" not in st.session_state:
    st.session_state.response_log = []


# ─── Analysis pipeline ────────────────────────────────────────────────────────

def run_pipeline(raw_records: list, fmt: str, extra_csv: list = None) -> None:
    """Run full analysis and store results in session state."""
    with st.spinner("Parsing logs..."):
        events = parse_records(raw_records, source_format=fmt)
        if extra_csv:
            events = events + parse_records(extra_csv, source_format="csv")
    if not events:
        st.error("No valid events could be parsed.")
        return

    with st.spinner("Running detection rules..."):
        all_ips = get_all_source_ips(events)
        triggered_by_ip = {}
        for ip in all_ips:
            results = run_all_rules(events, ip, brute_force_threshold=settings.brute_force_threshold)
            triggered_by_ip[ip] = get_triggered_rules(results)

    with st.spinner("Anomaly detection (IsolationForest)..."):
        anomaly_results = train_and_score(events)

    with st.spinner("Building attack chains..."):
        chains = build_attack_chains(
            events, triggered_by_ip, anomaly_results,
            window_minutes=settings.session_window_minutes,
        )

    with st.spinner("Scoring risk..."):
        risk_scores = score_all_chains(chains)

    with st.spinner("Generating GenAI summaries (mock provider)..."):
        service = SummaryService()
        summaries = service.summarise_all(chains, risk_scores)

    st.session_state.events = events
    st.session_state.chains = chains
    st.session_state.risk_scores = risk_scores
    st.session_state.summaries = summaries
    st.session_state.analysis_done = True
    st.success(f"Analysis complete — {len(events)} events, {len(chains)} chains detected.")


# ─── Sidebar ─────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("## 🛡️ Attack Narrative AI")
    st.markdown("**GenAI SOC Copilot**")
    st.divider()

    st.markdown("### Data Source")
    if st.button("▶ Load Demo Logs (Cowrie + CSV)", use_container_width=True, type="primary"):
        raw_cowrie = generate_cowrie_jsonl()
        raw_csv = generate_synthetic_csv_rows()
        run_pipeline(raw_cowrie, fmt="cowrie", extra_csv=raw_csv)

    st.divider()
    st.markdown("### Upload Custom Logs")
    uploaded = st.file_uploader("Upload JSONL or CSV", type=["jsonl", "csv"])
    if uploaded:
        fmt = "cowrie" if uploaded.name.endswith(".jsonl") else "csv"
        import io, csv as csv_mod
        if fmt == "cowrie":
            raw = [json.loads(line) for line in uploaded.read().decode().splitlines() if line.strip()]
        else:
            reader = csv_mod.DictReader(io.StringIO(uploaded.read().decode()))
            raw = [dict(row) for row in reader]
        if st.button("Analyze uploaded file", use_container_width=True):
            run_pipeline(raw, fmt=fmt)

    st.divider()
    st.markdown("### Settings")
    st.caption(f"Provider: **{settings.genai_provider}** (offline)")
    st.caption(f"Session window: **{settings.session_window_minutes} min**")
    st.caption(f"Brute-force threshold: **{settings.brute_force_threshold}** failures")

# ─── Main title ──────────────────────────────────────────────────────────────

st.markdown(
    "<h1 style='color:#e8eaf0; margin-bottom:4px;'>🛡️ Attack Narrative AI</h1>"
    "<p style='color:#8b96b0; margin-top:0; font-size:16px;'>AI-powered security log analysis engine — GenAI SOC Copilot</p>",
    unsafe_allow_html=True,
)
st.divider()

if not st.session_state.analysis_done:
    st.info("👈  Click **Load Demo Logs** in the sidebar to start the analysis.")
    st.stop()

events: List[NormalizedEvent] = st.session_state.events
chains: List[AttackChain] = st.session_state.chains
risk_scores: Dict = st.session_state.risk_scores
summaries: Dict = st.session_state.summaries

# ─── Metric cards ─────────────────────────────────────────────────────────────

suspicious = [e for e in events if e.severity_hint in ("high", "critical")]
all_severities = [risk_scores[c.chain_id].severity for c in chains if c.chain_id in risk_scores]
highest = max(
    all_severities,
    key=lambda s: ["Low", "Medium", "High", "Critical"].index(s),
    default="None",
)
highest_color = SEVERITY_COLOR.get(highest, "#8b96b0")
unique_ips = len({e.source_ip for e in events})
susp_pct = f"{100 * len(suspicious) // max(len(events), 1)}%"

col1, col2, col3, col4 = st.columns(4)
with col1:
    st.markdown(f"""
    <div class="metric-card">
        <h3>Total Events</h3>
        <p class="value">{len(events)}</p>
        <p class="delta">{len(chains)} attack chains</p>
    </div>""", unsafe_allow_html=True)

with col2:
    st.markdown(f"""
    <div class="metric-card">
        <h3>Suspicious Events</h3>
        <p class="value">{len(suspicious)}</p>
        <p class="delta">{susp_pct} of total</p>
    </div>""", unsafe_allow_html=True)

with col3:
    st.markdown(f"""
    <div class="metric-card">
        <h3>Highest Severity</h3>
        <p class="value" style="color:{highest_color};">{highest}</p>
        <p class="delta">across all chains</p>
    </div>""", unsafe_allow_html=True)

with col4:
    st.markdown(f"""
    <div class="metric-card">
        <h3>Unique Source IPs</h3>
        <p class="value">{unique_ips}</p>
        <p class="delta">in this dataset</p>
    </div>""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# ─── Events table ─────────────────────────────────────────────────────────────

st.markdown("### 📋 Security Events")

df = pd.DataFrame([{
    "timestamp": e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
    "source_ip": e.source_ip,
    "username": e.username or "—",
    "event_type": e.event_type,
    "command": (e.command or "")[:60],
    "status": e.status,
    "severity": e.severity_hint,
} for e in events])

severity_order = {"high": 0, "critical": 0, "medium": 1, "low": 2}
df["_sort"] = df["severity"].map(severity_order).fillna(3)
df = df.sort_values("_sort").drop("_sort", axis=1)

def _color_severity(val: str) -> str:
    colors = {
        "high":     "background-color: #3a1a1a; color: #ff5555;",
        "critical": "background-color: #4a0000; color: #ff2222;",
        "medium":   "background-color: #2a2010; color: #ffd700;",
        "low":      "background-color: #0a1a10; color: #00cc88;",
    }
    return colors.get(val, "")

styled = df.style.applymap(_color_severity, subset=["severity"])

page_size = 25
total_pages = max(1, (len(df) - 1) // page_size + 1)
page = st.number_input("Page", min_value=1, max_value=total_pages, value=1, step=1)
start = (page - 1) * page_size
st.dataframe(styled.data.iloc[start:start + page_size], use_container_width=True, height=320)

st.divider()

# ─── Attack chains ────────────────────────────────────────────────────────────

st.markdown("### 🔗 Attack Chain Analysis")

if not chains:
    st.warning("No attack chains found.")
else:
    for chain in chains:
        risk = risk_scores.get(chain.chain_id)
        if not risk:
            continue

        sev_color = SEVERITY_COLOR.get(risk.severity, "#8b96b0")
        is_anomalous_badge = " 🤖 ML Anomaly" if chain.is_anomalous else ""
        header = f"**{chain.source_ip}** — {risk.severity}{is_anomalous_badge} | Score: {risk.score:.1f}/10 | Events: {len(chain.events)} | Duration: {chain.duration_minutes:.1f} min"

        with st.expander(header, expanded=(risk.severity in ("Critical", "High"))):
            # Stages badges
            stage_html = "".join(
                f'<span class="stage-badge {STAGE_CSS_CLASS.get(s, "")}">{s}</span>'
                for s in chain.stages
            )
            st.markdown(f"<div style='margin-bottom:16px;'>{stage_html}</div>", unsafe_allow_html=True)

            # Triggered rules
            if chain.detection_rules_triggered:
                rules_text = " | ".join(chain.detection_rules_triggered)
                st.markdown(f"**Detection rules:** `{rules_text}`")

            if chain.anomaly_score is not None:
                st.markdown(f"**Anomaly score:** `{chain.anomaly_score:.3f}` (IsolationForest)")

            # Gantt-style stage timeline
            if len(chain.stage_timeline) > 1:
                timeline_data = []
                for i, st_entry in enumerate(chain.stage_timeline):
                    color = STAGE_COLORS.get(st_entry.stage, "#5c8dff")
                    next_ts = chain.stage_timeline[i + 1].timestamp if i + 1 < len(chain.stage_timeline) else chain.end_time
                    timeline_data.append({
                        "Stage": st_entry.stage,
                        "Start": st_entry.timestamp,
                        "Finish": next_ts,
                        "Summary": st_entry.event_summary[:60],
                        "Color": color,
                    })

                if timeline_data:
                    fig = px.timeline(
                        pd.DataFrame(timeline_data),
                        x_start="Start", x_end="Finish", y="Stage",
                        color="Stage",
                        color_discrete_map=STAGE_COLORS,
                        title=f"Attack Timeline — {chain.source_ip}",
                        hover_data=["Summary"],
                    )
                    fig.update_layout(
                        paper_bgcolor="#1a1d27",
                        plot_bgcolor="#1a1d27",
                        font_color="#d0d5e8",
                        title_font_color="#e8eaf0",
                        legend=dict(bgcolor="#1a1d27", bordercolor="#2d3246"),
                        height=280,
                        margin=dict(l=10, r=10, t=50, b=10),
                    )
                    fig.update_yaxes(autorange="reversed")
                    st.plotly_chart(fig, use_container_width=True)

            # Risk score gauge
            col_gauge, col_breakdown = st.columns([1, 1])
            with col_gauge:
                fig_gauge = go.Figure(go.Indicator(
                    mode="gauge+number",
                    value=risk.score,
                    title={"text": "Risk Score", "font": {"color": "#d0d5e8", "size": 14}},
                    number={"font": {"color": sev_color, "size": 40}},
                    gauge={
                        "axis": {"range": [0, 10], "tickcolor": "#5c6a80"},
                        "bar": {"color": sev_color},
                        "bgcolor": "#1a1d27",
                        "bordercolor": "#2d3246",
                        "steps": [
                            {"range": [0, 3], "color": "#1a3a2a"},
                            {"range": [3, 6], "color": "#2a2a10"},
                            {"range": [6, 8], "color": "#3a1a10"},
                            {"range": [8, 10], "color": "#3a1010"},
                        ],
                        "threshold": {"line": {"color": sev_color, "width": 3}, "value": risk.score},
                    },
                ))
                fig_gauge.update_layout(
                    paper_bgcolor="#1a1d27",
                    font_color="#d0d5e8",
                    height=220,
                    margin=dict(l=10, r=10, t=30, b=10),
                )
                st.plotly_chart(fig_gauge, use_container_width=True)
                st.markdown(f"<center><b style='color:{sev_color};font-size:18px;'>{risk.severity}</b></center>", unsafe_allow_html=True)

            with col_breakdown:
                st.markdown("**Factor Breakdown**")
                bd_df = pd.DataFrame([
                    {"Factor": k.replace("_", " ").title(), "Score": v}
                    for k, v in sorted(risk.factor_breakdown.items(), key=lambda x: x[1], reverse=True)
                ])
                fig_bar = px.bar(
                    bd_df, x="Score", y="Factor", orientation="h",
                    color="Score", color_continuous_scale=["#1a3a2a", "#ffd700", "#ff4b4b"],
                    range_color=[0, 2],
                )
                fig_bar.update_layout(
                    paper_bgcolor="#1a1d27",
                    plot_bgcolor="#1a1d27",
                    font_color="#d0d5e8",
                    height=220,
                    margin=dict(l=10, r=10, t=10, b=10),
                    showlegend=False,
                    coloraxis_showscale=False,
                )
                fig_bar.update_xaxes(gridcolor="#2d3246")
                fig_bar.update_yaxes(gridcolor="#2d3246")
                st.plotly_chart(fig_bar, use_container_width=True)

            # Risk reasons
            if risk.reasons:
                st.markdown("**Risk Factors:**")
                for r in risk.reasons:
                    st.markdown(f"- {r}")

            # ── GenAI Summary ──────────────────────────────────────────────
            summary = summaries.get(chain.chain_id)
            if summary:
                conf_class = f"confidence-{summary.confidence_level.lower()}"
                st.markdown(f"""
                <div class="genai-card">
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                        <span style="color:#5c8dff; font-size:16px; font-weight:700;">🧠 GenAI Analyst Summary</span>
                        <span class="{conf_class}">Confidence: {summary.confidence_level}</span>
                    </div>

                    <div class="genai-section-title">Executive Summary</div>
                    <div class="genai-text">{summary.executive_summary}</div>
                    <br>

                    <div class="genai-section-title">Technical Timeline</div>
                    <div class="genai-text" style="font-family:monospace; font-size:13px; white-space:pre-wrap;">{summary.technical_timeline}</div>
                    <br>

                    <div class="genai-section-title">Attacker Intent Assessment</div>
                    <div class="genai-text">{summary.attacker_intent}</div>
                    <br>

                    <div class="genai-section-title">Severity Explanation</div>
                    <div class="genai-text">{summary.severity_explanation}</div>
                    <br>

                    <div class="genai-section-title">Analyst Notes</div>
                    <div class="genai-text">{summary.analyst_notes}</div>
                    <br>
                    <div style="color:#3a4266; font-size:11px;">Generated by: Mock GenAI Provider (offline) | {summary.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC")}</div>
                </div>
                """, unsafe_allow_html=True)

                # Recommended actions
                st.markdown("**Recommended Actions:**")
                for i, action in enumerate(summary.recommended_actions, 1):
                    tag = action.split(":")[0] if ":" in action else ""
                    color = "#ff4b4b" if "IMMEDIATE" in tag else "#d0d5e8"
                    st.markdown(f"<span style='color:{color};'>{i}. {action}</span>", unsafe_allow_html=True)

            # ── Playbook ───────────────────────────────────────────────────
            pb = get_primary_playbook(chain)
            if pb:
                with st.expander(f"📖 Playbook: {pb.playbook_name}", expanded=False):
                    st.caption(f"Match reason: {pb.match_reason}")
                    st.markdown(pb.content)

            # ── Simulated Response Actions ─────────────────────────────────
            st.markdown("---")
            st.markdown("**🚨 Simulated Response Actions**")
            ac1, ac2, ac3, ac4 = st.columns(4)
            chain_key = chain.chain_id[:8]

            with ac1:
                if st.button(f"🎫 Create Ticket", key=f"ticket-{chain_key}"):
                    ts = datetime.now().strftime("%H:%M:%S")
                    st.session_state.response_log.append(f"[{ts}] 🎫 Ticket created for {chain.source_ip}")
                    st.toast("✅ Ticket Created — Simulated", icon="🎫")

            with ac2:
                if st.button(f"🚫 Block IP", key=f"block-{chain_key}"):
                    ts = datetime.now().strftime("%H:%M:%S")
                    st.session_state.response_log.append(f"[{ts}] 🚫 IP {chain.source_ip} blocked (simulated)")
                    st.toast(f"✅ IP {chain.source_ip} Blocked — Simulated", icon="🚫")

            with ac3:
                if st.button(f"📢 Notify SOC", key=f"notify-{chain_key}"):
                    ts = datetime.now().strftime("%H:%M:%S")
                    st.session_state.response_log.append(f"[{ts}] 📢 SOC notified for {chain.source_ip}")
                    st.toast("✅ SOC Notified — Simulated", icon="📢")

            with ac4:
                if st.button(f"⬆️ Escalate", key=f"escalate-{chain_key}"):
                    ts = datetime.now().strftime("%H:%M:%S")
                    st.session_state.response_log.append(f"[{ts}] ⬆️ Escalated {chain.source_ip} to CISO")
                    st.toast("✅ Escalated — Simulated", icon="⬆️")

            st.markdown("<p class='action-note'>All actions are simulated for demo purposes. No real network changes occur.</p>", unsafe_allow_html=True)

# ─── Response log ─────────────────────────────────────────────────────────────

if st.session_state.response_log:
    st.divider()
    st.markdown("### 📝 Response Action Log (Simulated)")
    for entry in reversed(st.session_state.response_log[-10:]):
        st.markdown(f"`{entry}`")
