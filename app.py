"""
AI API Security Auditor Agent — Streamlit UI

Run with: streamlit run app.py
"""

from __future__ import annotations

import base64
import json
from datetime import datetime

import streamlit as st
import streamlit.components.v1 as components

from models.schemas import AuditRequest, InputType
from utils.report_export import pdf_bytes_from_markdown
from utils.streamlit_auth import require_login
from workflows.audit_graph import run_audit

# ── Page config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="AI API Security Auditor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

HIDE_STREAMLIT_MENU_ITEMS_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');

    [data-testid="stMainMenuItem-print"],
    [data-testid="stMainMenuItem-recordScreencast"] {
        display: none !important;
    }

    /* Hide theme switcher — app is dark mode only */
    [data-testid="stMainMenuPopover"] [data-baseweb="button-group"] {
        display: none !important;
    }
    [data-testid="stMainMenuPopover"] hr:first-of-type {
        display: none !important;
    }

    .block-container {
        padding-top: 2rem;
        max-width: 1200px;
    }

    /* Custom theme tokens — dark mode only, scoped to main content */
    [data-testid="stMain"] {
        font-family: 'Inter', sans-serif;
        --border-subtle: rgba(255, 255, 255, 0.08);
        --border-glow: rgba(0, 229, 255, 0.2);
        --card-bg: rgba(17, 24, 39, 0.85);
        --text-primary: #f0f4f8;
        --text-muted: #94a3b8;
        --accent: #00e5ff;
        --accent-dim: rgba(0, 229, 255, 0.4);
        --badge-bg: rgba(0, 229, 255, 0.1);
        --badge-border: rgba(0, 229, 255, 0.3);
        --title-gradient: linear-gradient(135deg, #00e5ff 0%, #818cf8 50%, #c084fc 100%);
        --hero-bg: linear-gradient(135deg, #0a0e17 0%, #111827 40%, #0f172a 100%);
        --hero-shadow: 0 24px 80px rgba(0, 0, 0, 0.5), inset 0 1px 0 rgba(255,255,255,0.05);
        --glow-1: rgba(0, 229, 255, 0.15);
        --glow-2: rgba(129, 140, 248, 0.12);
        --grid-line: rgba(255, 255, 255, 0.04);
        --step-bg: rgba(255, 255, 255, 0.04);
        --card-hover-shadow: 0 16px 40px rgba(0, 229, 255, 0.08);
        --cta-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
    }

    .metric-card {
        background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
        border-radius: 12px; padding: 20px; margin: 8px 0;
        border: 1px solid #2d2d44; color: #fafafa;
    }
    .score-high { color: #00c853; font-size: 2.5rem; font-weight: bold; }
    .score-medium { color: #ffab00; font-size: 2.5rem; font-weight: bold; }
    .score-low { color: #ff1744; font-size: 2.5rem; font-weight: bold; }
    .risk-critical { background: #b71c1c; color: white; padding: 4px 12px; border-radius: 6px; }
    .risk-high { background: #e65100; color: white; padding: 4px 12px; border-radius: 6px; }
    .risk-medium { background: #f57f17; color: white; padding: 4px 12px; border-radius: 6px; }
    .risk-low { background: #1b5e20; color: white; padding: 4px 12px; border-radius: 6px; }
    .agent-log {
        background: #1a1a2e; border-left: 3px solid #4fc3f7;
        color: #e0e0e0;
        padding: 10px 14px; margin: 6px 0; border-radius: 0 8px 8px 0;
        font-family: 'JetBrains Mono', monospace; font-size: 0.85rem;
    }

    [data-testid="stSidebar"] .stMarkdown h1 {
        font-family: 'Inter', sans-serif;
        font-weight: 800;
        letter-spacing: -0.02em;
    }

    /* Sidebar & main text inputs — visible border only */
    [data-testid="stSidebar"] [data-testid="stTextInput"] div[data-baseweb="input"],
    [data-testid="stMain"] [data-testid="stTextInput"] div[data-baseweb="input"] {
        border: 1.5px solid rgba(0, 229, 255, 0.5) !important;
        border-radius: 8px !important;
        background: transparent !important;
        transition: border-color 0.2s ease, box-shadow 0.2s ease;
    }

    [data-testid="stSidebar"] [data-testid="stTextInput"] div[data-baseweb="input"]:focus-within,
    [data-testid="stMain"] [data-testid="stTextInput"] div[data-baseweb="input"]:focus-within {
        border-color: #00e5ff !important;
        box-shadow: 0 0 0 2px rgba(0, 229, 255, 0.2) !important;
    }

    [data-testid="stSidebar"] [data-testid="stTextInput"] input,
    [data-testid="stMain"] [data-testid="stTextInput"] input {
        background: transparent !important;
    }

    [data-testid="stMain"] [data-testid="InputInstructions"] {
        display: none !important;
    }

    div[data-testid="stMetric"] {
        background: var(--card-bg);
        border: 1px solid var(--border-subtle);
        border-radius: 12px;
        padding: 12px 16px;
    }

    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }

    .stTabs [data-baseweb="tab"] {
        border-radius: 8px 8px 0 0;
        padding: 10px 18px;
        font-weight: 600;
    }

    /* ── Landing & hero ── */
    .hero-wrap {
        position: relative;
        border-radius: 20px;
        padding: 3rem 2.5rem 2.5rem;
        margin-bottom: 2rem;
        overflow: hidden;
        background: var(--hero-bg);
        border: 1px solid var(--border-glow);
        box-shadow: var(--hero-shadow);
        animation: fadeUp 0.7s ease-out both;
    }

    .hero-wrap::before {
        content: '';
        position: absolute;
        inset: 0;
        background:
            radial-gradient(ellipse 80% 60% at 10% 20%, var(--glow-1) 0%, transparent 55%),
            radial-gradient(ellipse 60% 50% at 90% 80%, var(--glow-2) 0%, transparent 50%),
            linear-gradient(var(--grid-line) 1px, transparent 1px),
            linear-gradient(90deg, var(--grid-line) 1px, transparent 1px);
        background-size: auto, auto, 40px 40px, 40px 40px;
        pointer-events: none;
    }

    .hero-content { position: relative; z-index: 1; }

    .hero-badge {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 6px 14px;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 600;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        background: var(--badge-bg);
        border: 1px solid var(--badge-border);
        color: var(--accent);
        margin-bottom: 1.25rem;
        animation: fadeUp 0.7s ease-out 0.1s both;
    }

    .hero-badge-dot {
        width: 7px; height: 7px;
        border-radius: 50%;
        background: var(--accent);
        box-shadow: 0 0 10px var(--accent);
        animation: pulse 2s ease-in-out infinite;
    }

    .hero-title {
        font-family: 'Inter', sans-serif;
        font-size: clamp(2rem, 5vw, 3.2rem);
        font-weight: 800;
        line-height: 1.1;
        letter-spacing: -0.03em;
        margin: 0 0 1rem;
        color: var(--text-primary);
        animation: fadeUp 0.7s ease-out 0.15s both;
    }

    .hero-title span {
        background: var(--title-gradient);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
    }

    .hero-subtitle {
        font-family: 'Inter', sans-serif;
        font-size: 1.1rem;
        line-height: 1.65;
        color: var(--text-muted);
        max-width: 640px;
        margin: 0 0 1.75rem;
        animation: fadeUp 0.7s ease-out 0.2s both;
    }

    .hero-stats {
        display: flex;
        flex-wrap: wrap;
        gap: 1.5rem;
        animation: fadeUp 0.7s ease-out 0.3s both;
    }

    .hero-stat {
        display: flex;
        flex-direction: column;
        gap: 2px;
    }

    .hero-stat-value {
        font-family: 'Inter', sans-serif;
        font-size: 1.5rem;
        font-weight: 700;
        color: var(--accent);
    }

    .hero-stat-label {
        font-size: 0.8rem;
        color: var(--text-muted);
        text-transform: uppercase;
        letter-spacing: 0.06em;
    }

    /* ── Feature cards ── */
    .features-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
        gap: 1rem;
        margin: 1.5rem 0 2rem;
    }

    .feature-card {
        background: var(--card-bg);
        border: 1px solid var(--border-subtle);
        border-radius: 14px;
        padding: 1.35rem 1.25rem;
        transition: transform 0.25s ease, border-color 0.25s ease, box-shadow 0.25s ease;
        animation: fadeUp 0.6s ease-out both;
    }

    .feature-card:hover {
        transform: translateY(-4px);
        border-color: var(--accent-dim);
        box-shadow: var(--card-hover-shadow);
    }

    .feature-card:nth-child(1) { animation-delay: 0.05s; }
    .feature-card:nth-child(2) { animation-delay: 0.1s; }
    .feature-card:nth-child(3) { animation-delay: 0.15s; }
    .feature-card:nth-child(4) { animation-delay: 0.2s; }

    .feature-icon {
        font-size: 1.75rem;
        margin-bottom: 0.75rem;
        display: block;
    }

    .feature-title {
        font-family: 'Inter', sans-serif;
        font-weight: 700;
        font-size: 0.95rem;
        color: var(--text-primary);
        margin-bottom: 0.4rem;
    }

    .feature-desc {
        font-size: 0.82rem;
        line-height: 1.5;
        color: var(--text-muted);
        margin: 0;
    }

    /* ── Pipeline steps ── */
    .pipeline-wrap {
        background: var(--card-bg);
        border: 1px solid var(--border-subtle);
        border-radius: 16px;
        padding: 1.5rem 1.75rem;
        margin-bottom: 2rem;
        animation: fadeUp 0.7s ease-out 0.35s both;
    }

    .pipeline-title {
        font-family: 'Inter', sans-serif;
        font-weight: 700;
        font-size: 1rem;
        color: var(--text-primary);
        margin: 0 0 1.25rem;
    }

    .pipeline-steps {
        display: flex;
        flex-wrap: wrap;
        gap: 0.5rem;
        align-items: center;
    }

    .pipeline-step {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 8px 14px;
        border-radius: 10px;
        font-size: 0.82rem;
        font-weight: 500;
        background: var(--step-bg);
        border: 1px solid var(--border-subtle);
        color: var(--text-primary);
        white-space: nowrap;
    }

    .pipeline-step-num {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.72rem;
        font-weight: 600;
        color: var(--accent);
        background: var(--badge-bg);
        padding: 2px 7px;
        border-radius: 6px;
    }

    .pipeline-arrow {
        color: var(--text-muted);
        font-size: 1rem;
        opacity: 0.5;
    }

    /* ── CTA panel ── */
    .cta-panel {
        background: var(--card-bg);
        border: 1px solid var(--border-glow);
        border-radius: 16px;
        padding: 1.75rem;
        margin-bottom: 1.5rem;
        box-shadow: var(--cta-shadow);
        animation: fadeUp 0.7s ease-out 0.4s both;
    }

    .cta-panel-title {
        font-family: 'Inter', sans-serif;
        font-weight: 700;
        font-size: 1.05rem;
        color: var(--text-primary);
        margin: 0 0 0.35rem;
    }

    .cta-panel-sub {
        font-size: 0.85rem;
        color: var(--text-muted);
        margin: 0 0 1rem;
    }

    .section-heading {
        font-family: 'Inter', sans-serif;
        font-weight: 700;
        font-size: 1.15rem;
        color: var(--text-primary);
        margin: 0 0 0.25rem;
    }

    .section-sub {
        font-size: 0.85rem;
        color: var(--text-muted);
        margin: 0 0 1rem;
    }

    .trust-row {
        display: flex;
        flex-wrap: wrap;
        gap: 1rem;
        margin-top: 1rem;
    }

    .trust-pill {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        font-size: 0.78rem;
        color: var(--text-muted);
        padding: 6px 12px;
        border-radius: 999px;
        background: var(--step-bg);
        border: 1px solid var(--border-subtle);
    }

    .sidebar-brand {
        text-align: center;
        padding: 0.5rem 0 1rem;
    }

    .sidebar-logo {
        font-size: 2.5rem;
        line-height: 1;
        margin-bottom: 0.25rem;
    }

    .sidebar-tagline {
        font-size: 0.75rem;
        opacity: 0.72;
        letter-spacing: 0.05em;
        text-transform: uppercase;
    }

    .compact-header {
        margin-bottom: 1rem;
        animation: fadeUp 0.4s ease-out both;
    }

    .compact-header h2 {
        font-family: 'Inter', sans-serif;
        font-weight: 800;
        letter-spacing: -0.02em;
        margin: 0;
        color: var(--text-primary);
    }

    .app-header {
        margin-bottom: 1.5rem;
        animation: fadeUp 0.5s ease-out both;
    }

    .app-header-title {
        font-family: 'Inter', sans-serif;
        font-size: clamp(1.5rem, 3vw, 2rem);
        font-weight: 800;
        letter-spacing: -0.02em;
        margin: 0 0 0.5rem;
        color: var(--text-primary);
    }

    .app-header-desc {
        font-family: 'Inter', sans-serif;
        font-size: 1rem;
        line-height: 1.6;
        color: var(--text-muted);
        margin: 0;
        max-width: 720px;
    }

    .app-header-desc strong {
        color: var(--accent);
        font-weight: 600;
    }

    @keyframes fadeUp {
        from { opacity: 0; transform: translateY(18px); }
        to   { opacity: 1; transform: translateY(0); }
    }

    @keyframes pulse {
        0%, 100% { opacity: 1; transform: scale(1); }
        50%       { opacity: 0.6; transform: scale(0.85); }
    }
</style>
"""


def enforce_dark_theme() -> None:
    """Lock the app to dark mode (Streamlit Settings theme picker disabled)."""
    if st.query_params.get("theme") != "dark":
        st.query_params["theme"] = "dark"
        st.rerun()


def inject_app_styles() -> None:
    st.markdown(HIDE_STREAMLIT_MENU_ITEMS_CSS, unsafe_allow_html=True)


def init_session_state() -> None:
    defaults = {
        "audit_running": False,
        "report": None,
        "final_state": None,
        "reasoning_log": [],
        "progress": 0.0,
        "current_stage": "",
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def score_class(score: float) -> str:
    if score >= 80:
        return "score-high"
    if score >= 60:
        return "score-medium"
    return "score-low"


def risk_badge(level: str) -> str:
    css = level.lower().replace(" ", "-")
    return f'<span class="risk-{css}">{level}</span>'


def render_app_header() -> None:
    """Original app title and intro — always visible at the top."""
    st.markdown(
        """
        <div class="app-header">
            <h1 class="app-header-title">🛡️ AI API Security Auditor Agent</h1>
            <p class="app-header-desc">
                Autonomous LLM-powered security analysis for REST APIs.
                Enter an OpenAPI/Swagger URL or API base URL to begin a
                <strong>safe, read-only</strong> security audit.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_sidebar() -> tuple[str, InputType, str | None, int, str | None]:
    with st.sidebar:
        st.markdown(
            """
            <div class="sidebar-brand">
                <div class="sidebar-logo">🛡️</div>
                <div class="sidebar-tagline">AI Security Auditor</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.markdown("---")

        st.subheader("Scan Configuration")
        input_type_label = st.radio(
            "Input Type",
            ["OpenAPI / Swagger URL", "API Base URL", "Upload OpenAPI File"],
            help="Provide a spec URL, base URL for auto-discovery, or upload a local file",
        )
        if "Upload" in input_type_label:
            input_type = InputType.SPEC_CONTENT
        elif "Base URL" in input_type_label:
            input_type = InputType.BASE_URL
        else:
            input_type = InputType.OPENAPI_URL

        url = ""
        spec_content: str | None = None

        if input_type == InputType.SPEC_CONTENT:
            uploaded = st.file_uploader(
                "OpenAPI / Swagger file",
                type=["json", "yaml", "yml"],
                help="Upload a local OpenAPI 3.x or Swagger 2.0 specification",
            )
            if uploaded is not None:
                raw_bytes = uploaded.read()
                try:
                    spec_content = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    spec_content = raw_bytes.decode("latin-1")
                st.session_state.uploaded_spec_content = spec_content
            else:
                spec_content = st.session_state.get("uploaded_spec_content")

            url = st.text_input(
                "API Base URL",
                placeholder="https://httpbin.org",
                help="Base URL used when running validation experiments against the API",
            )
        else:
            url = st.text_input(
                "API URL",
                placeholder="https://api.example.com/openapi.json",
                help="OpenAPI spec URL or API base URL",
            )
            st.session_state.pop("uploaded_spec_content", None)

        bearer_token = st.text_input(
            "Bearer Token (optional)",
            type="password",
            help="Optional auth token for authenticated endpoint testing",
        )

        max_endpoints = st.slider("Max Endpoints", 5, 50, 30)

        return url, input_type, bearer_token or None, max_endpoints, spec_content


def run_audit_ui(
    url: str,
    input_type: InputType,
    bearer_token: str | None,
    max_endpoints: int,
    spec_content: str | None = None,
) -> None:
    st.session_state.audit_running = True
    st.session_state.reasoning_log = []
    st.session_state.progress = 0.0

    progress_bar = st.progress(0, text="Initializing audit...")
    status_text = st.empty()
    log_container = st.empty()

    def on_progress(update: dict) -> None:
        progress = update.get("progress", 0) / 100.0
        stage = update.get("stage", "Processing...")
        st.session_state.progress = update.get("progress", 0)
        st.session_state.current_stage = stage
        progress_bar.progress(min(progress, 1.0), text=f"{stage} ({update.get('progress', 0):.0f}%)")
        status_text.info(f"**{stage}** — Agent: `{update.get('node', '')}`")

        new_logs = update.get("reasoning_log", [])
        if new_logs:
            st.session_state.reasoning_log = new_logs
            with log_container.container():
                st.subheader("🧠 Agent Reasoning Log")
                for entry in new_logs[-8:]:
                    ts = entry.get("timestamp", "")[:19]
                    st.markdown(
                        f'<div class="agent-log">'
                        f'<strong>[{entry.get("agent", "")}]</strong> {entry.get("message", "")}'
                        f'<br><small>{ts}</small></div>',
                        unsafe_allow_html=True,
                    )

    request = AuditRequest(
        url=url,
        input_type=input_type,
        spec_content=spec_content,
        bearer_token=bearer_token,
        max_endpoints=max_endpoints,
    )

    with st.spinner("Running security audit pipeline..."):
        report, final_state = run_audit(request, on_progress=on_progress)

    st.session_state.audit_running = False
    st.session_state.final_state = final_state
    st.session_state.report = report

    if final_state.get("error"):
        st.error(f"Audit failed: {final_state['error']}")
        return

    progress_bar.progress(1.0, text="Audit complete!")
    status_text.success("Security audit completed successfully.")
    st.rerun()


def render_dashboard(final_state: dict, report_markdown: str | None) -> None:
    api_summary = final_state.get("api_summary", {})
    endpoints = final_state.get("endpoints", [])
    hypotheses = final_state.get("hypotheses", [])
    findings = final_state.get("findings", [])
    evidence = final_state.get("evidence", [])
    score = final_state.get("overall_score", 0)
    reasoning_log = final_state.get("reasoning_log", st.session_state.reasoning_log)

    # ── Score dashboard ──────────────────────────────────────────────────
    st.markdown("## 📊 Security Score Dashboard")
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown(
            f'<div class="metric-card"><div class="{score_class(score)}">{score:.0f}</div>'
            f'<div>Security Score</div></div>',
            unsafe_allow_html=True,
        )
    with col2:
        st.metric("Endpoints Tested", len(endpoints))
    with col3:
        confirmed = sum(1 for f in findings if f.get("status") == "Confirmed")
        st.metric("Confirmed Findings", confirmed)
    with col4:
        st.metric("Experiments Run", len(evidence))

    # Risk breakdown chart
    if findings:
        risk_counts: dict[str, int] = {}
        for f in findings:
            r = f.get("risk_level", "Info")
            risk_counts[r] = risk_counts.get(r, 0) + 1
        st.bar_chart(risk_counts)

    st.markdown("---")

    # ── Tabs ─────────────────────────────────────────────────────────────
    tabs = st.tabs([
        "📋 API Summary",
        "🔗 Endpoints",
        "💡 Hypotheses",
        "🔬 Evidence",
        "⚠️ Findings",
        "📄 Report",
        "🧠 Agent Log",
    ])

    with tabs[0]:
        st.subheader(api_summary.get("title", "API Summary"))
        c1, c2 = st.columns(2)
        with c1:
            st.write(f"**Version:** {api_summary.get('version', 'N/A')}")
            st.write(f"**Base URL:** `{api_summary.get('base_url', 'N/A')}`")
        with c2:
            auth = api_summary.get("authentication", {})
            st.write(f"**Auth:** {auth.get('description', 'N/A')}")
            st.write(f"**Total Endpoints:** {api_summary.get('total_endpoints', len(endpoints))}")
        if api_summary.get("description"):
            st.info(api_summary["description"])

    with tabs[1]:
        st.subheader(f"Discovered Endpoints ({len(endpoints)})")
        for ep in endpoints:
            with st.expander(f"`{ep.get('method', '')}` {ep.get('path', '')}"):
                if ep.get("summary"):
                    st.write(ep["summary"])
                if ep.get("parameters"):
                    st.write("**Parameters:**")
                    for p in ep["parameters"]:
                        req = "✅ required" if p.get("required") else "optional"
                        st.write(f"- `{p['name']}` ({p.get('location', '')}, {p.get('param_type', '')}) — {req}")
                if ep.get("security_requirements"):
                    st.write("**Security:**", ep["security_requirements"])
                else:
                    st.warning("No authentication requirement documented")

    with tabs[2]:
        st.subheader(f"Security Hypotheses ({len(hypotheses)})")
        for hyp in hypotheses:
            priority = hyp.get("priority", "Medium")
            with st.expander(f"[{priority}] {hyp.get('title', '')}"):
                st.write(hyp.get("description", ""))
                st.write(f"**Category:** {hyp.get('category', '')}")
                st.write(f"**Rationale:** {hyp.get('rationale', '')}")
                if hyp.get("affected_endpoints"):
                    st.write("**Affected:**", ", ".join(hyp["affected_endpoints"][:5]))

    with tabs[3]:
        st.subheader(f"Test Evidence ({len(evidence)})")
        for ev in evidence:
            status_icon = "✅" if ev.get("success") else "❌"
            with st.expander(
                f"{status_icon} `{ev.get('method', '')}` {ev.get('target_url', '')} "
                f"→ {ev.get('status_code', 'N/A')}"
            ):
                c1, c2 = st.columns(2)
                with c1:
                    st.write(f"**Experiment:** {ev.get('experiment_id', '')}")
                    st.write(f"**Type:** {ev.get('experiment_type', '')}")
                    st.write(f"**Response Time:** {ev.get('response_time_ms', 0):.0f}ms")
                with c2:
                    st.write(f"**Status Code:** {ev.get('status_code', 'N/A')}")
                    if ev.get("error_message"):
                        st.error(ev["error_message"])
                if ev.get("response_body_preview"):
                    st.code(ev["response_body_preview"][:800], language="json")
                sec_headers = {
                    k: v for k, v in ev.get("response_headers", {}).items()
                    if k.lower().startswith(("x-", "access-control", "strict-", "content-security"))
                }
                if sec_headers:
                    st.write("**Security Headers:**")
                    st.json(sec_headers)

    with tabs[4]:
        st.subheader(f"Security Findings ({len(findings)})")
        if not findings:
            st.success("No significant security findings detected.")
        for finding in findings:
            status = finding.get("status", "")
            risk = finding.get("risk_level", "Info")
            icon = "🔴" if status == "Confirmed" else "🟡" if status == "Likely" else "🟢"
            with st.expander(f"{icon} {finding.get('title', '')} — {risk} ({status})"):
                st.markdown(risk_badge(risk), unsafe_allow_html=True)
                st.write(finding.get("description", ""))
                st.write(f"**Evidence:** {finding.get('evidence_summary', '')}")
                if finding.get("recommendations"):
                    st.write("**Recommendations:**")
                    for rec in finding["recommendations"]:
                        st.write(f"- {rec}")

    with tabs[5]:
        st.subheader("Security Report")
        md_content = report_markdown
        if hasattr(st.session_state.report, "markdown_content"):
            md_content = st.session_state.report.markdown_content
        elif isinstance(st.session_state.report, str):
            md_content = st.session_state.report
        elif report_markdown:
            md_content = report_markdown

        if md_content:
            st.markdown(md_content)
            scan_id = final_state.get("scan_id", "export")
            if st.button("📄 Export PDF", use_container_width=True, key="export_pdf"):
                try:
                    pdf_data = pdf_bytes_from_markdown(md_content)
                    filename = f"security_report_{scan_id}.pdf"
                    b64 = base64.b64encode(pdf_data).decode()
                    components.html(
                        f"""<script>
                        (function() {{
                            const link = document.createElement("a");
                            link.href = "data:application/pdf;base64,{b64}";
                            link.download = "{filename}";
                            link.click();
                        }})();
                        </script>""",
                        height=0,
                    )
                except Exception as exc:
                    st.warning(f"PDF export unavailable: {exc}")
        else:
            st.info("Report will appear here after audit completes.")

    with tabs[6]:
        st.subheader("Agent Reasoning Log")
        for entry in reasoning_log:
            ts = entry.get("timestamp", "")[:19]
            details = entry.get("details")
            st.markdown(
                f'<div class="agent-log">'
                f'<strong>[{entry.get("agent", "")}]</strong> {entry.get("message", "")}'
                f'<br><small>{ts}</small></div>',
                unsafe_allow_html=True,
            )
            if details:
                st.json(details)


def render_hero() -> None:
    st.markdown(
        """
        <div class="hero-wrap">
            <div class="hero-content">
                <div class="hero-badge">
                    <span class="hero-badge-dot"></span>
                    Autonomous AI · Read-Only · Safe by Design
                </div>
                <h1 class="hero-title">
                    Secure Your APIs<br><span>Before Attackers Do</span>
                </h1>
                <p class="hero-subtitle">
                    Drop in an OpenAPI spec or base URL — our multi-agent pipeline reads your docs,
                    generates security hypotheses, runs safe validation experiments, and delivers
                    a professional audit report in minutes.
                </p>
                <div class="hero-stats">
                    <div class="hero-stat">
                        <span class="hero-stat-value">7</span>
                        <span class="hero-stat-label">AI Agents</span>
                    </div>
                    <div class="hero-stat">
                        <span class="hero-stat-value">100%</span>
                        <span class="hero-stat-label">Read-Only</span>
                    </div>
                    <div class="hero-stat">
                        <span class="hero-stat-value">0</span>
                        <span class="hero-stat-label">Destructive Tests</span>
                    </div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_features() -> None:
    st.markdown(
        '<p class="section-heading">Why teams use this</p>'
        '<p class="section-sub">Enterprise-grade security reasoning, powered by LangGraph &amp; OpenAI</p>',
        unsafe_allow_html=True,
    )
    st.markdown(
        """
        <div class="features-grid">
            <div class="feature-card">
                <span class="feature-icon">📄</span>
                <div class="feature-title">Smart Doc Parsing</div>
                <p class="feature-desc">Auto-discovers OpenAPI 3.x &amp; Swagger 2.0 specs from URLs or file uploads.</p>
            </div>
            <div class="feature-card">
                <span class="feature-icon">💡</span>
                <div class="feature-title">LLM Hypotheses</div>
                <p class="feature-desc">AI reasons about auth gaps, injection risks, and misconfigurations per endpoint.</p>
            </div>
            <div class="feature-card">
                <span class="feature-icon">🧪</span>
                <div class="feature-title">Safe Experiments</div>
                <p class="feature-desc">Non-destructive HTTP tests validate findings without modifying your data.</p>
            </div>
            <div class="feature-card">
                <span class="feature-icon">📊</span>
                <div class="feature-title">Actionable Reports</div>
                <p class="feature-desc">Risk-scored findings with evidence, recommendations, and PDF export.</p>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_pipeline() -> None:
    steps = [
        ("01", "📄 Read Docs"),
        ("02", "🔍 Discover"),
        ("03", "💡 Hypothesize"),
        ("04", "🧪 Plan Tests"),
        ("05", "✅ Validate"),
        ("06", "🔬 Analyze"),
        ("07", "📋 Report"),
    ]
    steps_html = ""
    for i, (num, label) in enumerate(steps):
        if i > 0:
            steps_html += '<span class="pipeline-arrow">→</span>'
        steps_html += (
            f'<span class="pipeline-step">'
            f'<span class="pipeline-step-num">{num}</span>{label}</span>'
        )

    st.markdown(
        f"""
        <div class="pipeline-wrap">
            <p class="pipeline-title">How the audit pipeline works</p>
            <div class="pipeline-steps">{steps_html}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_scan_cta(using_upload: bool, url: str, spec_content: str | None) -> tuple[bool, str]:
    """Render the scan call-to-action panel. Returns (start_clicked, target_url)."""
    st.markdown(
        """
        <div class="cta-panel">
            <p class="cta-panel-title">Start your security audit</p>
            <p class="cta-panel-sub">Configure options in the sidebar, then enter your target below.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    has_upload = bool(spec_content) if using_upload else True
    start_disabled = st.session_state.audit_running or (using_upload and not has_upload)
    start_clicked = False

    if using_upload:
        st.caption("Upload your OpenAPI file in the sidebar and set the API base URL.")
        col1, col2 = st.columns([4, 1])
        with col1:
            st.empty()
        with col2:
            start_clicked = st.button(
                "🚀 Start Audit",
                type="primary",
                disabled=start_disabled,
                use_container_width=True,
            )
    else:
        if url and not st.session_state.get("main_url"):
            st.session_state.main_url = url
        # Form batches URL + button so users can click Start Audit without pressing Enter first.
        with st.form("audit_scan_form", clear_on_submit=False, border=False):
            col1, col2 = st.columns([4, 1])
            with col1:
                st.text_input(
                    "Target URL (main)",
                    key="main_url",
                    label_visibility="collapsed",
                    placeholder="https://petstore.swagger.io/v2/swagger.json",
                )
            with col2:
                start_clicked = st.form_submit_button(
                    "🚀 Start Audit",
                    type="primary",
                    disabled=start_disabled,
                    use_container_width=True,
                )

    st.markdown(
        """
        <div class="trust-row">
            <span class="trust-pill">🔒 No DELETE requests</span>
            <span class="trust-pill">🛡️ No exploitation payloads</span>
            <span class="trust-pill">📖 OpenAPI 3.x &amp; Swagger 2.0</span>
            <span class="trust-pill">⚡ LangGraph multi-agent</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if using_upload:
        target = url
    else:
        target = st.session_state.get("main_url", "") or url
    return start_clicked, target


def main() -> None:
    require_login()
    enforce_dark_theme()
    init_session_state()
    inject_app_styles()
    url, input_type, bearer_token, max_endpoints, spec_content = render_sidebar()

    render_app_header()

    has_results = (
        st.session_state.final_state
        and not st.session_state.final_state.get("error")
    )

    if has_results:
        st.markdown(
            '<div class="compact-header"><h2>🛡️ Security Audit Results</h2></div>',
            unsafe_allow_html=True,
        )
    else:
        render_hero()
        render_features()
        render_pipeline()

    using_upload = input_type == InputType.SPEC_CONTENT
    start_clicked, target = render_scan_cta(using_upload, url, spec_content)

    if start_clicked:
        if using_upload and not spec_content:
            st.warning("Please upload an OpenAPI specification file")
        elif not target:
            st.warning("Please enter an API URL or base URL")
        else:
            run_audit_ui(target, input_type, bearer_token, max_endpoints, spec_content)

    if has_results:
        st.markdown("---")
        report_md = None
        if st.session_state.report and hasattr(st.session_state.report, "markdown_content"):
            report_md = st.session_state.report.markdown_content
        render_dashboard(st.session_state.final_state, report_md)


if __name__ == "__main__":
    main()
