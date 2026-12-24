"""CloudTrail Sentinel — Streamlit Cybersecurity Dashboard.

Provides five pages for live CloudTrail log analysis and offline model comparison:
  1. Overview          : KPI metrics, normal vs anomaly split, timeline, risk distribution
  2. Analyze Logs      : File upload / demo sample analysis via FastAPI backend + filtering
  3. Security Alerts   : Alert triage, investigation timeline, raw CloudTrail records, CSV export
  4. Model Comparison  : Actual saved test-set evaluation metrics across all 3 methods
  5. About             : Architecture, scenarios, detection methods, and project limitations
"""

from __future__ import annotations

import html
import json
import os
import tempfile
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = PROJECT_ROOT / "data" / "samples"
METRICS_PATH = PROJECT_ROOT / "reports" / "metrics.json"
DEFAULT_API_URL = os.environ.get("CLOUDTRAIL_API_URL", "http://127.0.0.1:8000")
STATE_FILE = Path(tempfile.gettempdir()) / "cloudtrail_sentinel_dashboard_state.json"

PAGES = ["Overview", "Analyze Logs", "Security Alerts", "Model Comparison", "About"]
PAGE_ICONS = {
    "Overview": "",
    "Analyze Logs": "",
    "Security Alerts": "",
    "Model Comparison": "",
    "About": "",
}
PAGE_SLUGS = {
    "Overview": "overview",
    "Analyze Logs": "analyze",
    "Security Alerts": "alerts",
    "Model Comparison": "comparison",
    "About": "about",
}
SLUG_TO_PAGE = {v: k for k, v in PAGE_SLUGS.items()}

SEVERITY_COLORS = {
    "High": "#e11d48",
    "Medium": "#d97706",
    "Low": "#0d9488",
}

METHOD_LABELS_FALLBACK = {
    "random_forest": "Random Forest",
    "isolation_forest": "Isolation Forest",
    "heuristic_rules": "Heuristic Rules",
}

METHOD_META = {
    "random_forest": {
        "tag": "Supervised ML",
        "desc": "Trained on labeled benign & malicious windows. High precision on known IAM attack patterns.",
        "accent": "#0d9488",
    },
    "isolation_forest": {
        "tag": "Unsupervised ML",
        "desc": "Trained strictly on benign behavior. Flags unusual deviations without needing attack labels.",
        "accent": "#d97706",
    },
    "heuristic_rules": {
        "tag": "Rule-Based",
        "desc": "Transparent weighted security rules with explicit per-rule scoring and explanations.",
        "accent": "#4f46e5",
    },
}

SAMPLE_DESCRIPTIONS = {
    "mixed_activity.json": "Mixed Activity — 2 days of routine + tricky benign actions + all 3 attack scenarios",
    "privilege_escalation_demo.json": "Privilege Escalation Demo — Normal background + simulated IAM privilege escalation sequence",
    "suspicious_activity.json": "Suspicious Activity — All 3 attack scenarios with light background traffic",
    "normal_activity.json": "Normal Activity — Benign operations incl. authorized admin changes & key rotation",
}

SAMPLE_SHORT = {
    "mixed_activity.json": ("Mixed Activity", "Routine + edge-case benign + 3 attacks", "#d97706"),
    "privilege_escalation_demo.json": ("Privilege Escalation", "Focused IAM privilege change demo", "#e11d48"),
    "suspicious_activity.json": ("Suspicious Activity", "Concentrated multi-stage IAM attacks", "#e11d48"),
    "normal_activity.json": ("Normal Activity", "Benign baseline + authorized admin bursts", "#0d9488"),
}

PLOTLY_LAYOUT_DEFAULTS = dict(
    paper_bgcolor="rgba(255, 255, 255, 0)",
    plot_bgcolor="rgba(255, 255, 255, 0)",
    font=dict(family="Inter, -apple-system, BlinkMacSystemFont, sans-serif", color="#52525b", size=12),
    title_font=dict(family="Inter, -apple-system, BlinkMacSystemFont, sans-serif", color="#18181b", size=14),
    title_x=0.0,
    margin=dict(l=14, r=14, t=54, b=24),
    legend=dict(
        orientation="h",
        yanchor="bottom",
        y=1.02,
        xanchor="right",
        x=1,
        bgcolor="rgba(255, 255, 255, 0)",
        font=dict(size=11, color="#52525b"),
    ),
    hoverlabel=dict(
        bgcolor="#ffffff",
        bordercolor="#e4e4e7",
        font=dict(family="Inter, sans-serif", size=12, color="#18181b"),
    ),
    xaxis=dict(showgrid=False, zeroline=False, linecolor="#e4e4e7", tickfont=dict(color="#71717a")),
    yaxis=dict(gridcolor="#f4f4f5", zeroline=False, tickfont=dict(color="#71717a")),
)


# ---------------------------------------------------------------------------
# PERSISTENT UI STATE (SURVIVES FULL BROWSER REFRESH WITHOUT BACKEND CHANGES)
# ---------------------------------------------------------------------------
def _load_disk_state() -> dict[str, Any]:
    if not STATE_FILE.exists():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_persisted_state() -> None:
    """Persist active UI state to a local temp JSON file and sync URL query params."""
    payload = {
        "page": st.session_state.get("nav_page", "Overview"),
        "overview_mode": st.session_state.get("overview_mode", "choose"),
        "selected_sample": st.session_state.get("selected_sample", "mixed_activity.json"),
        "selected_method": st.session_state.get("selected_method", "random_forest"),
        "source_mode": st.session_state.get("source_mode", "Built-in Demonstration Sample"),
        "selected_alert_id": st.session_state.get("selected_alert_id"),
        "api_url": st.session_state.get("api_url", DEFAULT_API_URL),
        "analysis_result": st.session_state.get("analysis_result"),
    }
    try:
        tmp_path = STATE_FILE.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload), encoding="utf-8")
        tmp_path.replace(STATE_FILE)
    except OSError:
        pass

    # Sync lightweight navigation & view parameters into the URL
    params: dict[str, str] = {
        "page": PAGE_SLUGS.get(payload["page"], "overview"),
        "mode": payload["overview_mode"],
    }
    if payload.get("selected_sample"):
        params["sample"] = str(payload["selected_sample"])
    if payload.get("selected_method"):
        params["method"] = str(payload["selected_method"])
    if payload.get("selected_alert_id") is not None:
        params["alert"] = str(payload["selected_alert_id"])

    try:
        st.query_params.clear()
        for k, v in params.items():
            st.query_params[k] = v
    except Exception:
        pass


def init_persisted_state() -> None:
    """Restore session state from local disk cache and URL query parameters on page load/refresh."""
    if st.session_state.get("_state_initialized"):
        return

    disk = _load_disk_state()
    qp = st.query_params

    # Page selection: prefer URL query param if valid, else disk state, else Overview
    qp_page = qp.get("page")
    if isinstance(qp_page, str) and qp_page in SLUG_TO_PAGE:
        page = SLUG_TO_PAGE[qp_page]
    else:
        page = disk.get("page", "Overview")
        if page not in PAGES:
            page = "Overview"

    result = disk.get("analysis_result")

    # Overview mode: "results" vs "choose"
    qp_mode = qp.get("mode")
    if qp_mode in {"results", "choose"}:
        overview_mode = qp_mode if (qp_mode == "choose" or result is not None) else "choose"
    else:
        saved_mode = disk.get("overview_mode")
        if saved_mode in {"results", "choose"}:
            overview_mode = saved_mode if (saved_mode == "choose" or result is not None) else "choose"
        else:
            overview_mode = "results" if result is not None else "choose"

    sample = qp.get("sample") or disk.get("selected_sample", "mixed_activity.json")
    if sample not in SAMPLE_DESCRIPTIONS:
        sample = "mixed_activity.json"

    method = qp.get("method") or disk.get("selected_method", "random_forest")
    if method not in METHOD_LABELS_FALLBACK:
        method = "random_forest"

    source_mode = disk.get("source_mode", "Built-in Demonstration Sample")
    if source_mode not in {"Built-in Demonstration Sample", "Upload Custom CloudTrail JSON"}:
        source_mode = "Built-in Demonstration Sample"

    alert_id = qp.get("alert") or disk.get("selected_alert_id")
    api_url = disk.get("api_url") or DEFAULT_API_URL

    st.session_state["nav_page"] = page
    st.session_state["overview_mode"] = overview_mode
    st.session_state["selected_sample"] = sample
    st.session_state["selected_method"] = method
    st.session_state["source_mode"] = source_mode
    st.session_state["selected_alert_id"] = alert_id
    st.session_state["api_url"] = api_url
    st.session_state["analysis_result"] = result
    st.session_state["_state_initialized"] = True


def apply_pending_actions() -> None:
    """Apply cross-page navigation or view transitions safely before widgets instantiate."""
    pending_page = st.session_state.pop("_pending_page", None)
    if pending_page in PAGES:
        st.session_state["nav_page"] = pending_page

    pending_mode = st.session_state.pop("_pending_overview_mode", None)
    if pending_mode in {"results", "choose"}:
        st.session_state["overview_mode"] = pending_mode

    if pending_page or pending_mode:
        save_persisted_state()


# ---------------------------------------------------------------------------
# STYLING & UI COMPONENTS
# ---------------------------------------------------------------------------
def inject_custom_css() -> None:
    """Apply soft, smooth, animated Apple/Stripe-inspired light SaaS UI with frosted floating top navbar."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

        /* Smooth Keyframe Animations */
        @keyframes fadeSlideUp {
            from {
                opacity: 0;
                transform: translateY(10px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }
        @keyframes navDropIn {
            from {
                opacity: 0;
                transform: translateY(-8px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }
        @keyframes softPulse {
            0%   { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.45); }
            70%  { box-shadow: 0 0 0 7px rgba(16, 185, 129, 0.00); }
            100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.00); }
        }
        @keyframes gradientShift {
            0%   { background-position: 0% 50%; }
            50%  { background-position: 100% 50%; }
            100% { background-position: 0% 50%; }
        }

        html, body, [class*="css"] {
            font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
            -webkit-font-smoothing: antialiased;
        }
        code, pre, .mono {
            font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace !important;
        }

        /* Hide all default Streamlit chrome */
        [data-testid="stSidebar"],
        [data-testid="collapsedControl"],
        [data-testid="stSidebarCollapsedControl"],
        [data-testid="stHeader"],
        [data-testid="stToolbar"],
        [data-testid="stDeployButton"],
        [data-testid="stDecoration"],
        #MainMenu,
        footer {
            display: none !important;
        }

        /* Soft Airy Luminous Cloud Backdrop */
        .stApp {
            background-color: #f7f9fc !important;
            background-image:
                radial-gradient(900px 520px at 6% -6%, rgba(99, 102, 241, 0.08), transparent 62%),
                radial-gradient(850px 500px at 94% -4%, rgba(14, 165, 233, 0.08), transparent 60%),
                radial-gradient(700px 420px at 50% 106%, rgba(16, 185, 129, 0.05), transparent 62%) !important;
            color: #111827 !important;
        }
        .block-container {
            padding-top: 98px !important;
            padding-bottom: 3.8rem !important;
            padding-left: 2.2rem !important;
            padding-right: 2.2rem !important;
            max-width: 1320px !important;
        }

        /* Smooth Frosted-Glass Floating Top Navbar — Centered Dead-Middle */
        .pro-navbar {
            position: fixed;
            top: 14px;
            left: 0;
            right: 0;
            margin: 0 auto;
            width: min(1276px, calc(100vw - 2.4rem));
            height: 62px;
            background: rgba(255, 255, 255, 0.86);
            backdrop-filter: blur(20px) saturate(180%);
            -webkit-backdrop-filter: blur(20px) saturate(180%);
            border: 1px solid rgba(226, 232, 240, 0.90);
            border-radius: 16px;
            z-index: 999999;
            display: flex;
            align-items: center;
            box-shadow:
                0 4px 20px rgba(15, 23, 42, 0.05),
                0 1px 3px rgba(15, 23, 42, 0.03),
                inset 0 1px 0 rgba(255, 255, 255, 0.95);
            animation: navDropIn 0.42s cubic-bezier(0.16, 1, 0.3, 1) both;
        }
        .pro-navbar-inner {
            width: 100%;
            padding: 0 20px;
            height: 100%;
            display: grid;
            grid-template-columns: 1fr auto 1fr;
            align-items: center;
            gap: 16px;
        }
        .pro-nav-brand-wrap {
            display: flex;
            align-items: center;
            justify-content: flex-start;
        }
        .pro-nav-center {
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .pro-brand {
            display: inline-flex;
            align-items: center;
            gap: 10px;
            text-decoration: none !important;
            color: #0f172a !important;
            font-weight: 800;
            font-size: 0.96rem;
            letter-spacing: -0.025em;
            white-space: nowrap;
            transition: opacity 0.18s ease;
        }
        .pro-brand:hover {
            opacity: 0.85;
        }
        .pro-brand-mark {
            width: 34px;
            height: 34px;
            border-radius: 10px;
            background: linear-gradient(135deg, #4f46e5 0%, #6366f1 55%, #0ea5e9 100%);
            background-size: 200% 200%;
            animation: gradientShift 7s ease infinite;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
            box-shadow: 0 4px 12px rgba(79, 70, 229, 0.28);
        }
        .pro-nav-links {
            display: flex;
            align-items: center;
            gap: 4px;
            background: rgba(241, 245, 249, 0.78);
            padding: 4px;
            border-radius: 11px;
            border: 1px solid rgba(226, 232, 240, 0.75);
        }
        .pro-nav-link {
            display: inline-flex;
            align-items: center;
            padding: 7px 14px;
            border-radius: 8px;
            font-size: 0.84rem;
            font-weight: 500;
            color: #475569 !important;
            text-decoration: none !important;
            transition: all 0.20s cubic-bezier(0.16, 1, 0.3, 1);
            white-space: nowrap;
        }
        .pro-nav-link:hover {
            color: #0f172a !important;
            background: rgba(255, 255, 255, 0.75);
        }
        .pro-nav-link.active {
            color: #4338ca !important;
            font-weight: 700;
            background: #ffffff;
            box-shadow: 0 2px 8px rgba(15, 23, 42, 0.06), 0 1px 2px rgba(79, 70, 229, 0.08);
        }
        .pro-nav-right {
            display: flex;
            align-items: center;
            justify-content: flex-end;
            gap: 10px;
            white-space: nowrap;
        }
        .pro-file-pill {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            color: #334155;
            border-radius: 999px;
            padding: 5px 12px;
            font-size: 0.75rem;
            font-weight: 500;
            font-family: 'JetBrains Mono', monospace;
        }
        .pro-status {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            padding: 5px 12px;
            border-radius: 999px;
            font-size: 0.76rem;
            font-weight: 600;
        }
        .pro-status-on {
            background: #ecfdf5;
            color: #047857;
            border: 1px solid #a7f3d0;
        }
        .pro-status-on .pro-dot {
            animation: softPulse 2.4s infinite;
        }
        .pro-status-off {
            background: #fff1f2;
            color: #be123c;
            border: 1px solid #fecdd3;
        }
        .pro-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            display: inline-block;
        }

        /* Soft Smooth Scrollbar */
        ::-webkit-scrollbar { width: 7px; height: 7px; }
        ::-webkit-scrollbar-track { background: #f1f5f9; }
        ::-webkit-scrollbar-thumb { background: #cbd5e1; border-radius: 999px; }
        ::-webkit-scrollbar-thumb:hover { background: #94a3b8; }

        /* Soft Animated Page Header */
        .page-hero {
            margin-bottom: 20px;
            animation: fadeSlideUp 0.38s cubic-bezier(0.16, 1, 0.3, 1) both;
        }
        .page-title {
            font-size: 1.72rem;
            font-weight: 800;
            color: #0f172a;
            margin: 0;
            line-height: 1.22;
            letter-spacing: -0.03em;
        }
        .page-subtitle {
            font-size: 0.90rem;
            color: #64748b;
            margin-top: 5px;
            margin-bottom: 0;
        }

        /* Soft Unified Metric Strip with Hover Glow */
        .metric-strip {
            background: rgba(255, 255, 255, 0.94);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(226, 232, 240, 0.95);
            border-radius: 18px;
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            box-shadow:
                0 2px 6px rgba(15, 23, 42, 0.03),
                0 12px 30px rgba(79, 70, 229, 0.04);
            margin-bottom: 22px;
            overflow: hidden;
            animation: fadeSlideUp 0.46s cubic-bezier(0.16, 1, 0.3, 1) both;
        }
        .metric-cell {
            padding: 20px 24px;
            border-right: 1px solid #f1f5f9;
            transition: background 0.22s ease;
        }
        .metric-cell:hover {
            background: rgba(248, 250, 252, 0.90);
        }
        .metric-cell:last-child {
            border-right: none;
        }
        .metric-label {
            font-size: 0.80rem;
            font-weight: 600;
            color: #64748b;
            margin-bottom: 8px;
        }
        .metric-value {
            font-size: 2.02rem;
            font-weight: 800;
            color: #0f172a;
            line-height: 1.12;
            font-variant-numeric: tabular-nums;
            letter-spacing: -0.035em;
        }
        .metric-sub {
            font-size: 0.78rem;
            color: #64748b;
            margin-top: 7px;
        }

        /* Soft Inline Metadata Bar */
        .meta-line {
            font-size: 0.83rem;
            color: #475569;
            background: rgba(255, 255, 255, 0.92);
            border: 1px solid rgba(226, 232, 240, 0.95);
            border-radius: 14px;
            padding: 11px 16px;
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 14px;
            box-shadow: 0 2px 8px rgba(15, 23, 42, 0.03);
            animation: fadeSlideUp 0.42s cubic-bezier(0.16, 1, 0.3, 1) both;
        }
        .meta-item b {
            color: #0f172a;
            font-weight: 600;
        }
        .meta-sep {
            color: #e2e8f0;
        }

        /* Soft Elevated Cards with Silky Hover Lift */
        .sentinel-card {
            background: rgba(255, 255, 255, 0.95);
            border: 1px solid rgba(226, 232, 240, 0.95);
            border-radius: 16px;
            padding: 20px 22px;
            margin-bottom: 16px;
            box-shadow:
                0 2px 6px rgba(15, 23, 42, 0.03),
                0 10px 26px rgba(15, 23, 42, 0.03);
            transition: transform 0.24s cubic-bezier(0.16, 1, 0.3, 1), box-shadow 0.24s ease, border-color 0.24s ease;
            animation: fadeSlideUp 0.50s cubic-bezier(0.16, 1, 0.3, 1) both;
        }
        .sentinel-card:hover {
            transform: translateY(-3px);
            border-color: rgba(99, 102, 241, 0.28);
            box-shadow:
                0 6px 16px rgba(15, 23, 42, 0.05),
                0 16px 36px rgba(79, 70, 229, 0.07);
        }
        .sentinel-card-title {
            font-size: 0.80rem;
            font-weight: 700;
            color: #0f172a;
            margin-bottom: 10px;
            padding-bottom: 8px;
            border-bottom: 1px solid #f1f5f9;
        }

        /* Soft Frosted Chart Cards */
        .stPlotlyChart {
            background: rgba(255, 255, 255, 0.95);
            border: 1px solid rgba(226, 232, 240, 0.95);
            border-radius: 18px;
            padding: 18px 18px 8px 18px;
            margin-bottom: 18px;
            box-shadow:
                0 2px 6px rgba(15, 23, 42, 0.03),
                0 12px 28px rgba(15, 23, 42, 0.035);
            transition: transform 0.24s cubic-bezier(0.16, 1, 0.3, 1), box-shadow 0.24s ease, border-color 0.24s ease;
            animation: fadeSlideUp 0.54s cubic-bezier(0.16, 1, 0.3, 1) both;
        }
        .stPlotlyChart:hover {
            transform: translateY(-2px);
            border-color: rgba(99, 102, 241, 0.25);
            box-shadow:
                0 6px 18px rgba(15, 23, 42, 0.05),
                0 16px 36px rgba(79, 70, 229, 0.06);
        }

        /* Soft Scenario Cards */
        .mini-info-card {
            background: rgba(255, 255, 255, 0.95);
            border: 1px solid rgba(226, 232, 240, 0.95);
            border-radius: 15px;
            padding: 16px 18px;
            height: 100%;
            box-shadow: 0 2px 10px rgba(15, 23, 42, 0.03);
            transition: transform 0.22s cubic-bezier(0.16, 1, 0.3, 1), box-shadow 0.22s ease, border-color 0.22s ease;
        }
        .mini-info-card:hover {
            transform: translateY(-3px);
            border-color: rgba(99, 102, 241, 0.30);
            box-shadow: 0 12px 28px rgba(79, 70, 229, 0.07);
        }

        /* Soft Pastel Callout Banner */
        .section-banner {
            background: linear-gradient(90deg, rgba(238, 242, 255, 0.85) 0%, rgba(240, 249, 255, 0.85) 100%);
            border: 1px solid rgba(199, 210, 254, 0.85);
            border-radius: 14px;
            padding: 13px 18px;
            margin-bottom: 18px;
            font-size: 0.87rem;
            color: #312e81;
            animation: fadeSlideUp 0.40s cubic-bezier(0.16, 1, 0.3, 1) both;
        }

        /* Soft Pill Badges */
        .badge-high, .badge-medium, .badge-low {
            padding: 3px 10px;
            border-radius: 999px;
            font-weight: 700;
            font-size: 0.71rem;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            display: inline-block;
        }
        .badge-high {
            background: #fff1f2;
            color: #be123c;
            border: 1px solid #fecdd3;
        }
        .badge-medium {
            background: #fffbeb;
            color: #b45309;
            border: 1px solid #fde68a;
        }
        .badge-low {
            background: #ecfdf5;
            color: #047857;
            border: 1px solid #a7f3d0;
        }
        .signal-pill {
            display: inline-block;
            background: #f1f5f9;
            border: 1px solid #e2e8f0;
            color: #3730a3;
            border-radius: 999px;
            padding: 3px 10px;
            font-size: 0.73rem;
            margin: 3px 5px 3px 0;
            font-family: 'JetBrains Mono', monospace;
            transition: background 0.16s ease;
        }
        .signal-pill:hover {
            background: #eef2ff;
        }

        /* Soft Native Streamlit Containers, Inputs, Tables & Expanders */
        [data-testid="stVerticalBlockBorderWrapper"] {
            background: rgba(255, 255, 255, 0.95);
            border: 1px solid rgba(226, 232, 240, 0.95) !important;
            border-radius: 18px !important;
            box-shadow: 0 4px 20px rgba(15, 23, 42, 0.04);
            animation: fadeSlideUp 0.44s cubic-bezier(0.16, 1, 0.3, 1) both;
        }
        [data-testid="stDataFrame"] {
            border: 1px solid #e2e8f0;
            border-radius: 14px;
            overflow: hidden;
            background: #ffffff;
            box-shadow: 0 2px 10px rgba(15, 23, 42, 0.03);
        }
        [data-testid="stExpander"] {
            background: rgba(255, 255, 255, 0.92);
            border: 1px solid #e2e8f0 !important;
            border-radius: 14px !important;
            transition: border-color 0.18s ease;
        }
        [data-testid="stExpander"]:hover {
            border-color: #cbd5e1 !important;
        }
        [data-testid="stFileUploaderDropzone"] {
            background: #f8fafc !important;
            border: 1.5px dashed #cbd5e1 !important;
            border-radius: 14px !important;
            transition: border-color 0.18s ease, background 0.18s ease;
        }
        [data-testid="stFileUploaderDropzone"]:hover {
            border-color: #6366f1 !important;
            background: #eef2ff !important;
        }
        .stSelectbox > div > div, .stMultiSelect > div > div, .stTextInput > div > div {
            background-color: #ffffff !important;
            border-color: #e2e8f0 !important;
            border-radius: 10px !important;
            color: #0f172a !important;
            transition: border-color 0.18s ease, box-shadow 0.18s ease;
        }

        /* Silky Soft Buttons with Smooth Micro-Interaction */
        .stButton > button[kind="primary"] {
            background: linear-gradient(135deg, #4f46e5 0%, #6366f1 100%) !important;
            border: none !important;
            color: #ffffff !important;
            font-weight: 600 !important;
            font-size: 0.85rem !important;
            border-radius: 10px !important;
            padding: 0.54rem 1.2rem !important;
            box-shadow: 0 4px 14px rgba(79, 70, 229, 0.26);
            transition: all 0.22s cubic-bezier(0.16, 1, 0.3, 1) !important;
        }
        .stButton > button[kind="primary"]:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 22px rgba(79, 70, 229, 0.36);
            filter: brightness(1.04);
        }
        .stButton > button[kind="primary"]:active {
            transform: translateY(0px);
        }
        .stButton > button[kind="secondary"] {
            background: #ffffff !important;
            border: 1px solid #e2e8f0 !important;
            color: #1e293b !important;
            font-weight: 600 !important;
            font-size: 0.85rem !important;
            border-radius: 10px !important;
            padding: 0.54rem 1.2rem !important;
            box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04);
            transition: all 0.20s cubic-bezier(0.16, 1, 0.3, 1) !important;
        }
        .stButton > button[kind="secondary"]:hover {
            transform: translateY(-1px);
            border-color: #c7d2fe !important;
            background: #f8fafc !important;
            color: #4338ca !important;
            box-shadow: 0 6px 16px rgba(79, 70, 229, 0.08);
        }
        .stDownloadButton > button {
            background: #ffffff !important;
            border: 1px solid #e2e8f0 !important;
            color: #1e293b !important;
            border-radius: 10px !important;
            font-weight: 600 !important;
            font-size: 0.84rem !important;
            transition: all 0.20s cubic-bezier(0.16, 1, 0.3, 1) !important;
        }
        .stDownloadButton > button:hover {
            transform: translateY(-1px);
            border-color: #6366f1 !important;
            color: #4338ca !important;
            background: #eef2ff !important;
        }

        /* Soft Clean Footer */
        .app-footer {
            margin-top: 44px;
            padding-top: 18px;
            border-top: 1px solid #e2e8f0;
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-size: 0.78rem;
            color: #64748b;
        }

        h3, h4, h5 {
            color: #0f172a !important;
            font-weight: 700 !important;
            letter-spacing: -0.02em;
        }
        hr {
            border-color: #e2e8f0 !important;
            margin: 1.4rem 0 !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_page_hero(eyebrow: str, title: str, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="page-hero">
            <h1 class="page-title">{html.escape(title)}</h1>
            <p class="page-subtitle">{html.escape(subtitle)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metric_strip(items: list[tuple[str, str, str, str]]) -> None:
    """Render a single unified AWS CloudWatch-style horizontal metric strip.

    Each item is `(label, value, subtext, value_color)`.
    """
    cells = []
    for label, value, subtext, color in items:
        cells.append(
            f'<div class="metric-cell">'
            f'<div class="metric-label">{html.escape(label)}</div>'
            f'<div class="metric-value" style="color:{color};">{html.escape(value)}</div>'
            f'<div class="metric-sub">{html.escape(subtext)}</div>'
            f"</div>"
        )
    st.markdown(f'<div class="metric-strip">{"".join(cells)}</div>', unsafe_allow_html=True)


def render_kpi_card(
    title: str,
    value: str,
    subtitle: str = "",
    accent: str = "#4f46e5",
    icon: str = "",
) -> None:
    st.markdown(
        f"""
        <div class="sentinel-card">
            <div class="kpi-top">
                <div class="sentinel-card-title">{html.escape(title)}</div>
                <span class="kpi-dot" style="background:{accent};"></span>
            </div>
            <div class="sentinel-card-value">{html.escape(value)}</div>
            <div class="sentinel-card-sub">{html.escape(subtitle)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def severity_badge_html(severity: str) -> str:
    cls = {
        "High": "badge-high",
        "Medium": "badge-medium",
        "Low": "badge-low",
    }.get(severity, "badge-low")
    return f'<span class="{cls}">{html.escape(severity)}</span>'


# ---------------------------------------------------------------------------
# BACKEND API HELPERS (UNCHANGED ENDPOINTS — NO BACKEND MODIFICATIONS)
# ---------------------------------------------------------------------------
def api_health(api_url: str) -> tuple[bool, dict[str, Any]]:
    try:
        resp = requests.get(f"{api_url.rstrip('/')}/health", timeout=3)
        if resp.status_code == 200:
            return True, resp.json()
        return False, {"error": f"HTTP {resp.status_code}"}
    except requests.RequestException as exc:
        return False, {"error": str(exc)}


def api_get_models(api_url: str) -> list[dict[str, Any]]:
    fallback = [
        {"key": "random_forest", "label": "Random Forest", "type": "Supervised ML", "threshold": None},
        {"key": "isolation_forest", "label": "Isolation Forest", "type": "Unsupervised ML", "threshold": None},
        {"key": "heuristic_rules", "label": "Heuristic Rules", "type": "Rule-Based", "threshold": None},
    ]
    try:
        resp = requests.get(f"{api_url.rstrip('/')}/models", timeout=4)
        if resp.status_code == 200:
            return resp.json().get("models", fallback)
    except requests.RequestException:
        pass
    return fallback


def api_get_metrics(api_url: str) -> tuple[dict[str, Any] | None, str]:
    try:
        resp = requests.get(f"{api_url.rstrip('/')}/metrics", timeout=5)
        if resp.status_code == 200:
            return resp.json(), "FastAPI Backend (/metrics)"
    except requests.RequestException:
        pass

    if METRICS_PATH.exists():
        with METRICS_PATH.open("r", encoding="utf-8") as fh:
            return json.load(fh), "Local report file (reports/metrics.json)"
    return None, "Unavailable"


def api_get_audit_logs(api_url: str, limit: int = 25) -> list[dict[str, Any]]:
    try:
        resp = requests.get(f"{api_url.rstrip('/')}/audit-logs", params={"limit": limit}, timeout=4)
        if resp.status_code == 200:
            return resp.json().get("entries", [])
    except requests.RequestException:
        pass
    return []


def api_analyze_bytes(
    api_url: str,
    file_bytes: bytes,
    filename: str,
    method: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Send a CloudTrail JSON file to the FastAPI `/analyze` endpoint."""
    try:
        resp = requests.post(
            f"{api_url.rstrip('/')}/analyze",
            files={"file": (filename, file_bytes, "application/json")},
            data={"method": method},
            timeout=30,
        )
    except requests.RequestException as exc:
        return (
            None,
            f"Could not reach FastAPI backend at `{api_url}`. "
            f"Start it with `python -m uvicorn api.main:app --port 8000`. Details: {exc}",
        )

    if resp.status_code == 200:
        return resp.json(), None

    try:
        detail = resp.json().get("detail", resp.text)
    except ValueError:
        detail = resp.text
    return None, f"API returned HTTP {resp.status_code}: {detail}"


def store_analysis_result(
    data: dict[str, Any],
    *,
    method: str,
    sample_name: str | None = None,
    source_mode: str = "Built-in Demonstration Sample",
) -> None:
    """Save analysis output into session_state and persistent storage."""
    st.session_state["analysis_result"] = data
    st.session_state["selected_method"] = method
    st.session_state["source_mode"] = source_mode
    if sample_name and sample_name in SAMPLE_DESCRIPTIONS:
        st.session_state["selected_sample"] = sample_name
    st.session_state["overview_mode"] = "results"
    alerts = data.get("alerts", [])
    st.session_state["selected_alert_id"] = alerts[0]["window_id"] if alerts else None
    save_persisted_state()


def run_sample_analysis(api_url: str, sample_name: str, method: str) -> tuple[bool, str | None]:
    sample_path = SAMPLES_DIR / sample_name
    if not sample_path.exists():
        return False, f"Sample file not found: {sample_path}"
    data, err = api_analyze_bytes(api_url, sample_path.read_bytes(), sample_name, method)
    if err or data is None:
        return False, err or "Empty API response"
    store_analysis_result(
        data,
        method=method,
        sample_name=sample_name,
        source_mode="Built-in Demonstration Sample",
    )
    return True, None


# ---------------------------------------------------------------------------
# SHARED ANALYSIS CHOOSER COMPONENT
# ---------------------------------------------------------------------------
def render_analysis_chooser(api_url: str, *, key_prefix: str, allow_back_to_results: bool = False) -> None:
    """Interactive log file & detection model selector usable on Overview and Analyze Logs."""
    models_info = api_get_models(api_url)
    model_options = [m["key"] for m in models_info]
    model_labels = {
        m["key"]: f"{m['label']} ({m['type']})"
        + (f" — threshold {m['threshold']}" if m.get("threshold") is not None else "")
        for m in models_info
    }

    current_source = st.session_state.get("source_mode", "Built-in Demonstration Sample")
    source_options = ["Built-in Demonstration Sample", "Upload Custom CloudTrail JSON"]
    source_idx = source_options.index(current_source) if current_source in source_options else 0

    current_sample = st.session_state.get("selected_sample", "mixed_activity.json")
    available_samples = [name for name in SAMPLE_DESCRIPTIONS if (SAMPLES_DIR / name).exists()]
    sample_idx = available_samples.index(current_sample) if current_sample in available_samples else 0

    current_method = st.session_state.get("selected_method", "random_forest")
    method_idx = model_options.index(current_method) if current_method in model_options else 0

    with st.container(border=True):
        st.markdown("#### Configure Analysis Run")
        source_mode = st.radio(
            "Log Source",
            options=source_options,
            index=source_idx,
            horizontal=True,
            key=f"{key_prefix}_source_mode",
        )

        col_src, col_model = st.columns([1.6, 1.2], gap="large")
        uploaded_file = None
        selected_sample = None

        with col_src:
            if source_mode == "Built-in Demonstration Sample":
                selected_sample = st.selectbox(
                    "Demonstration Log File",
                    options=available_samples,
                    index=sample_idx,
                    format_func=lambda k: SAMPLE_DESCRIPTIONS[k],
                    key=f"{key_prefix}_sample",
                )
                if selected_sample in SAMPLE_SHORT:
                    s_name, s_desc, s_color = SAMPLE_SHORT[selected_sample]
                    st.markdown(
                        f'<div style="font-size:0.80rem;color:#64748b;margin-top:-6px;">'
                        f'<span style="color:{s_color};font-weight:700;">● {html.escape(s_name)}</span>: '
                        f'{html.escape(s_desc)}</div>',
                        unsafe_allow_html=True,
                    )
            else:
                uploaded_file = st.file_uploader(
                    "Upload CloudTrail JSON (`{\"Records\": [...]}`)",
                    type=["json"],
                    key=f"{key_prefix}_uploader",
                )

        with col_model:
            selected_method = st.selectbox(
                "Detection Model",
                options=model_options,
                index=method_idx,
                format_func=lambda k: model_labels.get(k, k),
                key=f"{key_prefix}_method",
            )
            m_info = METHOD_META.get(selected_method)
            if m_info:
                st.markdown(
                    f'<div style="font-size:0.80rem;color:#64748b;margin-top:-6px;">'
                    f'<span style="color:{m_info["accent"]};font-weight:700;">{html.escape(m_info["tag"])}</span>: '
                    f'{html.escape(m_info["desc"])}</div>',
                    unsafe_allow_html=True,
                )

        st.markdown("")
        if allow_back_to_results and st.session_state.get("analysis_result") is not None:
            b1, b2, _ = st.columns([1.4, 1.2, 2.4])
            with b1:
                run_clicked = st.button(
                    "Run Security Analysis",
                    type="primary",
                    width="stretch",
                    key=f"{key_prefix}_run_btn",
                )
            with b2:
                back_clicked = st.button(
                    "Back to Current Results",
                    type="secondary",
                    width="stretch",
                    key=f"{key_prefix}_back_btn",
                )
            if back_clicked:
                st.session_state["overview_mode"] = "results"
                save_persisted_state()
                st.rerun()
        else:
            b1, _ = st.columns([1.4, 3.6])
            with b1:
                run_clicked = st.button(
                    "Run Security Analysis",
                    type="primary",
                    width="stretch",
                    key=f"{key_prefix}_run_btn",
                )

        if run_clicked:
            file_bytes: bytes | None = None
            filename = ""
            if source_mode == "Built-in Demonstration Sample" and selected_sample:
                sample_path = SAMPLES_DIR / selected_sample
                file_bytes = sample_path.read_bytes()
                filename = selected_sample
            elif uploaded_file is not None:
                file_bytes = uploaded_file.getvalue()
                filename = uploaded_file.name
            else:
                st.warning("Please upload a CloudTrail JSON file before running analysis.")

            if file_bytes is not None:
                with st.spinner(f"Analyzing `{filename}` with {METHOD_LABELS_FALLBACK.get(selected_method, selected_method)}..."):
                    data, err = api_analyze_bytes(api_url, file_bytes, filename, selected_method)
                if err or data is None:
                    st.error(err or "Analysis failed.")
                else:
                    store_analysis_result(
                        data,
                        method=selected_method,
                        sample_name=selected_sample if source_mode == "Built-in Demonstration Sample" else None,
                        source_mode=source_mode,
                    )
                    st.rerun()


# ---------------------------------------------------------------------------
# PAGE 1: OVERVIEW
# ---------------------------------------------------------------------------
def page_overview(api_url: str) -> None:
    render_page_hero(
        "Live Threat Telemetry",
        "Security Overview",
        "Real-time IAM anomaly telemetry across 15-minute behavioral windows. Switch models or log files anytime.",
    )

    result = st.session_state.get("analysis_result")
    overview_mode = st.session_state.get("overview_mode", "choose")

    # Show chooser if no analysis exists OR user clicked "Change File / Model"
    if not result or overview_mode == "choose":
        if result:
            st.markdown(
                f'<div class="section-banner">'
                f"Select a new log file or detection model to run another test. "
                f"Your previous run (<b>{html.escape(result.get('filename', 'uploaded.json'))}</b> with "
                f"<b>{html.escape(result['method_label'])}</b>) is still saved if you want to return to it."
                f"</div>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<div class="section-banner">'
                "Choose a demonstration CloudTrail dataset or upload your own JSON file below, pick a detection "
                "model, and launch the live analysis via the FastAPI engine."
                "</div>",
                unsafe_allow_html=True,
            )

        render_analysis_chooser(
            api_url,
            key_prefix="overview",
            allow_back_to_results=result is not None,
        )

        # Quick guide cards for all 4 available datasets
        st.markdown("##### Available Demonstration Scenarios")
        g_cols = st.columns(4)
        for col, fname in zip(
            g_cols,
            [
                "mixed_activity.json",
                "privilege_escalation_demo.json",
                "suspicious_activity.json",
                "normal_activity.json",
            ],
        ):
            title, desc, color = SAMPLE_SHORT[fname]
            with col:
                st.markdown(
                    f"""
                    <div class="mini-info-card" style="border-top: 2px solid {color};">
                        <div style="font-weight:600;color:#0f172a;font-size:0.88rem;">{html.escape(title)}</div>
                        <div class="mono" style="font-size:0.72rem;color:#2563eb;margin:4px 0 6px 0;">{html.escape(fname)}</div>
                        <div style="font-size:0.80rem;color:#64748b;line-height:1.45;">{html.escape(desc)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        return

    summary = result["summary"]
    windows_df = pd.DataFrame(result["windows"])

    # Clean inline metadata bar + actions
    bar_left, bar_btn1, bar_btn2 = st.columns([3.5, 1.15, 0.95], vertical_alignment="center")
    with bar_left:
        st.markdown(
            f"""
            <div class="meta-line">
                <span class="meta-item">File: <b class="mono">{html.escape(str(result.get('filename', 'uploaded.json')))}</b></span>
                <span class="meta-sep">|</span>
                <span class="meta-item">Model: <b>{html.escape(str(result['method_label']))}</b> (threshold <span class="mono">{html.escape(str(result['threshold']))}</span>)</span>
                <span class="meta-sep">|</span>
                <span class="meta-item">Range: <span class="mono">{html.escape(str(summary['time_range']['start'])[:16])}</span> to <span class="mono">{html.escape(str(summary['time_range']['end'])[:16])}</span></span>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with bar_btn1:
        if st.button("Switch File or Model", type="secondary", width="stretch", key="overview_switch_btn"):
            st.session_state["overview_mode"] = "choose"
            save_persisted_state()
            st.rerun()
    with bar_btn2:
        if st.button("Inspect Alerts", type="primary", width="stretch", key="overview_to_alerts_btn"):
            st.session_state["_pending_page"] = "Security Alerts"
            st.rerun()

    st.markdown("")

    # Unified AWS CloudWatch-style KPI strip
    render_metric_strip(
        [
            (
                "Analyzed events",
                f"{summary['total_events']:,}",
                f"{summary['total_windows']:,} windows (15 min)",
                "#000716",
            ),
            (
                "Unique identities",
                f"{summary['unique_identities']}",
                "Normalized IAM users and roles",
                "#000716",
            ),
            (
                "Detected anomalies",
                f"{summary['anomalies_detected']}",
                f"{summary['normal_windows']:,} normal windows",
                "#e11d48" if summary["anomalies_detected"] > 0 else "#0d9488",
            ),
            (
                "High-risk alerts",
                f"{summary['high_risk_alerts']}",
                f"Medium: {summary['medium_risk_alerts']} · Low: {summary['low_risk_alerts']}",
                "#e11d48" if summary["high_risk_alerts"] > 0 else "#0d9488",
            ),
        ]
    )

    st.markdown("---")
    c1, c2 = st.columns([1, 2])

    with c1:
        pie_df = pd.DataFrame(
            {
                "Status": ["Normal Windows", "Anomalous Windows"],
                "Count": [summary["normal_windows"], summary["anomalies_detected"]],
            }
        )
        fig_pie = px.pie(
            pie_df,
            names="Status",
            values="Count",
            hole=0.62,
            color="Status",
            color_discrete_map={"Normal Windows": "#4f46e5", "Anomalous Windows": "#e11d48"},
            title="Normal vs. Anomalous Windows",
        )
        fig_pie.update_traces(textinfo="percent", textfont_size=12)
        fig_pie.add_annotation(
            text=f"<b>{summary['total_windows']}</b><br><span style='font-size:11px;color:#64748b;'>Windows</span>",
            x=0.5,
            y=0.5,
            showarrow=False,
            font=dict(size=18, color="#0f172a"),
        )
        fig_pie.update_layout(**PLOTLY_LAYOUT_DEFAULTS)
        st.plotly_chart(fig_pie, width="stretch")

    with c2:
        windows_df["Status"] = windows_df["is_anomaly"].map({True: "Anomalous", False: "Normal"})
        timeline_df = (
            windows_df.groupby(["window_start", "Status"], as_index=False)
            .agg(events=("total_events", "sum"), max_risk=("risk_score", "max"))
        )
        fig_time = px.bar(
            timeline_df,
            x="window_start",
            y="events",
            color="Status",
            color_discrete_map={"Normal": "#4f46e5", "Anomalous": "#e11d48"},
            title="Activity Timeline (15-Minute Windows)",
            labels={"window_start": "Window Start (UTC)", "events": "CloudTrail Events"},
        )
        fig_time.update_layout(**PLOTLY_LAYOUT_DEFAULTS, barmode="stack")
        st.plotly_chart(fig_time, width="stretch")

    c3, c4 = st.columns(2)
    with c3:
        fig_hist = px.histogram(
            windows_df,
            x="risk_score",
            nbins=25,
            color="Status",
            color_discrete_map={"Normal": "#4f46e5", "Anomalous": "#e11d48"},
            title="Risk Score Distribution",
            labels={"risk_score": "Risk Score (0-100)", "count": "Window Count"},
        )
        fig_hist.add_vline(
            x=result["threshold"],
            line_dash="dash",
            line_color="#d97706",
            line_width=2,
            annotation_text=f"Threshold ({result['threshold']})",
            annotation_position="top right",
            annotation_font_color="#b45309",
        )
        fig_hist.update_layout(**PLOTLY_LAYOUT_DEFAULTS)
        st.plotly_chart(fig_hist, width="stretch")

    with c4:
        id_df = (
            windows_df.groupby("identity", as_index=False)
            .agg(
                total_events=("total_events", "sum"),
                anomalies=("is_anomaly", "sum"),
                max_risk=("risk_score", "max"),
            )
            .sort_values(["anomalies", "max_risk"], ascending=[False, False])
        )
        fig_id = px.bar(
            id_df,
            x="identity",
            y="max_risk",
            color="anomalies",
            color_continuous_scale=["#4f46e5", "#d97706", "#e11d48"],
            title="Peak Risk Score by Identity",
            labels={"identity": "Identity", "max_risk": "Peak Risk Score", "anomalies": "Alert Count"},
        )
        fig_id.update_layout(**PLOTLY_LAYOUT_DEFAULTS)
        st.plotly_chart(fig_id, width="stretch")


# ---------------------------------------------------------------------------
# PAGE 2: ANALYZE LOGS
# ---------------------------------------------------------------------------
def page_analyze(api_url: str) -> None:
    render_page_hero(
        "Log Ingestion & Live Scanner",
        "Analyze CloudTrail Logs",
        "Upload any CloudTrail JSON file or select a demonstration scenario, compare models, and filter every 15-minute window.",
    )

    render_analysis_chooser(api_url, key_prefix="analyze", allow_back_to_results=False)

    result = st.session_state.get("analysis_result")
    if not result:
        return

    st.markdown("---")
    val = result["validation"]
    summary = result["summary"]

    header_l, header_r = st.columns([3, 1.2], vertical_alignment="center")
    with header_l:
        st.subheader(f"Results — `{result.get('filename', 'uploaded.json')}` ({result['method_label']})")
    with header_r:
        if st.button("Open in Overview", type="secondary", width="stretch", key="analyze_to_overview"):
            st.session_state["_pending_page"] = "Overview"
            st.session_state["_pending_overview_mode"] = "results"
            st.rerun()

    render_metric_strip(
        [
            (
                "Schema validation",
                "PASSED" if val["is_valid"] else "FAILED",
                f"{val['valid_records']:,} / {val['total_records']:,} valid records",
                "#0d9488" if val["is_valid"] else "#e11d48",
            ),
            (
                "Analyzed windows",
                f"{summary['total_windows']:,}",
                f"{summary['unique_identities']} normalized identities",
                "#000716",
            ),
            (
                "Anomalies detected",
                f"{summary['anomalies_detected']}",
                f"Model: {result['method_label']}",
                "#e11d48" if summary["anomalies_detected"] else "#0d9488",
            ),
            (
                "High / Medium alerts",
                f"{summary['high_risk_alerts']} / {summary['medium_risk_alerts']}",
                f"Decision threshold: {result['threshold']}",
                "#000716",
            ),
        ]
    )

    st.subheader("Interactive Window Results")
    df = pd.DataFrame(result["windows"])
    df["date"] = pd.to_datetime(df["window_start"], utc=True).dt.date
    df["result_label"] = df["is_anomaly"].map({True: "Anomaly", False: "Normal"})
    df["signals_text"] = df["suspicious_signals"].apply(lambda s: ", ".join(s) if s else "-")

    f1, f2, f3, f4 = st.columns(4)
    with f1:
        identities_sel = st.multiselect(
            "Filter by Identity",
            options=sorted(df["identity"].unique().tolist()),
            default=[],
        )
    with f2:
        severities_sel = st.multiselect(
            "Filter by Severity",
            options=["High", "Medium", "Low"],
            default=[],
        )
    with f3:
        dates_avail = sorted(df["date"].unique().tolist())
        date_sel = st.multiselect("Filter by Date (UTC)", options=dates_avail, default=[])
    with f4:
        verdict_sel = st.selectbox("Detection Result", options=["All", "Anomaly", "Normal"])

    filtered = df.copy()
    if identities_sel:
        filtered = filtered[filtered["identity"].isin(identities_sel)]
    if severities_sel:
        filtered = filtered[filtered["severity"].isin(severities_sel)]
    if date_sel:
        filtered = filtered[filtered["date"].isin(date_sel)]
    if verdict_sel != "All":
        filtered = filtered[filtered["result_label"] == verdict_sel]

    st.caption(f"Showing **{len(filtered):,}** of **{len(df):,}** analyzed 15-minute windows.")
    display_cols = [
        "window_start",
        "identity",
        "result_label",
        "risk_score",
        "severity",
        "total_events",
        "access_failures",
        "iam_write_ops",
        "signals_text",
        "explanation",
    ]
    st.dataframe(
        filtered[display_cols].sort_values(["risk_score", "window_start"], ascending=[False, False]),
        width="stretch",
        hide_index=True,
    )

    with st.expander("Audit Trail — Recent Traced Analysis Decisions (/audit-logs)"):
        audit_entries = api_get_audit_logs(api_url, limit=25)
        if audit_entries:
            audit_df = pd.DataFrame(audit_entries)
            st.dataframe(audit_df, width="stretch", hide_index=True)
        else:
            st.caption("No audit entries recorded yet (or backend offline).")


# ---------------------------------------------------------------------------
# PAGE 3: SECURITY ALERTS
# ---------------------------------------------------------------------------
def page_alerts() -> None:
    render_page_hero(
        "SOC Triage Console",
        "Security Alerts & Investigation",
        "Drill down into flagged windows, inspect observed behavioral evidence, event timelines, and raw CloudTrail JSON.",
    )

    result = st.session_state.get("analysis_result")

    if not result:
        st.markdown(
            '<div class="section-banner">'
            "No log file is currently loaded. Choose a dataset on <b>Overview</b> or <b>Analyze Logs</b> to inspect security alerts."
            "</div>",
            unsafe_allow_html=True,
        )
        if st.button("Go to Security Overview →", type="primary"):
            st.session_state["_pending_page"] = "Overview"
            st.session_state["_pending_overview_mode"] = "choose"
            st.rerun()
        return

    alerts = result.get("alerts", [])
    alert_events = result.get("alert_events", {})

    if not alerts:
        st.success(
            f"No anomalies were flagged in `{result.get('filename', 'uploaded.json')}` "
            f"using **{result['method_label']}** (threshold `{result['threshold']}`)."
        )
        if st.button("↺ Try Another Log File or Model", type="primary"):
            st.session_state["_pending_page"] = "Overview"
            st.session_state["_pending_overview_mode"] = "choose"
            st.rerun()
        return

    alerts_df = pd.DataFrame(alerts)
    alerts_df["suspicious_behavior"] = alerts_df["suspicious_signals"].apply(
        lambda s: ", ".join(s) if s else "behavioral deviation"
    )
    alerts_df["ips"] = alerts_df["source_ips"].apply(lambda x: ", ".join(x))
    alerts_df["regions_str"] = alerts_df["regions"].apply(lambda x: ", ".join(x))

    # Alert KPI strip + CSV export
    high_cnt = int((alerts_df["severity"] == "High").sum())
    med_cnt = int((alerts_df["severity"] == "Medium").sum())
    low_cnt = int((alerts_df["severity"] == "Low").sum())

    render_metric_strip(
        [
            ("Total alerts", f"{len(alerts)}", f"File: {result.get('filename', 'uploaded.json')}", "#000716"),
            ("High severity", f"{high_cnt}", "Immediate investigation", "#e11d48" if high_cnt else "#0d9488"),
            ("Medium severity", f"{med_cnt}", "Review recommended", "#8d6605" if med_cnt else "#5f6b7a"),
            ("Low severity", f"{low_cnt}", f"Model: {result['method_label']}", "#0d9488"),
        ]
    )

    top_left, top_right = st.columns([3, 1.1], vertical_alignment="center")
    with top_left:
        st.caption(
            f"Showing **{len(alerts)}** security alert(s) detected with **{result['method_label']}** "
            f"(threshold `{result['threshold']}`)."
        )
    with top_right:
        export_cols = [
            "window_id",
            "identity",
            "window_start",
            "window_end",
            "method_label",
            "risk_score",
            "severity",
            "total_events",
            "access_failures",
            "ips",
            "regions_str",
            "suspicious_behavior",
            "explanation",
        ]
        csv_bytes = alerts_df[export_cols].to_csv(index=False).encode("utf-8")
        st.download_button(
            label="Export Alerts CSV",
            data=csv_bytes,
            file_name=f"cloudtrail_alerts_{result['method']}.csv",
            mime="text/csv",
            width="stretch",
        )

    st.dataframe(
        alerts_df[
            [
                "window_id",
                "identity",
                "window_start",
                "risk_score",
                "severity",
                "suspicious_behavior",
                "method_label",
                "total_events",
            ]
        ],
        width="stretch",
        hide_index=True,
    )

    st.markdown("---")
    st.subheader("Alert Drill-Down & Event Timeline")

    alert_options = {
        f"Alert #{a['window_id']} | {a['identity']} | {a['window_start']} | Score {a['risk_score']} ({a['severity']})": a
        for a in alerts
    }
    option_labels = list(alert_options.keys())

    saved_alert_id = st.session_state.get("selected_alert_id")
    default_idx = 0
    if saved_alert_id is not None:
        for idx, a in enumerate(alerts):
            if str(a["window_id"]) == str(saved_alert_id):
                default_idx = idx
                break

    selected_label = st.selectbox(
        "Select an alert to investigate",
        options=option_labels,
        index=default_idx,
        key="alert_selector_box",
    )
    selected_alert = alert_options[selected_label]
    if str(st.session_state.get("selected_alert_id")) != str(selected_alert["window_id"]):
        st.session_state["selected_alert_id"] = selected_alert["window_id"]
        save_persisted_state()

    col_meta, col_exp = st.columns([1, 1.8])
    with col_meta:
        st.markdown(
            f"""
            <div class="sentinel-card">
                <div class="sentinel-card-title" style="margin-bottom:10px;">Alert Metadata</div>
                <p style="margin:6px 0;"><b>Identity:</b> <code>{html.escape(str(selected_alert['identity']))}</code></p>
                <p style="margin:6px 0;"><b>Window:</b> <code>{html.escape(str(selected_alert['window_start']))}</code> → <code>{html.escape(str(selected_alert['window_end']))}</code></p>
                <p style="margin:6px 0;"><b>Risk Score:</b> <b>{selected_alert['risk_score']} / 100</b> &nbsp;{severity_badge_html(selected_alert['severity'])}</p>
                <p style="margin:6px 0;"><b>Method:</b> {html.escape(str(selected_alert['method_label']))}</p>
                <p style="margin:6px 0;"><b>Source IPs:</b> <code>{html.escape(', '.join(selected_alert['source_ips']))}</code></p>
                <p style="margin:6px 0;"><b>Regions:</b> <code>{html.escape(', '.join(selected_alert['regions']))}</code></p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_exp:
        signals_list = selected_alert["suspicious_signals"] or ["behavioral_deviation"]
        signals_html = "".join(f'<span class="signal-pill">{html.escape(s)}</span>' for s in signals_list)
        st.markdown(
            f"""
            <div class="sentinel-card">
                <div class="sentinel-card-title" style="margin-bottom:10px;">Explanation & Observed Evidence</div>
                <p style="line-height:1.55;color:#1e293b;">{html.escape(str(selected_alert['explanation']))}</p>
                <p style="margin:10px 0 6px 0;"><b>Observed Signals:</b><br>{signals_html}</p>
                <p style="margin:8px 0 4px 0;"><b>Top API Calls:</b> {html.escape(str(selected_alert['event_names_summary']))}</p>
                <p style="margin:4px 0 0 0;"><b>Associated Event IDs:</b> {len(selected_alert['event_ids'])} record(s)</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    raw_records = [alert_events[eid] for eid in selected_alert["event_ids"] if eid in alert_events]
    if raw_records:
        ev_rows = []
        for rec in raw_records:
            err_code = rec.get("errorCode") or ""
            if err_code:
                cat = "Error / Denied"
            elif not rec.get("readOnly", True):
                cat = "Write / Auth"
            else:
                cat = "Read-Only"
            ev_rows.append(
                {
                    "eventTime": rec.get("eventTime", ""),
                    "eventName": rec.get("eventName", ""),
                    "eventSource": rec.get("eventSource", ""),
                    "sourceIPAddress": rec.get("sourceIPAddress", ""),
                    "awsRegion": rec.get("awsRegion", ""),
                    "errorCode": err_code or "-",
                    "readOnly": rec.get("readOnly", False),
                    "category": cat,
                    "eventID": rec.get("eventID", ""),
                }
            )
        ev_df = pd.DataFrame(ev_rows).sort_values("eventTime")

        fig_ev = px.scatter(
            ev_df,
            x="eventTime",
            y="eventName",
            color="category",
            color_discrete_map={
                "Error / Denied": "#e11d48",
                "Write / Auth": "#d97706",
                "Read-Only": "#4f46e5",
            },
            hover_data=["eventSource", "sourceIPAddress", "awsRegion", "errorCode"],
            title=f"Event Timeline for {selected_alert['identity']} ({selected_alert['window_start']})",
        )
        fig_ev.update_traces(marker=dict(size=12, line=dict(width=1, color="#ffffff")))
        fig_ev.update_layout(**PLOTLY_LAYOUT_DEFAULTS)
        st.plotly_chart(fig_ev, width="stretch")

        st.markdown("#### Associated CloudTrail Events")
        st.dataframe(
            ev_df[["eventTime", "eventName", "eventSource", "sourceIPAddress", "awsRegion", "errorCode", "eventID"]],
            width="stretch",
            hide_index=True,
        )

        with st.expander("View Raw CloudTrail JSON Records for This Alert"):
            st.json(raw_records)


# ---------------------------------------------------------------------------
# PAGE 4: MODEL COMPARISON
# ---------------------------------------------------------------------------
def page_model_comparison(api_url: str) -> None:
    render_page_hero(
        "Offline Benchmark Suite",
        "Model Comparison",
        "Head-to-head evaluation on the untouched chronological Test Split (Days 12–14) across accuracy, false alarms, and time-to-detect.",
    )

    metrics, source_label = api_get_metrics(api_url)

    if not metrics:
        st.error("Saved evaluation metrics were not found. Run `python -m src.evaluate` first.")
        return

    test_info = metrics["test_dataset"]
    models = metrics["models"]

    st.markdown(
        '<div class="section-banner">'
        f"<b>Benchmark Source:</b> {html.escape(source_label)} · Evaluated on <b>Days 12–14</b> "
        f"({test_info['total_windows']:,} windows, {test_info['total_incidents']} independent incidents), "
        f"completely separate from live file predictions."
        "</div>",
        unsafe_allow_html=True,
    )

    display_names = {
        "heuristic_rules": "Heuristic Rules",
        "isolation_forest": "Isolation Forest",
        "random_forest": "Random Forest",
    }

    # Unified metric strip for the 3 models
    strip_items = []
    for key, color in [
        ("heuristic_rules", "#4f46e5"),
        ("isolation_forest", "#d97706"),
        ("random_forest", "#0d9488"),
    ]:
        m = models[key]
        dd = m["detection_delay"]
        delay_txt = f"{dd['mean_delay_minutes']:.2f} min" if dd["mean_delay_minutes"] is not None else "N/A"
        strip_items.append(
            (
                f"{display_names[key]} (F1-score)",
                f"{m['f1_score']:.4f}",
                f"Incidents {dd['detected_instances']}/{dd['total_instances']} · FPR {m['false_positive_rate']:.4f} · Delay {delay_txt}",
                color,
            )
        )
    render_metric_strip(strip_items)

    rows = []
    for key in ["heuristic_rules", "isolation_forest", "random_forest"]:
        m = models[key]
        dd = m["detection_delay"]
        rows.append(
            {
                "Model": display_names[key],
                "Threshold": m["threshold"],
                "Accuracy": m["accuracy"],
                "Precision": m["precision"],
                "Recall": m["recall"],
                "F1-Score": m["f1_score"],
                "False Positive Rate": m["false_positive_rate"],
                "Incidents Detected": f"{dd['detected_instances']} / {dd['total_instances']}",
                "Missed Incidents": dd["missed_instances_count"],
                "Mean Delay (min)": dd["mean_delay_minutes"] if dd["mean_delay_minutes"] is not None else "N/A",
            }
        )
    comp_df = pd.DataFrame(rows)
    st.subheader("Test Split Comparison Table")
    st.dataframe(comp_df, width="stretch", hide_index=True)

    metric_long = comp_df.melt(
        id_vars="Model",
        value_vars=["Accuracy", "Precision", "Recall", "F1-Score"],
        var_name="Metric",
        value_name="Score",
    )
    fig_metrics = px.bar(
        metric_long,
        x="Metric",
        y="Score",
        color="Model",
        barmode="group",
        color_discrete_sequence=["#4f46e5", "#d97706", "#0d9488"],
        title="Classification Metrics Comparison (Test Split)",
        range_y=[0, 1.08],
    )
    fig_metrics.update_layout(**PLOTLY_LAYOUT_DEFAULTS)
    st.plotly_chart(fig_metrics, width="stretch")

    st.subheader("Confusion Matrices (Window-Level)")
    cm_cols = st.columns(3)
    for col, key in zip(cm_cols, ["heuristic_rules", "isolation_forest", "random_forest"]):
        cm = models[key]["confusion_matrix"]["matrix"]
        with col:
            fig_cm = go.Figure(
                data=go.Heatmap(
                    z=cm,
                    x=["Pred Benign", "Pred Malicious"],
                    y=["Actual Benign", "Actual Malicious"],
                    text=cm,
                    texttemplate="%{text}",
                    colorscale="Blues",
                    showscale=False,
                )
            )
            fig_cm.update_layout(
                **PLOTLY_LAYOUT_DEFAULTS,
                title=display_names[key],
                height=310,
            )
            fig_cm.update_yaxes(autorange="reversed")
            st.plotly_chart(fig_cm, width="stretch")

    c_left, c_right = st.columns(2)
    with c_left:
        scen_rows = []
        for key in ["heuristic_rules", "isolation_forest", "random_forest"]:
            for scen_id, info in models[key]["scenario_recall"].items():
                scen_rows.append(
                    {
                        "Model": display_names[key],
                        "Scenario": scen_id,
                        "Recall": info["recall"],
                        "Detected": f"{info['detected_instances']}/{info['total_instances']}",
                    }
                )
        scen_df = pd.DataFrame(scen_rows)
        fig_scen = px.bar(
            scen_df,
            x="Scenario",
            y="Recall",
            color="Model",
            barmode="group",
            text="Detected",
            color_discrete_sequence=["#4f46e5", "#d97706", "#0d9488"],
            title="Scenario Recall (Incident-Level)",
            range_y=[0, 1.18],
        )
        fig_scen.update_layout(**PLOTLY_LAYOUT_DEFAULTS)
        st.plotly_chart(fig_scen, width="stretch")

    with c_right:
        fpr_rows = []
        for key in ["heuristic_rules", "isolation_forest", "random_forest"]:
            for ident, info in models[key]["identity_fpr"].items():
                fpr_rows.append(
                    {
                        "Model": display_names[key],
                        "Identity": ident,
                        "FPR": info["false_positive_rate"],
                        "FP": info["false_positives"],
                    }
                )
        fpr_df = pd.DataFrame(fpr_rows)
        fig_fpr = px.bar(
            fpr_df,
            x="Identity",
            y="FPR",
            color="Model",
            barmode="group",
            color_discrete_sequence=["#4f46e5", "#d97706", "#0d9488"],
            title="False Positive Rate per Identity (Benign Test Windows)",
        )
        fig_fpr.update_layout(**PLOTLY_LAYOUT_DEFAULTS)
        st.plotly_chart(fig_fpr, width="stretch")

    st.subheader("Incident Detection Delay (Time-to-Detect)")
    delay_rows = []
    for key in ["heuristic_rules", "isolation_forest", "random_forest"]:
        for inc in models[key]["detection_delay"]["incidents"]:
            delay_rows.append(
                {
                    "Model": display_names[key],
                    "Instance": inc["instance_id"],
                    "Scenario": inc["scenario_id"],
                    "Actor": inc["actor"],
                    "Detected": "Yes" if inc["detected"] else "MISSED",
                    "Delay (min)": inc["detection_delay_minutes"],
                    "Max Risk Score": inc["max_risk_score"],
                }
            )
    delay_df = pd.DataFrame(delay_rows)
    detected_only = delay_df[delay_df["Detected"] == "Yes"].dropna(subset=["Delay (min)"])
    if not detected_only.empty:
        fig_delay = px.box(
            detected_only,
            x="Model",
            y="Delay (min)",
            color="Model",
            points="all",
            color_discrete_sequence=["#4f46e5", "#d97706", "#0d9488"],
            title="Detection Delay Distribution (Detected Incidents Only)",
        )
        fig_delay.update_layout(**PLOTLY_LAYOUT_DEFAULTS)
        st.plotly_chart(fig_delay, width="stretch")

    with st.expander("View Per-Incident Detection Delay Table (Including Any Missed Incidents)"):
        st.dataframe(delay_df, width="stretch", hide_index=True)


# ---------------------------------------------------------------------------
# PAGE 5: ABOUT
# ---------------------------------------------------------------------------
def page_about() -> None:
    render_page_hero(
        "System Architecture & Methodology",
        "About CloudTrail Sentinel",
        "Project 13 — EMSI Artificial Intelligence for Cybersecurity. Local, reproducible AWS IAM anomaly detection.",
    )

    st.markdown("#### Three Simulated Suspicious Scenarios")
    s1, s2, s3 = st.columns(3)
    with s1:
        st.markdown(
            """
            <div class="sentinel-card" style="border-top:2px solid #dc2626;">
                <div class="sentinel-card-title">Scenario 1</div>
                <h4 style="margin:4px 0 8px 0;color:#0f172a;">Privilege Escalation</h4>
                <p style="font-size:0.86rem;color:#475569;line-height:1.5;">
                    Unexpected IAM policy attachments (<code>AdministratorAccess</code>), inline policy updates,
                    policy version changes, or role trust modifications.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with s2:
        st.markdown(
            """
            <div class="sentinel-card" style="border-top:2px solid #d97706;">
                <div class="sentinel-card-title">Scenario 2</div>
                <h4 style="margin:4px 0 8px 0;color:#0f172a;">Compromised Credentials</h4>
                <p style="font-size:0.86rem;color:#475569;line-height:1.5;">
                    An existing identity operating from an unfamiliar IP, unusual region, or off-hours timestamp
                    with elevated <code>AccessDenied</code> / login failures and broad enumeration.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with s3:
        st.markdown(
            """
            <div class="sentinel-card" style="border-top:2px solid #2563eb;">
                <div class="sentinel-card-title">Scenario 3</div>
                <h4 style="margin:4px 0 8px 0;color:#0f172a;">Persistence & Defense Evasion</h4>
                <p style="font-size:0.86rem;color:#475569;line-height:1.5;">
                    Backdoor IAM user/access-key creation combined with CloudTrail logging tampering
                    (<code>StopLogging</code>, <code>UpdateTrail</code>, <code>DeleteTrail</code>).
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("#### Detection Methods Compared")
    d1, d2, d3 = st.columns(3)
    for col, key in zip([d1, d2, d3], ["heuristic_rules", "isolation_forest", "random_forest"]):
        info = METHOD_META[key]
        with col:
            st.markdown(
                f"""
                <div class="sentinel-card" style="border-left:3px solid {info['accent']};">
                    <div class="sentinel-card-title" style="color:{info['accent']};">{html.escape(info['tag'])}</div>
                    <h4 style="margin:4px 0 8px 0;color:#0f172a;">{html.escape(METHOD_LABELS_FALLBACK[key])}</h4>
                    <p style="font-size:0.86rem;color:#475569;line-height:1.5;">{html.escape(info['desc'])}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown(
        """
        ---
        ### Synthetic Dataset & Anti-Leakage Design
        - ~8,061 synthetic CloudTrail records across **14 days** and **10 identities** (admins, developers, service roles, and `root`), including challenging legitimate actions (authorized IAM updates, key rotation, remote travel IPs, admin bursts) labeled as benign.
        - Strict chronological splits: **Train (Days 1–8)**, **Validation (Days 9–11)**, **Test (Days 12–14)**.
        - Zero overlapping events, zero scenario instances crossing split boundaries, and training-only behavioral baselines.

        ### Known Limitations
        - **Synthetic data cannot establish generalization to real-world AWS production environments.** Real cloud tenants feature far more services, federated SSO chains, and operational noise.
        - Fixed 15-minute tumbling windows introduce structural latency up to 15 minutes before an alert is raised.
        - All IP addresses use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and no real AWS services or credentials are touched.

        ### Technologies Used
        `Python` · `pandas` · `numpy` · `Pydantic` · `scikit-learn` · `joblib` · `FastAPI` · `Uvicorn` · `Streamlit` · `Plotly` · `pytest`
        """
    )


# ---------------------------------------------------------------------------
# TOP NAVIGATION BAR & MAIN APP ENTRYPOINT
# ---------------------------------------------------------------------------
def render_top_navbar() -> tuple[str, str, bool]:
    """Render a true, fixed, pixel-perfect Flexbox HTML top navigation bar."""
    current_page = st.session_state.get("nav_page", "Overview")
    if current_page not in PAGES:
        current_page = "Overview"

    api_url = st.session_state.get("api_url", DEFAULT_API_URL)
    online, health_info = api_health(api_url)
    active = st.session_state.get("analysis_result")

    nav_links_html = "".join(
        f'<a class="pro-nav-link {"active" if p == current_page else ""}" '
        f'href="?page={PAGE_SLUGS[p]}" target="_self">{html.escape(p)}</a>'
        for p in PAGES
    )

    file_pill_html = ""
    if active:
        fname = html.escape(str(active.get("filename", "uploaded.json")))
        file_pill_html = f'<span class="pro-file-pill">{fname}</span>'

    if online:
        status_html = (
            '<span class="pro-status pro-status-on">'
            '<span class="pro-dot" style="background:#0d9488;"></span>API Online'
            "</span>"
        )
    else:
        status_html = (
            '<span class="pro-status pro-status-off">'
            '<span class="pro-dot" style="background:#e11d48;"></span>API Offline'
            "</span>"
        )

    st.markdown(
        f"""
        <header class="pro-navbar">
            <div class="pro-navbar-inner">
                <div class="pro-nav-brand-wrap">
                    <a class="pro-brand" href="?page=overview" target="_self">
                        <span class="pro-brand-mark">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                                <path d="M9 12l2 2 4-4"/>
                            </svg>
                        </span>
                        <span>CloudTrail Sentinel</span>
                    </a>
                </div>
                <div class="pro-nav-center">
                    <nav class="pro-nav-links">{nav_links_html}</nav>
                </div>
                <div class="pro-nav-right">
                    {file_pill_html}
                    {status_html}
                </div>
            </div>
        </header>
        """,
        unsafe_allow_html=True,
    )

    if not online:
        st.error("FastAPI backend is offline. Update the URL in API Connection Settings below or start `python -m uvicorn api.main:app --port 8000`.")
    elif not health_info.get("models_ready", False):
        st.warning("Trained models are not loaded yet. Run `python -m src.train_models`.")

    return current_page, st.session_state.get("api_url", DEFAULT_API_URL), online


def main() -> None:
    st.set_page_config(
        page_title="CloudTrail Sentinel",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    inject_custom_css()
    init_persisted_state()
    apply_pending_actions()

    page, api_url, online = render_top_navbar()

    if page == "Overview":
        page_overview(api_url)
    elif page == "Analyze Logs":
        page_analyze(api_url)
    elif page == "Security Alerts":
        page_alerts()
    elif page == "Model Comparison":
        page_model_comparison(api_url)
    else:
        page_about()

    st.markdown(
        """
        <div class="app-footer">
            <span><b>CloudTrail Sentinel</b> &middot; AWS IAM Anomaly Detection</span>
            <span>EMSI Project 13 &middot; Fitah Mehdi &amp; Gammal Oussama</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    with st.expander("API Connection Settings", expanded=not online):
        st.text_input("FastAPI Backend URL", key="api_url", on_change=save_persisted_state)


if __name__ == "__main__":
    main()
