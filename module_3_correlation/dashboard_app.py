"""ForensicGap - Module 3 Investigation Workbench (Streamlit).

A polished, light-theme digital-forensics dashboard over the five committed
JSON reports in module_3_correlation/.

This module is strictly read-only. It never writes to the reports, never runs
correlation, and never adds upload forms, a new-case flow, an API, or a database.
Every count, identifier, path, and timestamp shown is read from the committed
reports through dashboard_data.py.
"""

from __future__ import annotations

import html
from typing import Any, Dict, List, Optional

import streamlit as st

from dashboard_data import (
    CASE_CONTROLLED_VM,
    CASE_SYSINTERNALS,
    CASE_LABELS,
    TIMELINE_TABS,
    get_all_report_names,
    get_case_counts,
    get_case_identity,
    get_case_label,
    get_case_network_coverage,
    get_correlation_results,
    get_evidence_results,
    get_evidence_row_by_event_id,
    get_gap_groups,
    get_mitre_techniques,
    get_report_download_payload,
    get_timeline_events,
    get_timeline_run_options,
    get_timeline_source_options,
    get_timeline_sources,
    paginate_events,
)

# ---------------------------------------------------------------------------
# Page configuration
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="ForensicGap - Investigation Workbench",
    layout="wide",
    initial_sidebar_state="expanded",
)

PAGES: List[str] = [
    "Overview",
    "Evidence Comparison",
    "Evidence Gaps",
    "Forensic Timeline",
    "MITRE ATT&CK",
    "Reports",
]

TIMELINE_TAB_LIST: List[str] = list(TIMELINE_TABS)

# ---------------------------------------------------------------------------
# Global styling
# ---------------------------------------------------------------------------

CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

:root {
    --bg: #F7F9FC;
    --surface: #FFFFFF;
    --sidebar: #142D4E;
    --sidebar-text: #F8FAFC;
    --sidebar-muted: #CBD5E1;
    --sidebar-active: #1E293B;
    --accent: #3478E5;
    --accent-2: #6B9BE8;
    --success: #17A589;
    --warning: #E9A23B;
    --danger: #DC6262;
    --text: #26364A;
    --text-strong: #0F172A;
    --muted: #64748B;
    --border: #DCE5F0;
    --shadow: 0 1px 2px rgba(16, 40, 80, 0.05), 0 14px 32px -26px rgba(16, 40, 80, 0.55);
    --radius: 14px;
    --transition: 200ms cubic-bezier(0.2, 0.7, 0.3, 1);
}

html, body, .stApp, [data-testid="stAppViewContainer"], [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto,
        Helvetica, Arial, sans-serif;
}

.stApp {
    background: var(--bg);
    color: var(--text);
}

/* Hide Streamlit chrome while keeping the workspace clean */
#MainMenu, footer { visibility: hidden; }
header[data-testid="stHeader"] { visibility: hidden; height: 0; }
[data-testid="stToolbar"],
[data-testid="stDecoration"],
[data-testid="stStatusWidget"],
[data-testid="stAppDeployButton"] { display: none !important; }

.block-container {
    padding: 1.5rem 2.4rem 3rem 2.4rem;
    max-width: 1560px;
}

[data-testid="stHorizontalBlock"],
[data-testid="stColumn"],
[data-testid="column"] { min-width: 0 !important; }

@media (max-width: 1100px) {
    .block-container { padding: 1rem 1.1rem 2rem 1.1rem; }
}

/* ------------------------------------------------------------------ */
/* Sidebar                                                             */
/* ------------------------------------------------------------------ */

[data-testid="stSidebar"] {
    background: var(--sidebar) !important;
    border-right: 1px solid #0E2138;
    width: 268px !important;
    min-width: 268px !important;
}
[data-testid="stSidebar"] > div:first-child { background: var(--sidebar) !important; }
[data-testid="stSidebarHeader"],
[data-testid="stSidebarCollapseButton"] { display: none !important; }
[data-testid="stSidebarContent"] {
    display: flex;
    flex-direction: column;
    height: 100%;
}
[data-testid="stSidebarUserContent"] {
    display: flex;
    flex-direction: column;
    flex: 1 1 auto;
    min-height: 0;
    padding-top: 0.6rem;
}
[data-testid="stSidebar"] hr {
    border-color: rgba(203, 213, 225, 0.16);
    margin: 0.75rem 0.35rem;
}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] { color: var(--sidebar-muted); }

.sidebar-brand {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 0.4rem 0.5rem 1.15rem 0.5rem;
}
.brand-mark {
    width: 40px;
    height: 40px;
    border-radius: 11px;
    background: linear-gradient(135deg, #3478E5, #6B9BE8);
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 800;
    font-size: 14px;
    letter-spacing: 0.6px;
    color: #FFFFFF;
    box-shadow: 0 8px 18px -10px rgba(52, 120, 229, 0.95);
    flex: 0 0 auto;
}
.brand-title {
    font-size: 18px;
    font-weight: 800;
    color: #F8FAFC;
    letter-spacing: -0.01em;
    line-height: 1.1;
}
.brand-sub {
    font-size: 12.5px;
    color: #CBD5E1;
    margin-top: 2px;
}

.sidebar-section {
    font-size: 10.5px;
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: #8FA6C4;
    font-weight: 700;
    margin: 0.35rem 0.6rem 0.55rem 0.6rem;
}

/* Sidebar navigation buttons */
[data-testid="stSidebar"] [data-testid="stButton"] button {
    justify-content: flex-start !important;
    text-align: left !important;
    width: 100% !important;
    border-radius: 10px !important;
    border: 1px solid transparent !important;
    font-size: 14.5px !important;
    font-weight: 600 !important;
    padding: 10px 14px !important;
    min-height: 42px !important;
    box-shadow: none !important;
    transition: background var(--transition), color var(--transition),
        border-color var(--transition) !important;
}
[data-testid="stSidebar"] [data-testid="stButton"] button p {
    text-align: left !important;
    width: 100% !important;
    margin: 0 !important;
    color: inherit !important;
    font-size: inherit !important;
    font-weight: inherit !important;
}
[data-testid="stSidebar"] [data-testid="stButton"] button[kind="secondary"] {
    background: transparent !important;
    color: #CBD5E1 !important;
}
[data-testid="stSidebar"] [data-testid="stButton"] button[kind="secondary"]:hover {
    background: rgba(255, 255, 255, 0.07) !important;
    color: #F8FAFC !important;
    border-color: rgba(203, 213, 225, 0.16) !important;
}
[data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"] {
    background: rgba(255, 255, 255, 0.10) !important;
    color: #F8FAFC !important;
    border: 1px solid rgba(203, 213, 225, 0.18) !important;
    box-shadow: none !important;
}
[data-testid="stSidebar"] [data-testid="stButton"] button[kind="primary"]:hover {
    background: rgba(255, 255, 255, 0.14) !important;
    color: #FFFFFF !important;
    border-color: rgba(203, 213, 225, 0.26) !important;
}
[data-testid="stSidebar"] [data-testid="stButton"] button:focus,
[data-testid="stSidebar"] [data-testid="stButton"] button:focus-visible {
    outline: none !important;
    box-shadow: 0 0 0 2px rgba(107, 155, 232, 0.4) !important;
}

/* ------------------------------------------------------------------ */
/* Workbench bar + case switch                                         */
/* ------------------------------------------------------------------ */

.st-key-workbench_bar {
    background: linear-gradient(112deg, #F2F7FF 0%, #FFFFFF 62%);
    border: 1px solid var(--border);
    border-left: 5px solid var(--accent);
    border-radius: 18px;
    padding: 18px 22px;
    box-shadow: 0 10px 26px -24px rgba(20, 45, 78, 0.7), var(--shadow);
    margin: 0 0 22px 0;
    min-width: 0;
}
.wb-eyebrow {
    font-size: 10.5px;
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 700;
}
.wb-title {
    font-size: 22px;
    font-weight: 800;
    color: var(--text-strong);
    margin-top: 3px;
    letter-spacing: -0.01em;
    line-height: 1.2;
}
.wb-meta {
    margin-top: 8px;
    font-size: 13px;
    color: var(--muted);
    display: flex;
    flex-wrap: wrap;
    gap: 8px 10px;
    align-items: center;
    line-height: 1.5;
}
.wb-meta .chip {
    max-width: 100%;
    padding: 4px 10px;
    background: #E9F1FD;
    border-color: #CFE0FA;
    color: #2459A8 !important;
    font-weight: 700;
}
.wb-right-label {
    font-size: 10.5px;
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 700;
    margin: 0 0 8px 2px;
}

.st-key-case_switch {
    padding: 5px;
    background: rgba(247, 249, 252, 0.92);
    border: 1px solid var(--border);
    border-radius: 12px;
}
.st-key-case_switch [data-testid="stHorizontalBlock"] { gap: 12px !important; }
.st-key-case_switch [data-testid="stButton"] button {
    border-radius: 10px !important;
    font-size: 14px !important;
    font-weight: 700 !important;
    padding: 11px 14px !important;
    min-height: 46px !important;
    line-height: 1.35 !important;
    white-space: normal !important;
    overflow-wrap: normal !important;
    transition: background var(--transition), color var(--transition),
        border-color var(--transition) !important;
}
.st-key-case_switch [data-testid="stButton"] button p {
    color: inherit !important;
    font-weight: inherit !important;
    font-size: inherit !important;
    line-height: inherit !important;
    white-space: normal !important;
    overflow-wrap: normal !important;
    word-break: normal !important;
}
.st-key-case_switch [data-testid="stButton"] button[kind="secondary"] {
    background: #FFFFFF !important;
    color: #26364A !important;
    border: 1px solid #C8D5E5 !important;
    box-shadow: 0 2px 5px rgba(20, 45, 78, 0.04) !important;
}
.st-key-case_switch [data-testid="stButton"] button[kind="secondary"]:hover {
    background: #F5F9FF !important;
    border-color: var(--accent-2) !important;
    color: #0F172A !important;
}
.st-key-case_switch [data-testid="stButton"] button[kind="primary"] {
    background: #142D4E !important;
    color: #FFFFFF !important;
    border: 1px solid #142D4E !important;
    box-shadow: 0 5px 12px -7px rgba(20, 45, 78, 0.85) !important;
}
.st-key-case_switch [data-testid="stButton"] button[kind="primary"]:hover {
    background: #1B3D67 !important;
    border-color: #1B3D67 !important;
}

/* ------------------------------------------------------------------ */
/* Page header + sections                                             */
/* ------------------------------------------------------------------ */

.page-head { margin: 2px 0 20px 0; }
.page-eyebrow {
    font-size: 10.5px;
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: var(--accent);
    font-weight: 700;
    margin-bottom: 6px;
}
.page-title {
    font-size: 29px;
    font-weight: 800;
    color: var(--text-strong);
    margin: 0;
    letter-spacing: -0.02em;
    line-height: 1.15;
}
.page-sub {
    margin-top: 9px;
    font-size: 14px;
    color: var(--muted);
    display: flex;
    flex-wrap: wrap;
    gap: 8px 10px;
    align-items: center;
    line-height: 1.5;
}
.dot-sep { color: #9AA9BC; padding: 0 2px; }

.section-head { margin: 26px 0 12px 0; }
.section-title {
    font-size: 20px;
    font-weight: 700;
    color: var(--text-strong);
    letter-spacing: -0.01em;
    line-height: 1.25;
}
.section-sub { font-size: 14px; color: var(--muted); margin-top: 4px; }

/* ------------------------------------------------------------------ */
/* Cards, chips, badges                                               */
/* ------------------------------------------------------------------ */

.card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 18px 20px;
    box-shadow: var(--shadow);
    min-width: 0;
}
.card-title {
    font-size: 16px;
    font-weight: 700;
    color: var(--text-strong);
    line-height: 1.3;
}
.card-sub { font-size: 14px; color: var(--muted); margin-top: 3px; line-height: 1.5; }

.st-key-evidence_table_card,
.st-key-timeline_filters,
.st-key-download_card,
.st-key-mitre_summary {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px 18px;
    box-shadow: var(--shadow);
    min-width: 0;
}

.kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px 18px 15px 18px;
    box-shadow: var(--shadow);
    min-height: 150px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    transition: transform var(--transition), box-shadow var(--transition),
        border-color var(--transition);
}
.kpi-card:hover {
    transform: translateY(-2px);
    border-color: #C9D8EC;
    box-shadow: 0 16px 34px -26px rgba(16, 40, 80, 0.7);
}
.kpi-total { border-top: 3px solid var(--accent); }
.kpi-partial { border-top: 3px solid var(--warning); }
.kpi-unverified { border-top: 3px solid var(--danger); }
.kpi-not-evaluated { border-top: 3px solid #94A3B8; }
.kpi-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 8px;
}
.kpi-title {
    font-size: 11px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 700;
    line-height: 1.35;
}
.kpi-value {
    font-size: 34px;
    font-weight: 800;
    color: var(--text-strong);
    line-height: 1;
    margin-top: 12px;
    letter-spacing: -0.02em;
}
.kpi-sub {
    margin-top: auto;
    padding-top: 12px;
    font-size: 14px;
    color: var(--muted);
    line-height: 1.45;
}

.stat-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-top: 3px solid var(--accent);
    border-radius: 12px;
    padding: 14px 16px;
    box-shadow: var(--shadow);
    min-height: 92px;
    min-width: 0;
}
.stat-label {
    font-size: 10.5px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 700;
}
.stat-value {
    font-size: 27px;
    font-weight: 800;
    color: var(--text-strong);
    line-height: 1.1;
    margin-top: 8px;
    letter-spacing: -0.02em;
}

.badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    line-height: 1.4;
    white-space: nowrap;
    border: 1px solid transparent;
}
.badge-amber { background: #FCF1DC !important; color: #98641A !important; border-color: #F1D6A4 !important; }
.badge-red { background: #FBE9E9 !important; color: #B03F3F !important; border-color: #F3CBCB !important; }
.badge-slate { background: #EEF2F7 !important; color: #5B6B82 !important; border-color: #DCE5F0 !important; }
.badge-blue { background: #E9F1FD !important; color: #2459A8 !important; border-color: #CFE0FA !important; }
.badge-teal { background: #E4F6F2 !important; color: #0F7D6A !important; border-color: #C3EBE3 !important; }

.chip {
    display: inline-flex;
    align-items: center;
    font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12.5px;
    line-height: 1.45;
    color: #33507A !important;
    background: #F1F5FB;
    border: 1px solid #DCE5F0;
    border-radius: 7px;
    padding: 3px 9px;
    max-width: 100%;
    word-break: break-word;
    vertical-align: middle;
}
.chip-plain { font-family: inherit; font-weight: 600; font-size: 13px; }
.chip-accent { background: #E9F1FD; border-color: #CFE0FA; color: #2459A8 !important; }
.chip-warn { background: #FCF1DC; border-color: #F1D6A4; color: #8A5A12 !important; }
.chip-hash { word-break: break-all; font-size: 12px; }
.chip-cloud {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    max-height: 190px;
    overflow: auto;
    padding: 4px 2px 2px 0;
}

.mono-break {
    font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12.5px;
    color: #33507A;
    word-break: break-all;
}

/* ------------------------------------------------------------------ */
/* Overview                                                           */
/* ------------------------------------------------------------------ */

.stack-wrap { margin-top: 14px; }
.stack-legend {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    margin-bottom: 10px;
    font-size: 13px;
    color: var(--muted);
}
.legend-item { display: inline-flex; align-items: center; gap: 6px; }
.legend-item strong { color: var(--text-strong); font-weight: 700; }
.legend-dot { width: 9px; height: 9px; border-radius: 3px; display: inline-block; }
.legend-pct { color: #8A99AD; }
.stack-bar {
    display: flex;
    height: 34px;
    border-radius: 10px;
    overflow: hidden;
    border: 1px solid var(--border);
    background: #EEF2F7;
}
.stack-seg {
    display: flex;
    align-items: center;
    justify-content: center;
    color: #FFFFFF;
    font-weight: 700;
    font-size: 13px;
    min-width: 0;
    overflow: hidden;
}

.lim-panel {
    margin-top: 16px;
    background: #FDF6E8;
    border: 1px solid #F2D9A8;
    border-radius: 12px;
    padding: 15px 18px 14px 18px;
}
.lim-title {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 11px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    font-weight: 800;
    color: #8A5A12;
    margin-bottom: 9px;
}
.lim-dot {
    width: 18px;
    height: 18px;
    border-radius: 50%;
    background: #E9A23B;
    color: #FFFFFF;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 12px;
    font-weight: 800;
    flex: 0 0 auto;
}
.lim-panel ul { margin: 0; padding-left: 18px; }
.lim-panel li {
    font-size: 14px;
    line-height: 1.65;
    color: #7A5310;
    margin-bottom: 7px;
}
.lim-panel li:last-child { margin-bottom: 0; }

/* ------------------------------------------------------------------ */
/* Tables                                                             */
/* ------------------------------------------------------------------ */

.table-scroll {
    max-height: 560px;
    max-width: 100%;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-top: 10px;
}
.table-plain {
    max-width: 100%;
    overflow-x: auto;
    overflow-y: visible;
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-top: 10px;
}
/* Keep dense evidence/timeline columns readable; the wrapper scrolls on narrow layouts. */
.table-scroll table.fg-table { min-width: 1120px; }
table.fg-table {
    width: 100%;
    table-layout: fixed;
    border-collapse: separate;
    border-spacing: 0;
    font-size: 14px;
    color: var(--text);
}
.fg-table thead th {
    position: sticky;
    top: 0;
    z-index: 2;
    background: #F3F6FB;
    color: #5B6B82;
    font-size: 11.5px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    font-weight: 700;
    text-align: left;
    padding: 11px 13px;
    border-bottom: 1px solid var(--border);
    white-space: normal;
    overflow-wrap: anywhere;
    vertical-align: bottom;
    line-height: 1.35;
}
.fg-table td {
    padding: 11px 13px;
    border-bottom: 1px solid #EAF0F7;
    vertical-align: top;
    line-height: 1.5;
    overflow-wrap: anywhere;
}
.fg-table tbody tr:nth-child(even) { background: #FBFCFE; }
.fg-table tbody tr:hover { background: #F2F7FE; }
.fg-table tbody tr:last-child td { border-bottom: none; }
.fg-table td.wrap { white-space: normal; word-break: break-word; }
.fg-table td.num {
    font-variant-numeric: tabular-nums;
    font-weight: 600;
    color: var(--text-strong);
    white-space: nowrap;
}
.fg-table td.strong { font-weight: 800; }
.fg-table tr.total-row td { background: #F3F6FB; font-weight: 800; color: var(--text-strong); }

.result-line {
    margin: 14px 2px 6px 2px;
    font-size: 14px;
    color: var(--muted);
}
.result-line strong { color: var(--text-strong); }

/* ------------------------------------------------------------------ */
/* Detail panels                                                      */
/* ------------------------------------------------------------------ */

.detail-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px 18px;
    box-shadow: var(--shadow);
    height: 100%;
    min-width: 0;
}
.detail-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
    padding-bottom: 10px;
    border-bottom: 1px solid #EAF0F7;
}
.detail-title { font-size: 15.5px; font-weight: 700; color: var(--text-strong); }
.field {
    display: grid;
    grid-template-columns: 118px 1fr;
    gap: 10px;
    padding: 7px 0;
    border-bottom: 1px dashed #EAF0F7;
    font-size: 14px;
}
.field:last-child { border-bottom: none; }
.field .label { color: var(--muted); font-weight: 600; }
.field .value { color: var(--text); word-break: break-word; }
.ep-item {
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px 12px;
    margin-bottom: 9px;
    background: #FBFCFE;
}
.ep-top {
    display: flex;
    gap: 7px;
    flex-wrap: wrap;
    align-items: center;
    margin-bottom: 7px;
}
.empty-state {
    padding: 26px 18px;
    text-align: center;
    color: var(--muted);
    background: #FAFBFD;
    border: 1px dashed var(--border);
    border-radius: 12px;
}
.empty-state .es-title {
    font-size: 15px;
    font-weight: 700;
    color: var(--text-strong);
    margin-bottom: 6px;
}
.empty-state .es-sub { font-size: 14px; line-height: 1.6; }

/* ------------------------------------------------------------------ */
/* Gaps chart                                                         */
/* ------------------------------------------------------------------ */

.gap-bars { margin-top: 14px; }
.gbar-row {
    display: grid;
    grid-template-columns: 260px 1fr 54px;
    gap: 14px;
    align-items: center;
    margin-bottom: 13px;
}
.gbar-label { min-width: 0; }
.gbar-track {
    display: flex;
    height: 20px;
    border-radius: 7px;
    overflow: hidden;
    background: #EEF2F7;
    border: 1px solid var(--border);
}
.gbar-seg { min-width: 0; height: 100%; }
.gbar-total {
    text-align: right;
    font-weight: 800;
    color: var(--text-strong);
    font-size: 14px;
    font-variant-numeric: tabular-nums;
}
@media (max-width: 900px) {
    .gbar-row { grid-template-columns: 1fr 54px; }
    .gbar-label { grid-column: 1 / -1; }
}

/* ------------------------------------------------------------------ */
/* Tabs & filters                                                     */
/* ------------------------------------------------------------------ */

.stTabs [data-baseweb="tab-list"] {
    gap: 6px;
    border-bottom: 1px solid var(--border);
}
.stTabs [data-baseweb="tab"] {
    height: auto;
    padding: 10px 17px;
    border-radius: 9px 9px 0 0;
    font-size: 14px;
    font-weight: 600;
    color: #475569 !important;
    opacity: 1 !important;
    transition: background var(--transition), color var(--transition);
}
.stTabs [data-baseweb="tab"] p { color: inherit !important; opacity: 1 !important; }
.stTabs [data-baseweb="tab"]:hover { color: #2459A8 !important; background: #EFF5FE; }
.stTabs [data-baseweb="tab"][aria-selected="true"] {
    color: #1E5FBF !important;
    background: #E9F1FD !important;
}
.stTabs [data-baseweb="tab-panel"] { padding-top: 14px; }

.filter-note { padding: 2px 2px 0 4px; }
.filter-note .fn-title {
    font-size: 10.5px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    font-weight: 700;
    color: var(--muted);
}
.filter-note .fn-text { font-size: 14px; color: var(--text); margin-top: 4px; line-height: 1.5; }

.page-info {
    display: flex;
    align-items: center;
    min-height: 46px;
    font-size: 14px;
    color: #475569;
    padding: 0 4px;
}
.page-info strong { color: var(--text-strong); }

.assumed-banner {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    margin: 14px 0 6px 0;
    padding: 12px 15px;
    background: #FDF6E8;
    border: 1px solid #F2D9A8;
    border-radius: 11px;
    font-size: 14px;
    color: #7A5310;
    line-height: 1.55;
}
.assumed-banner strong { color: #6B4A0E; }

.mitre-note {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 12px 15px;
    background: #EFF5FE;
    border: 1px solid #CFE0FA;
    border-radius: 11px;
    font-size: 14px;
    color: #2A4E86;
    line-height: 1.55;
    margin-bottom: 14px;
}

/* ------------------------------------------------------------------ */
/* Reports                                                            */
/* ------------------------------------------------------------------ */

.report-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 18px 20px;
    box-shadow: var(--shadow);
    height: 100%;
    min-width: 0;
}
.rc-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
}
.rc-label { font-size: 15px; font-weight: 700; color: var(--text-strong); }
.rc-id { margin-top: 6px; }
.rc-total { text-align: right; }
.rc-total-num {
    font-size: 32px;
    font-weight: 800;
    color: var(--text-strong);
    line-height: 1;
    letter-spacing: -0.02em;
}
.rc-total-cap {
    font-size: 10px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 700;
    margin-top: 4px;
}
.rc-breakdown { margin-top: 14px; }
.rc-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 6px 0;
    border-bottom: 1px dashed #EAF0F7;
    font-size: 14px;
}
.rc-row:last-child { border-bottom: none; }
.rc-row .rl { display: inline-flex; align-items: center; gap: 7px; color: var(--muted); }
.rc-row .rv { font-weight: 700; color: var(--text-strong); font-variant-numeric: tabular-nums; }
.rc-divider { height: 1px; background: var(--border); margin: 12px 0; }
.rc-meta { display: grid; grid-template-columns: 1fr 1fr; gap: 10px 16px; }
.rc-meta .m-label {
    font-size: 10px;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 700;
    margin-bottom: 3px;
}
.rc-meta .m-value { font-size: 14px; color: var(--text); word-break: break-word; }

.dl-item { padding: 4px 2px 10px 2px; }
.dl-title { margin-bottom: 4px; }
.dl-desc { font-size: 14px; color: var(--muted); line-height: 1.45; min-height: 34px; }
.dl-size { font-size: 11px; color: #8A99AD; margin: 4px 0 7px 0; }

/* ------------------------------------------------------------------ */
/* Widgets                                                            */
/* ------------------------------------------------------------------ */

[data-testid="stWidgetLabel"] p,
.stSelectbox label,
.stTextInput label {
    font-size: 10.5px !important;
    font-weight: 700 !important;
    letter-spacing: 0.1em !important;
    text-transform: uppercase !important;
    color: var(--muted) !important;
}
[data-baseweb="select"] > div,
.stTextInput input {
    border: 1px solid #DCE5F0 !important;
    border-radius: 9px !important;
    background-color: #FFFFFF !important;
    color: #26364A !important;
    font-size: 14px !important;
    box-shadow: none !important;
}
[data-baseweb="select"] > div > div { background: transparent !important; color: #26364A !important; }
[data-baseweb="select"] input { color: #26364A !important; }
[data-baseweb="popover"], [role="listbox"] {
    background: #FFFFFF !important;
    color: #26364A !important;
    border-color: #DCE5F0 !important;
}
[role="option"] { background: #FFFFFF !important; color: #26364A !important; }
[role="option"]:hover { background: #EFF5FE !important; color: #142D4E !important; }
[data-baseweb="select"] > div:hover { border-color: var(--accent-2) !important; }
.stTextInput input:focus {
    border-color: var(--accent) !important;
    box-shadow: 0 0 0 3px rgba(52, 120, 229, 0.12) !important;
}

/* Main-area action buttons (timeline pagination) */
.stButton > button[kind="secondary"] {
    background: #FFFFFF !important;
    color: var(--text) !important;
    border: 1px solid var(--border) !important;
    border-radius: 9px !important;
    font-size: 13px !important;
    font-weight: 600 !important;
    transition: background var(--transition), border-color var(--transition),
        color var(--transition) !important;
}
.stButton > button[kind="secondary"]:hover {
    background: #F5F9FF !important;
    border-color: var(--accent-2) !important;
    color: var(--text-strong) !important;
}

.stDownloadButton > button {
    width: 100% !important;
    justify-content: flex-start !important;
    background: #142D4E !important;
    color: #FFFFFF !important;
    border: 1px solid #142D4E !important;
    border-radius: 9px !important;
    font-size: 13.5px !important;
    font-weight: 600 !important;
    padding: 9px 12px !important;
    transition: background var(--transition), border-color var(--transition),
        color var(--transition), transform var(--transition) !important;
}
.stDownloadButton > button p { color: inherit !important; }
.stDownloadButton > button:hover {
    background: #1B3D67 !important;
    border-color: #3478E5 !important;
    color: #FFFFFF !important;
    transform: translateY(-1px);
}

/* Respect reduced-motion preferences */
@media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
        transition-duration: 0.01ms !important;
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        scroll-behavior: auto !important;
    }
    .kpi-card:hover,
    .stDownloadButton > button:hover,
    [data-testid="stSidebar"] [data-testid="stButton"] button:hover {
        transform: none !important;
    }
}
"""

st.markdown(f"<style>{CSS}</style>", unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Small HTML helpers
# ---------------------------------------------------------------------------


def esc(value: Any) -> str:
    """Escape a value for safe insertion into HTML, avoiding raw markdown."""
    if value is None:
        return "&mdash;"
    text = str(value)
    if text == "":
        return "&mdash;"
    text = html.escape(text, quote=True)
    return text.replace("`", "&#96;").replace("$", "&#36;")


def chip(value: Any, extra: str = "") -> str:
    """Render an identifier, path, hash, or timestamp as an HTML chip."""
    classes = ("chip " + extra).strip()
    return f'<span class="{classes}">{esc(value)}</span>'


def badge(text: Any, css_class: str = "badge-slate") -> str:
    return f'<span class="badge {css_class}">{esc(text)}</span>'


def status_badge(status: Any) -> str:
    text = str(status or "Unknown")
    css_class = {
        "Partially verified": "badge-amber",
        "Unverified": "badge-red",
        "Not evaluated": "badge-slate",
    }.get(text, "badge-slate")
    return badge(text, css_class)


def percent(count: int, total: int) -> str:
    if not total:
        return "0.0%"
    return f"{(100.0 * count / total):.1f}%"


def field_text(label: str, value: Any, value_class: str = "value") -> str:
    return (
        f'<div class="field"><div class="label">{esc(label)}</div>'
        f'<div class="{value_class}">{esc(value)}</div></div>'
    )


def field_html(label: str, value_html: str) -> str:
    return (
        f'<div class="field"><div class="label">{esc(label)}</div>'
        f'<div class="value">{value_html}</div></div>'
    )


def html_table(
    headers: List[str],
    rows: List[str],
    widths: Optional[List[str]] = None,
    scroll: bool = True,
) -> str:
    cols = ""
    if widths:
        cols = "<colgroup>" + "".join(
            f'<col style="width:{width}">' for width in widths
        ) + "</colgroup>"
    head = "".join(f"<th>{esc(header)}</th>" for header in headers)
    wrapper = "table-scroll" if scroll else "table-plain"
    return (
        f'<div class="{wrapper}"><table class="fg-table">{cols}'
        f"<thead><tr>{head}</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def empty_state(title: str, subtitle: str) -> str:
    return (
        '<div class="empty-state">'
        f'<div class="es-title">{esc(title)}</div>'
        f'<div class="es-sub">{esc(subtitle)}</div>'
        "</div>"
    )


def kpi_card(
    title: str,
    value: Any,
    sub: str,
    badge_text: str,
    badge_class: str,
    accent_class: str,
) -> str:
    return (
        f'<div class="kpi-card {accent_class}">'
        f'<div class="kpi-head"><span class="kpi-title">{esc(title)}</span>'
        f'{badge(badge_text, badge_class)}</div>'
        f'<div class="kpi-value">{esc(value)}</div>'
        f'<div class="kpi-sub">{esc(sub)}</div>'
        "</div>"
    )


def stat_card(label: str, value: Any, color: str = "#3478E5") -> str:
    return (
        f'<div class="stat-card" style="border-top-color:{color};">'
        f'<div class="stat-label">{esc(label)}</div>'
        f'<div class="stat-value">{esc(value)}</div>'
        "</div>"
    )


def page_header(title: str, extra_meta: str = "") -> None:
    meta = f'{chip(case_label, "chip-plain")} {chip(case_id)}'
    if extra_meta:
        meta += f'<span class="dot-sep">&middot;</span>{extra_meta}'
    st.markdown(
        '<div class="page-head">'
        '<div class="page-eyebrow">ForensicGap / Investigation workbench</div>'
        f'<div class="page-title">{esc(title)}</div>'
        f'<div class="page-sub">{meta}</div>'
        "</div>",
        unsafe_allow_html=True,
    )


def section_header(title: str, subtitle: str = "") -> None:
    sub = f'<div class="section-sub">{esc(subtitle)}</div>' if subtitle else ""
    st.markdown(
        f'<div class="section-head"><div class="section-title">{esc(title)}</div>{sub}</div>',
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Session state, navigation and case selection
# ---------------------------------------------------------------------------

if "page" not in st.session_state:
    st.session_state.page = "Overview"
if "case_id" not in st.session_state:
    st.session_state.case_id = CASE_CONTROLLED_VM


def navigate(page: str) -> None:
    st.session_state.page = page


def select_case(case_id: str) -> None:
    st.session_state.case_id = case_id


case_id: str = st.session_state.case_id
case_label: str = get_case_label(case_id)
counts: Dict[str, int] = get_case_counts(case_id)
identity: Dict[str, Any] = get_case_identity(case_id)
network_coverage: Optional[Dict[str, Any]] = get_case_network_coverage(case_id)
evidence_rows: List[Dict[str, Any]] = get_evidence_results(case_id)
gap_groups: List[Dict[str, Any]] = get_gap_groups(case_id)
mitre_techniques: List[Dict[str, Any]] = get_mitre_techniques(case_id)

partial_count = int(counts.get("Partially verified", 0))
unverified_count = int(counts.get("Unverified", 0))
not_evaluated_count = int(counts.get("Not evaluated", 0))
total_observations = partial_count + unverified_count + not_evaluated_count

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

st.sidebar.markdown(
    """
    <div class="sidebar-brand">
        <div class="brand-mark">FG</div>
        <div>
            <div class="brand-title">ForensicGap</div>
            <div class="brand-sub">Investigation Workbench</div>
        </div>
    </div>
    <div class="sidebar-section">Workspace</div>
    """,
    unsafe_allow_html=True,
)

for index, page_name in enumerate(PAGES):
    st.sidebar.button(
        page_name,
        key=f"nav_page_{index}",
        on_click=navigate,
        args=(page_name,),
        use_container_width=True,
        type="primary" if st.session_state.page == page_name else "secondary",
    )

# ---------------------------------------------------------------------------
# Workbench bar + case selector
# ---------------------------------------------------------------------------

with st.container(key="workbench_bar"):
    left_col, right_col = st.columns([4.5, 5.5], gap="large", vertical_alignment="center")
    with left_col:
        st.markdown(
            f"""
            <div class="wb-eyebrow">Case workbench</div>
            <div class="wb-title">{esc(case_label)}</div>
            <div class="wb-meta">{chip(case_id)}<span class="dot-sep">&middot;</span>{total_observations} observations tracked</div>
            """,
            unsafe_allow_html=True,
        )
    with right_col:
        st.markdown('<div class="wb-right-label">Active case</div>', unsafe_allow_html=True)
        with st.container(key="case_switch"):
            case_col_1, case_col_2 = st.columns(2, gap="small")
            with case_col_1:
                st.button(
                    CASE_LABELS[CASE_CONTROLLED_VM],
                    key="case_btn_controlled",
                    on_click=select_case,
                    args=(CASE_CONTROLLED_VM,),
                    use_container_width=True,
                    type="primary" if case_id == CASE_CONTROLLED_VM else "secondary",
                )
            with case_col_2:
                st.button(
                    CASE_LABELS[CASE_SYSINTERNALS],
                    key="case_btn_sysinternals",
                    on_click=select_case,
                    args=(CASE_SYSINTERNALS,),
                    use_container_width=True,
                    type="primary" if case_id == CASE_SYSINTERNALS else "secondary",
                )

# ---------------------------------------------------------------------------
# Page: Overview
# ---------------------------------------------------------------------------


def render_overview() -> None:
    page_header("Overview")

    cards = [
        (
            "Total observations",
            total_observations,
            "Sandbox observations across files, registry, processes, and network.",
            "100%",
            "badge-blue",
            "kpi-total",
        ),
        (
            "Partially verified",
            partial_count,
            "Endpoint records support artifact presence, not full attribution.",
            percent(partial_count, total_observations) + " partial",
            "badge-amber",
            "kpi-partial",
        ),
        (
            "Unverified",
            unverified_count,
            "No matching endpoint candidate was found for these observations.",
            percent(unverified_count, total_observations) + " unverified",
            "badge-red",
            "kpi-unverified",
        ),
        (
            "Not evaluated",
            not_evaluated_count,
            "No matching correlation rule has been implemented for these rows.",
            percent(not_evaluated_count, total_observations) + " not evaluated",
            "badge-slate",
            "kpi-not-evaluated",
        ),
    ]

    columns = st.columns(4, gap="small")
    for column, card in zip(columns, cards):
        with column:
            st.markdown(kpi_card(*card), unsafe_allow_html=True)

    segments = [
        ("Partially verified", partial_count, "#E9A23B"),
        ("Unverified", unverified_count, "#DC6262"),
        ("Not evaluated", not_evaluated_count, "#94A3B8"),
    ]
    bar_segments = ""
    for label, count, color in segments:
        if count <= 0:
            continue
        share = (100.0 * count / total_observations) if total_observations else 0.0
        inner = str(count) if share >= 7.0 else ""
        bar_segments += (
            f'<div class="stack-seg" style="flex:{count} 1 0;background:{color};" '
            f'title="{esc(label)}: {count} ({share:.1f}%)">{inner}</div>'
        )
    legend = "".join(
        f'<span class="legend-item"><span class="legend-dot" style="background:{color}"></span>'
        f"{esc(label)} <strong>{count}</strong> "
        f'<span class="legend-pct">{percent(count, total_observations)}</span></span>'
        for label, count, color in segments
    )

    limitations = build_limitations_html()
    st.markdown(
        '<div class="card">'
        '<div class="card-title">Correlation Breakdown &amp; Limitations</div>'
        '<div class="card-sub">Verdict distribution across the committed correlation report.</div>'
        f'<div class="stack-wrap"><div class="stack-legend">{legend}</div>'
        f'<div class="stack-bar">{bar_segments}</div></div>'
        f"{limitations}"
        "</div>",
        unsafe_allow_html=True,
    )

    st.markdown(build_category_card_html(), unsafe_allow_html=True)


def build_limitations_html() -> str:
    items: List[str] = []

    identity_status = identity.get("status")
    verification_basis = identity.get("verification_basis")
    recorded_hash = identity.get("recorded_sha256")
    reference_hash = identity.get("reference_sha256")

    if identity_status or verification_basis:
        items.append(
            "Sample identity "
            + chip(identity_status, "chip-accent")
            + " with verification basis "
            + chip(verification_basis)
            + "."
        )

    if recorded_hash and reference_hash and recorded_hash == reference_hash:
        if str(identity_status or "").startswith("approved"):
            items.append(
                "Recorded SHA-256 matches the approved reference hash: "
                + chip(recorded_hash, "chip-hash")
                + "."
            )
        else:
            items.append(
                "Recorded SHA-256 equals the reference value: "
                + chip(recorded_hash, "chip-hash")
                + ". The reference identity itself remains unverified."
            )
    else:
        if recorded_hash:
            items.append(
                "Recorded SHA-256: " + chip(recorded_hash, "chip-hash") + "."
            )
        if reference_hash:
            items.append(
                "Reference SHA-256: " + chip(reference_hash, "chip-hash") + "."
            )

    identity_evidence = identity.get("identity_evidence")
    if isinstance(identity_evidence, dict):
        if identity_evidence.get("sha1_matches_reference"):
            items.append(
                "Amcache SHA-1 matches the reference: "
                + chip(identity_evidence.get("amcache_sha1"), "chip-hash")
                + "."
            )
        limitation_text = identity_evidence.get("limitation")
        if limitation_text:
            items.append(esc(limitation_text))

    time_basis = identity.get("time_basis")
    if not time_basis and isinstance(network_coverage, dict):
        time_basis = network_coverage.get("time_basis")

    if time_basis == "source-utc-assumed":
        items.append(
            "Endpoint timestamps are labelled "
            + chip("Assumed UTC", "chip-warn")
            + " ("
            + chip(time_basis)
            + "). The collection timezone must be confirmed before a timeline is published."
        )
    elif time_basis:
        items.append("Timeline time basis: " + chip(time_basis) + ".")

    if isinstance(network_coverage, dict) and network_coverage.get("reason"):
        items.append("Network coverage: " + esc(network_coverage.get("reason")))

    items.append(
        "Collection gaps for Procmon, MFT/USN, Prefetch/Amcache, browser, memory, and "
        "persistence telemetry are reported as gaps, not as evidence of absence."
    )

    bullets = "".join(f"<li>{item}</li>" for item in items)
    return (
        '<div class="lim-panel">'
        '<div class="lim-title"><span class="lim-dot">!</span>'
        "Evidence Limitations &amp; Collection Gaps</div>"
        f"<ul>{bullets}</ul></div>"
    )


def build_category_card_html() -> str:
    order = [
        "filesystem",
        "registry",
        "process",
        "behavioral_indicator",
        "network",
        "memory",
        "system",
        "ai_simulation",
        "other",
    ]
    category_counts: Dict[str, Dict[str, int]] = {}
    for row in evidence_rows:
        category = str(row.get("category") or "unknown")
        status = str(row.get("status") or "")
        bucket = category_counts.setdefault(
            category,
            {"Partially verified": 0, "Unverified": 0, "Not evaluated": 0},
        )
        if status in bucket:
            bucket[status] += 1

    categories = sorted(
        category_counts,
        key=lambda name: (order.index(name) if name in order else 99, name),
    )

    table_rows: List[str] = []
    for category in categories:
        bucket = category_counts[category]
        total = sum(bucket.values())
        table_rows.append(
            "<tr>"
            f"<td>{esc(category)}</td>"
            f'<td class="num">{bucket["Partially verified"]}</td>'
            f'<td class="num">{bucket["Unverified"]}</td>'
            f'<td class="num">{bucket["Not evaluated"]}</td>'
            f'<td class="num strong">{total}</td>'
            "</tr>"
        )
    table_rows.append(
        '<tr class="total-row">'
        "<td>Total</td>"
        f'<td class="num">{partial_count}</td>'
        f'<td class="num">{unverified_count}</td>'
        f'<td class="num">{not_evaluated_count}</td>'
        f'<td class="num">{total_observations}</td>'
        "</tr>"
    )

    table = html_table(
        ["Category", "Partially verified", "Unverified", "Not evaluated", "Total"],
        table_rows,
        widths=["24%", "22%", "16%", "24%", "14%"],
        scroll=False,
    )
    return (
        '<div class="card">'
        '<div class="card-title">Verification by Category</div>'
        '<div class="card-sub">Status counts derived from the same committed observations.</div>'
        f"{table}"
        "</div>"
    )


# ---------------------------------------------------------------------------
# Page: Evidence Comparison
# ---------------------------------------------------------------------------


def render_evidence_comparison() -> None:
    page_header("Evidence Comparison")

    st.markdown(
        f'<div class="result-line">Showing all <strong>{len(evidence_rows)}</strong> '
        "committed observations "
        f"for {chip(case_label, 'chip-plain')}</div>",
        unsafe_allow_html=True,
    )

    if not evidence_rows:
        st.markdown(
            empty_state(
                "No observations are available",
                "The committed correlation report contains no observation rows for this case.",
            ),
            unsafe_allow_html=True,
        )
        return

    table_rows: List[str] = []
    for row in evidence_rows:
        sandbox = row.get("sandbox") or {}
        confidence = row.get("confidence_score")
        table_rows.append(
            "<tr>"
            f"<td>{chip(sandbox.get('event_id'))}</td>"
            f"<td>{esc(row.get('category'))}</td>"
            f'<td class="wrap">{esc(sandbox.get("action"))}</td>'
            f"<td>{status_badge(row.get('status'))}</td>"
            f'<td class="num">{esc(confidence)}</td>'
            f'<td class="wrap mono-break">{esc(sandbox.get("target"))}</td>'
            "</tr>"
        )

    with st.container(key="evidence_table_card"):
        st.markdown(
            '<div class="card-title">Observations</div>'
            '<div class="card-sub">Committed correlation rows. Scroll the table horizontally and vertically to browse.</div>',
            unsafe_allow_html=True,
        )
        st.markdown(
            html_table(
                ["Event ID", "Category", "Action", "Verdict", "Confidence", "Target"],
                table_rows,
                widths=["13%", "12%", "17%", "14%", "11%", "33%"],
            ),
            unsafe_allow_html=True,
        )

    section_header(
        "Observation details",
        "Sandbox evidence is shown alongside endpoint evidence for the selected observation.",
    )

    event_ids = [
        str((row.get("sandbox") or {}).get("event_id"))
        for row in evidence_rows
        if (row.get("sandbox") or {}).get("event_id")
    ]
    selected_event_id = st.selectbox(
        "Inspect observation",
        options=event_ids,
        index=0,
        key=f"ev_inspect_{case_id}",
    )
    selected_row = get_evidence_row_by_event_id(case_id, selected_event_id)

    if not selected_row:
        st.markdown(
            empty_state(
                "Observation not available",
                "The selected event ID could not be resolved in the committed correlation report.",
            ),
            unsafe_allow_html=True,
        )
        return

    sandbox_col, endpoint_col = st.columns(2, gap="large")
    with sandbox_col:
        st.markdown(build_sandbox_detail_html(selected_row), unsafe_allow_html=True)
    with endpoint_col:
        st.markdown(build_endpoint_detail_html(selected_row), unsafe_allow_html=True)


def build_sandbox_detail_html(row: Dict[str, Any]) -> str:
    sandbox = row.get("sandbox") or {}
    parts = [
        '<div class="detail-card">',
        '<div class="detail-head">'
        '<div class="detail-title">Sandbox observation</div>'
        f"{status_badge(row.get('status'))}</div>",
        field_html("Event ID", chip(sandbox.get("event_id"))),
        field_text("Analysis", sandbox.get("analysis_id")),
        field_text("Category", row.get("category")),
        field_text("Action", sandbox.get("action")),
        field_text("Target", sandbox.get("target"), "value mono-break"),
        field_text("Source file", sandbox.get("source_file"), "value mono-break"),
        field_text("Source locator", sandbox.get("source_locator")),
    ]
    if row.get("experiment_relative_path"):
        parts.append(field_text("Relative path", row.get("experiment_relative_path"), "value mono-break"))
    parts.append(field_text("Confidence", row.get("confidence_score")))
    parts.append(field_text("Reason", row.get("reason")))
    parts.append(field_text("Confidence reason", row.get("confidence_reason")))
    parts.append("</div>")
    return "".join(parts)


def endpoint_record_html(record: Dict[str, Any], candidate: bool = False) -> str:
    top_bits = chip(record.get("event_id"))
    if candidate and record.get("artifact_type"):
        top_bits += badge(record.get("artifact_type"), "badge-slate")

    extra_fields = ""
    if candidate:
        if record.get("artifact_type"):
            extra_fields += field_text("Artifact type", record.get("artifact_type"))
        if record.get("registry_key_last_write_utc"):
            extra_fields += field_html(
                "Registry write", chip(record.get("registry_key_last_write_utc"))
            )
        if record.get("execution_time_reported"):
            extra_fields += field_html(
                "Execution time", chip(record.get("execution_time_reported"))
            )
        if record.get("amcache_sha1"):
            extra_fields += field_html(
                "Amcache SHA-1", chip(record.get("amcache_sha1"), "chip-hash")
            )

    return (
        '<div class="ep-item">'
        f'<div class="ep-top">{top_bits}</div>'
        f"{field_text('Action', record.get('action'))}"
        f"{field_text('Target', record.get('target'), 'value mono-break')}"
        f"{field_text('Source file', record.get('source_file'), 'value mono-break')}"
        f"{field_text('Source locator', record.get('source_locator'))}"
        f"{extra_fields}"
        "</div>"
    )


def build_endpoint_detail_html(row: Dict[str, Any]) -> str:
    endpoint_evidence = row.get("endpoint_evidence") or []
    endpoint_candidates = row.get("endpoint_candidates") or []
    status = str(row.get("status") or "")

    parts = [
        '<div class="detail-card">',
        '<div class="detail-head">'
        '<div class="detail-title">Endpoint evidence</div>'
        f"{status_badge(row.get('status'))}</div>",
    ]

    if endpoint_evidence:
        parts.append(
            '<div class="card-sub" style="margin-bottom:8px;">Supporting endpoint records.</div>'
        )
        parts.extend(endpoint_record_html(record) for record in endpoint_evidence)
    elif endpoint_candidates:
        parts.append(
            '<div class="card-sub" style="margin-bottom:8px;">'
            "Candidate endpoint records. These are comparison candidates, not confirmation."
            "</div>"
        )
        parts.extend(
            endpoint_record_html(record, candidate=True) for record in endpoint_candidates
        )
    else:
        if status == "Unverified":
            title = "No matching endpoint evidence"
        elif status == "Not evaluated":
            title = "Not evaluated against endpoint evidence"
        else:
            title = "No endpoint evidence attached"
        reason = row.get("reason") or "No endpoint records are associated with this observation."
        parts.append(empty_state(title, reason))

    parts.append("</div>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Page: Evidence Gaps
# ---------------------------------------------------------------------------


def render_evidence_gaps() -> None:
    page_header("Evidence Gaps")

    if not gap_groups:
        st.markdown(
            empty_state(
                "No gap groups available",
                "The committed evidence_gap_summary.json contains no gap groups for this case.",
            ),
            unsafe_allow_html=True,
        )
        return

    total_affected = sum(int(group.get("observation_count", 0)) for group in gap_groups)
    gap_types = sorted(
        {str(group.get("gap_type")) for group in gap_groups if group.get("gap_type")}
    )
    gap_categories = sorted(
        {str(group.get("category")) for group in gap_groups if group.get("category")}
    )

    stats = [
        ("Gap groups", len(gap_groups), "#3478E5"),
        ("Affected observations", total_affected, "#E9A23B"),
        ("Gap types", len(gap_types), "#6B9BE8"),
        ("Categories", len(gap_categories), "#17A589"),
    ]
    stat_columns = st.columns(4, gap="small")
    for column, (label, value, color) in zip(stat_columns, stats):
        with column:
            st.markdown(stat_card(label, value, color), unsafe_allow_html=True)

    st.markdown(build_gap_chart_card_html(), unsafe_allow_html=True)

    section_header(
        "Gap details",
        "Reasons and affected observation IDs, grouped exactly as recorded in the gap summary.",
    )

    for index, group in enumerate(gap_groups):
        category = group.get("category")
        gap_type = group.get("gap_type")
        status = group.get("status")
        count = int(group.get("observation_count", 0))
        label = f"{category} - {gap_type} - {count} observations - {status}"
        with st.expander(label, expanded=(index == 0)):
            reason = group.get("reason")
            event_ids = [str(event_id) for event_id in group.get("sandbox_event_ids", [])]
            id_chips = "".join(chip(event_id) for event_id in event_ids)
            st.markdown(
                '<div class="gap-detail">'
                f'<div class="field"><div class="label">Status</div>'
                f'<div class="value">{status_badge(status)}</div></div>'
                f"{field_text('Gap type', gap_type)}"
                f"{field_text('Category', category)}"
                f"{field_text('Observations', count)}"
                f"{field_text('Reason', reason)}"
                '<div class="field"><div class="label">Affected IDs</div>'
                f'<div class="value"><div class="chip-cloud">{id_chips}</div></div></div>'
                "</div>",
                unsafe_allow_html=True,
            )


def build_gap_chart_card_html() -> str:
    status_colors = [
        ("Partially verified", "#E9A23B"),
        ("Unverified", "#DC6262"),
        ("Not evaluated", "#94A3B8"),
    ]

    grouped: Dict[str, Dict[str, int]] = {}
    for group in gap_groups:
        gap_type = str(group.get("gap_type") or "unknown")
        status = str(group.get("status") or "")
        bucket = grouped.setdefault(
            gap_type,
            {"Partially verified": 0, "Unverified": 0, "Not evaluated": 0},
        )
        if status in bucket:
            bucket[status] += int(group.get("observation_count", 0))

    ordered = sorted(
        grouped.items(), key=lambda item: (-sum(item[1].values()), item[0])
    )

    rows: List[str] = []
    for gap_type, bucket in ordered:
        total = sum(bucket.values())
        segments = ""
        for status, color in status_colors:
            count = bucket.get(status, 0)
            if count <= 0:
                continue
            segments += (
                f'<div class="gbar-seg" style="flex:{count} 1 0;background:{color};" '
                f'title="{esc(status)}: {count}"></div>'
            )
        rows.append(
            '<div class="gbar-row">'
            f'<div class="gbar-label">{chip(gap_type)}</div>'
            f'<div class="gbar-track">{segments}</div>'
            f'<div class="gbar-total">{total}</div>'
            "</div>"
        )

    legend = "".join(
        f'<span class="legend-item"><span class="legend-dot" style="background:{color}"></span>'
        f"{esc(status)}</span>"
        for status, color in status_colors
    )

    return (
        '<div class="card">'
        '<div class="card-title">Observations by Gap Type</div>'
        '<div class="card-sub">Horizontal bars show affected observations per gap type, stacked by verdict.</div>'
        f'<div class="stack-legend" style="margin-top:12px;">{legend}</div>'
        f'<div class="gap-bars">{"".join(rows)}</div>'
        "</div>"
    )


# ---------------------------------------------------------------------------
# Page: Forensic Timeline
# ---------------------------------------------------------------------------


def render_forensic_timeline() -> None:
    page_header("Forensic Timeline")

    source_options = get_timeline_source_options(case_id)
    run_options = get_timeline_run_options(case_id)
    timeline_sources = get_timeline_sources(case_id)
    analyses_count = sum(len(source.get("analyses", [])) for source in timeline_sources)

    with st.container(key="timeline_filters"):
        source_col, run_col, note_col = st.columns([1.2, 1.5, 2.3], gap="medium")
        with source_col:
            source_filter = st.selectbox(
                "Source",
                options=["All"] + source_options,
                index=0,
                key=f"tl_source_{case_id}",
            )
        with run_col:
            run_filter = st.selectbox(
                "Analysis run",
                options=["All"] + run_options,
                index=0,
                key=f"tl_run_{case_id}",
            )
        with note_col:
            st.markdown(
                '<div class="filter-note">'
                '<div class="fn-title">Timeline coverage</div>'
                f'<div class="fn-text">{len(source_options)} sources &middot; '
                f"{analyses_count} analyses &middot; filters apply to all tabs</div>"
                "</div>",
                unsafe_allow_html=True,
            )

    source_none = None if source_filter == "All" else source_filter
    run_none = None if run_filter == "All" else run_filter

    if source_filter in ("All", "endpoint"):
        endpoint_basis = None
        for source in timeline_sources:
            if source.get("source") == "endpoint":
                endpoint_basis = source.get("reported_time_basis")
                break
        if endpoint_basis == "source-utc-assumed":
            st.markdown(
                '<div class="assumed-banner">'
                + badge("Assumed UTC", "badge-amber")
                + "<span>Endpoint event timestamps are labelled "
                + chip("source-utc-assumed")
                + ". The collection timezone must be confirmed before publishing a timeline.</span>"
                "</div>",
                unsafe_allow_html=True,
            )

    tabs = st.tabs(TIMELINE_TAB_LIST)
    for tab_name, tab_container in zip(TIMELINE_TAB_LIST, tabs):
        with tab_container:
            events = get_timeline_events(
                case_id,
                source=source_none,
                run_id=run_none,
                tab=tab_name,
            )
            if tab_name == "Absolute":
                events = sorted(
                    events,
                    key=lambda event: (
                        event.get("timestamp_utc") is None,
                        event.get("timestamp_utc") or "",
                    ),
                )
            elif tab_name == "Relative":
                events = sorted(
                    events,
                    key=lambda event: (
                        event.get("relative_time_ms") is None,
                        event.get("relative_time_ms") or 0,
                    ),
                )
            render_timeline_tab(tab_name, events)


def render_timeline_tab(tab_name: str, events: List[Dict[str, Any]]) -> None:
    if not events:
        st.markdown(
            empty_state(
                f"No {tab_name.lower()} events",
                "No timeline events match the selected source and analysis-run filters.",
            ),
            unsafe_allow_html=True,
        )
        return

    key_base = f"tl_{case_id}_{tab_name.lower()}"
    total_items = len(events)
    page_key = f"{key_base}_page"

    size_col, info_col, prev_col, next_col = st.columns(
        [1.25, 3.25, 1, 1], gap="small", vertical_alignment="bottom"
    )
    page_size = size_col.selectbox(
        "Rows per page",
        options=[15, 25, 50, 100],
        index=1,
        key=f"{key_base}_size",
    )
    total_pages = max(1, -(-total_items // page_size))
    if page_key not in st.session_state:
        st.session_state[page_key] = 1
    page = max(1, min(int(st.session_state[page_key]), total_pages))

    if prev_col.button("Previous", key=f"{key_base}_prev", disabled=page <= 1, use_container_width=True):
        page -= 1
    if next_col.button("Next", key=f"{key_base}_next", disabled=page >= total_pages, use_container_width=True):
        page += 1
    page = max(1, min(page, total_pages))
    st.session_state[page_key] = page

    page_items, total_items, total_pages, start_index, end_index = paginate_events(
        events, page, page_size
    )
    info_col.markdown(
        f'<div class="page-info">Showing <strong>{start_index + 1}-{end_index}</strong> '
        f"of <strong>{total_items}</strong> events &middot; page {page} of {total_pages}</div>",
        unsafe_allow_html=True,
    )

    if tab_name == "Absolute":
        headers = ["Event ID", "Category", "Action", "Target", "Timestamp (UTC)", "Source file"]
        widths = ["13%", "12%", "16%", "31%", "15%", "13%"]
        rows = [
            "<tr>"
            f"<td>{chip(event.get('event_id'))}</td>"
            f"<td>{esc(event.get('category'))}</td>"
            f'<td class="wrap">{esc(event.get("action"))}</td>'
            f'<td class="wrap mono-break">{esc(event.get("target"))}</td>'
            f"<td>{chip(event.get('timestamp_utc'))}</td>"
            f'<td class="wrap mono-break">{esc(event.get("source_file"))}</td>'
            "</tr>"
            for event in page_items
        ]
    elif tab_name == "Relative":
        headers = [
            "Event ID",
            "Category",
            "Action",
            "Target",
            "Relative (ms)",
            "Time basis",
            "Source file",
        ]
        widths = ["12%", "11%", "14%", "28%", "10%", "10%", "15%"]
        rows = [
            "<tr>"
            f"<td>{chip(event.get('event_id'))}</td>"
            f"<td>{esc(event.get('category'))}</td>"
            f'<td class="wrap">{esc(event.get("action"))}</td>'
            f'<td class="wrap mono-break">{esc(event.get("target"))}</td>'
            f'<td class="num">{esc(event.get("relative_time_ms"))}</td>'
            f"<td>{chip(event.get('relative_time_basis'))}</td>"
            f'<td class="wrap mono-break">{esc(event.get("source_file"))}</td>'
            "</tr>"
            for event in page_items
        ]
    else:
        headers = ["Event ID", "Category", "Action", "Target", "Source file", "Source locator"]
        widths = ["13%", "12%", "15%", "30%", "18%", "12%"]
        rows = [
            "<tr>"
            f"<td>{chip(event.get('event_id'))}</td>"
            f"<td>{esc(event.get('category'))}</td>"
            f'<td class="wrap">{esc(event.get("action"))}</td>'
            f'<td class="wrap mono-break">{esc(event.get("target"))}</td>'
            f'<td class="wrap mono-break">{esc(event.get("source_file"))}</td>'
            f'<td class="wrap">{esc(event.get("source_locator"))}</td>'
            "</tr>"
            for event in page_items
        ]

    st.markdown(html_table(headers, rows, widths=widths), unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Page: MITRE ATT&CK
# ---------------------------------------------------------------------------


def render_mitre() -> None:
    page_header("MITRE ATT&CK")

    if not mitre_techniques:
        st.markdown(
            '<div class="card">'
            + empty_state(
                "No MITRE ATT&CK techniques mapped",
                "The committed mitre_mapping_results.json contains no technique records "
                "for this case. This empty mapping reflects current mapping coverage, "
                "not an absence of attacker behavior.",
            )
            + "</div>",
            unsafe_allow_html=True,
        )
        return

    total_references = sum(
        len(technique.get("sandbox_observations", [])) for technique in mitre_techniques
    )

    st.markdown(
        '<div class="mitre-note">'
        + badge("Sandbox-reported", "badge-blue")
        + "<span>Technique mappings originate from sandbox behavior reporting. "
        "They are <strong>not</strong> endpoint confirmation and should be read as "
        "sandbox-reported indicators.</span></div>",
        unsafe_allow_html=True,
    )

    mapping_sources = sorted(
        {
            str(observation.get("mapping_source"))
            for technique in mitre_techniques
            for observation in technique.get("sandbox_observations", [])
            if observation.get("mapping_source")
        }
    )
    mapping_source_text = ", ".join(mapping_sources) if mapping_sources else "Not recorded"

    summary_columns = st.columns(3, gap="small")
    with summary_columns[0]:
        st.markdown(stat_card("Techniques", len(mitre_techniques), "#3478E5"), unsafe_allow_html=True)
    with summary_columns[1]:
        st.markdown(stat_card("Event references", total_references, "#6B9BE8"), unsafe_allow_html=True)
    with summary_columns[2]:
        st.markdown(stat_card("Mapping source", mapping_source_text, "#17A589"), unsafe_allow_html=True)

    table_rows: List[str] = []
    for technique in mitre_techniques:
        observations = technique.get("sandbox_observations", [])
        sources = sorted(
            {
                str(observation.get("mapping_source"))
                for observation in observations
                if observation.get("mapping_source")
            }
        )
        table_rows.append(
            "<tr>"
            f"<td>{chip(technique.get('technique_id'))}</td>"
            f"<td><strong>{esc(technique.get('technique_name'))}</strong></td>"
            f'<td class="num">{len(observations)}</td>'
            f'<td>{badge("Sandbox-reported", "badge-blue")}</td>'
            f"<td>{esc(', '.join(sources) if sources else 'ANY.RUN')}</td>"
            "</tr>"
        )

    st.markdown(
        '<div class="card">'
        '<div class="card-title">Technique summary</div>'
        '<div class="card-sub">Compact mapping of sandbox-reported techniques to event references.</div>'
        + html_table(
            ["Technique ID", "Technique", "Event references", "Origin", "Mapping source"],
            table_rows,
            widths=["14%", "32%", "13%", "17%", "24%"],
            scroll=False,
        )
        + "</div>",
        unsafe_allow_html=True,
    )

    section_header(
        "Event references",
        "Expand a technique to inspect its sandbox event references and correlation status.",
    )

    for technique in mitre_techniques:
        technique_id = technique.get("technique_id")
        technique_name = technique.get("technique_name")
        observations = technique.get("sandbox_observations", [])
        with st.expander(
            f"{technique_id} - {technique_name} - {len(observations)} event reference(s)",
            expanded=False,
        ):
            observation_rows: List[str] = []
            for observation in observations:
                endpoint_evidence = observation.get("endpoint_evidence") or []
                if endpoint_evidence:
                    endpoint_text = badge(
                        f"{len(endpoint_evidence)} endpoint record(s)", "badge-teal"
                    )
                else:
                    endpoint_text = badge("No endpoint evidence", "badge-slate")
                observation_rows.append(
                    "<tr>"
                    f"<td>{chip(observation.get('sandbox_event_id'))}</td>"
                    f'<td class="wrap">{esc(observation.get("behavior"))}</td>'
                    f"<td>{status_badge(observation.get('correlation_status'))}</td>"
                    f'<td class="wrap mono-break">{esc(observation.get("source_file"))}</td>'
                    f'<td class="wrap">{esc(observation.get("source_locator"))}</td>'
                    f"<td>{endpoint_text}</td>"
                    "</tr>"
                )
            st.markdown(
                html_table(
                    [
                        "Sandbox event ID",
                        "Behavior",
                        "Correlation status",
                        "Source file",
                        "Source locator",
                        "Endpoint evidence",
                    ],
                    observation_rows,
                    widths=["15%", "24%", "13%", "19%", "17%", "12%"],
                ),
                unsafe_allow_html=True,
            )


# ---------------------------------------------------------------------------
# Page: Reports
# ---------------------------------------------------------------------------


def render_reports() -> None:
    page_header("Reports")

    case_one_col, case_two_col = st.columns(2, gap="large")
    with case_one_col:
        st.markdown(build_case_snapshot_html(CASE_CONTROLLED_VM), unsafe_allow_html=True)
    with case_two_col:
        st.markdown(build_case_snapshot_html(CASE_SYSINTERNALS), unsafe_allow_html=True)

    section_header(
        "Side-by-side comparison",
        "Exact counts and case metadata from the committed reports.",
    )
    st.markdown(build_comparison_table_html(), unsafe_allow_html=True)

    section_header(
        "Download committed JSON reports",
        "Downloads stream the committed report bytes unchanged. Files remain read-only.",
    )

    report_descriptions = {
        "custom_correlation_results.json": "Case 1 - Controlled Windows VM correlation results.",
        "sysinternals_correlation_results.json": "Case 2 - Historical SysInternals correlation results.",
        "evidence_gap_summary.json": "Gap groups, reasons, and affected observation IDs.",
        "mitre_mapping_results.json": "Sandbox-reported MITRE ATT&CK technique mappings.",
        "forensic_timeline.json": "Absolute, relative, and undated timeline events.",
    }

    report_names = get_all_report_names()
    with st.container(key="download_card"):
        st.markdown(
            '<div class="card-title">Report bundle</div>'
            '<div class="card-sub">Five committed reports from module_3_correlation/.</div>',
            unsafe_allow_html=True,
        )
        for index in range(0, len(report_names), 2):
            columns = st.columns(2, gap="medium")
            for column, report_name in zip(columns, report_names[index:index + 2]):
                payload = get_report_download_payload(report_name)
                size_text = format_file_size(len(payload))
                with column:
                    st.markdown(
                        '<div class="dl-item">'
                        f'<div class="dl-title">{chip(report_name, "chip-plain")}</div>'
                        f'<div class="dl-desc">{esc(report_descriptions.get(report_name, ""))}</div>'
                        f'<div class="dl-size">{esc(size_text)}</div>'
                        "</div>",
                        unsafe_allow_html=True,
                    )
                    st.download_button(
                        label=f"Download {report_name}",
                        data=payload,
                        file_name=report_name,
                        mime="application/json",
                        use_container_width=True,
                        key=f"download_{report_name}",
                    )


def build_case_snapshot_html(snapshot_case_id: str) -> str:
    snapshot_counts = get_case_counts(snapshot_case_id)
    snapshot_identity = get_case_identity(snapshot_case_id)
    snapshot_report = get_correlation_results(snapshot_case_id)
    snapshot_gaps = get_gap_groups(snapshot_case_id)
    snapshot_techniques = get_mitre_techniques(snapshot_case_id)

    label = CASE_LABELS.get(snapshot_case_id, snapshot_case_id)
    partial = int(snapshot_counts.get("Partially verified", 0))
    unverified = int(snapshot_counts.get("Unverified", 0))
    not_evaluated = int(snapshot_counts.get("Not evaluated", 0))
    total = partial + unverified + not_evaluated

    breakdown = [
        ("Partially verified", partial, "#E9A23B"),
        ("Unverified", unverified, "#DC6262"),
        ("Not evaluated", not_evaluated, "#94A3B8"),
    ]
    breakdown_html = "".join(
        '<div class="rc-row">'
        f'<span class="rl"><span class="legend-dot" style="background:{color}"></span>{esc(name)}</span>'
        f'<span class="rv">{count} <span style="font-weight:600;color:#8A99AD;">({percent(count, total)})</span></span>'
        "</div>"
        for name, count, color in breakdown
    )

    time_basis = snapshot_identity.get("time_basis")
    if not time_basis and snapshot_case_id == CASE_SYSINTERNALS:
        coverage = get_case_network_coverage(snapshot_case_id)
        if isinstance(coverage, dict):
            time_basis = coverage.get("time_basis")

    candidate_records = snapshot_report.get("endpoint_candidate_record_count")
    distinct_artifacts = snapshot_report.get("distinct_candidate_artifact_count")
    distinct_support = snapshot_report.get("distinct_supporting_endpoint_records")

    meta_pairs = [
        ("Identity", chip(snapshot_identity.get("status"), "chip-accent")),
        ("Verification basis", chip(snapshot_identity.get("verification_basis"))),
        ("Time basis", chip(time_basis) if time_basis else esc(None)),
        ("Gap groups", esc(len(snapshot_gaps))),
        ("MITRE techniques", esc(len(snapshot_techniques))),
        (
            "Endpoint support",
            esc(distinct_support)
            if distinct_support is not None
            else (
                f"{esc(candidate_records)} records / {esc(distinct_artifacts)} artifacts"
                if candidate_records is not None
                else esc(None)
            ),
        ),
    ]
    meta_html = "".join(
        f'<div><div class="m-label">{esc(name)}</div><div class="m-value">{value}</div></div>'
        for name, value in meta_pairs
    )

    return (
        '<div class="report-card">'
        '<div class="rc-head">'
        "<div>"
        f'<div class="rc-label">{esc(label)}</div>'
        f'<div class="rc-id">{chip(snapshot_case_id)}</div>'
        "</div>"
        '<div class="rc-total">'
        f'<div class="rc-total-num">{total}</div>'
        '<div class="rc-total-cap">Observations</div>'
        "</div>"
        "</div>"
        f'<div class="rc-breakdown">{breakdown_html}</div>'
        '<div class="rc-divider"></div>'
        f'<div class="rc-meta">{meta_html}</div>'
        "</div>"
    )


def build_comparison_table_html() -> str:
    case_one_counts = get_case_counts(CASE_CONTROLLED_VM)
    case_two_counts = get_case_counts(CASE_SYSINTERNALS)
    case_one_identity = get_case_identity(CASE_CONTROLLED_VM)
    case_two_identity = get_case_identity(CASE_SYSINTERNALS)
    case_one_report = get_correlation_results(CASE_CONTROLLED_VM)
    case_two_report = get_correlation_results(CASE_SYSINTERNALS)

    case_one_analyses = sum(
        len(source.get("analyses", [])) for source in get_timeline_sources(CASE_CONTROLLED_VM)
    )
    case_two_analyses = sum(
        len(source.get("analyses", [])) for source in get_timeline_sources(CASE_SYSINTERNALS)
    )

    def count_for(report_counts: Dict[str, int], key: str) -> str:
        return str(int(report_counts.get(key, 0)))

    def total_for(report_counts: Dict[str, int]) -> str:
        return str(
            int(report_counts.get("Partially verified", 0))
            + int(report_counts.get("Unverified", 0))
            + int(report_counts.get("Not evaluated", 0))
        )

    rows = [
        ("Case ID", chip(CASE_CONTROLLED_VM), chip(CASE_SYSINTERNALS)),
        ("Total observations", total_for(case_one_counts), total_for(case_two_counts)),
        (
            "Partially verified",
            count_for(case_one_counts, "Partially verified"),
            count_for(case_two_counts, "Partially verified"),
        ),
        (
            "Unverified",
            count_for(case_one_counts, "Unverified"),
            count_for(case_two_counts, "Unverified"),
        ),
        (
            "Not evaluated",
            count_for(case_one_counts, "Not evaluated"),
            count_for(case_two_counts, "Not evaluated"),
        ),
        (
            "Sample identity",
            chip(case_one_identity.get("status"), "chip-accent"),
            chip(case_two_identity.get("status"), "chip-accent"),
        ),
        (
            "Verification basis",
            chip(case_one_identity.get("verification_basis")),
            chip(case_two_identity.get("verification_basis")),
        ),
        (
            "Time basis",
            chip(case_one_identity.get("time_basis"))
            if case_one_identity.get("time_basis")
            else esc(None),
            chip(case_two_identity.get("time_basis"))
            if case_two_identity.get("time_basis")
            else esc(None),
        ),
        (
            "Distinct supporting endpoint records",
            esc(case_one_report.get("distinct_supporting_endpoint_records")),
            esc(None),
        ),
        (
            "Endpoint candidate records",
            esc(None),
            esc(case_two_report.get("endpoint_candidate_record_count")),
        ),
        (
            "Distinct candidate artifacts",
            esc(None),
            esc(case_two_report.get("distinct_candidate_artifact_count")),
        ),
        (
            "Gap groups",
            esc(len(get_gap_groups(CASE_CONTROLLED_VM))),
            esc(len(get_gap_groups(CASE_SYSINTERNALS))),
        ),
        (
            "MITRE techniques",
            esc(len(get_mitre_techniques(CASE_CONTROLLED_VM))),
            esc(len(get_mitre_techniques(CASE_SYSINTERNALS))),
        ),
        ("Timeline analyses", esc(case_one_analyses), esc(case_two_analyses)),
    ]

    table_rows = "".join(
        "<tr>"
        f'<td class="wrap">{esc(metric)}</td>'
        f'<td class="wrap">{one}</td>'
        f'<td class="wrap">{two}</td>'
        "</tr>"
        for metric, one, two in rows
    )

    return (
        '<div class="card">'
        '<div class="card-title">Case comparison</div>'
        '<div class="card-sub">Controlled Windows VM versus Historical SysInternals.</div>'
        + html_table(
            ["Metric", "Controlled Windows VM", "Historical SysInternals"],
            table_rows,
            widths=["34%", "33%", "33%"],
            scroll=False,
        )
        + "</div>"
    )


def format_file_size(byte_count: int) -> str:
    if byte_count >= 1024 * 1024:
        return f"{byte_count / (1024 * 1024):,.2f} MB"
    return f"{byte_count / 1024:,.1f} KB"


# ---------------------------------------------------------------------------
# Router - every navigation item renders its own page
# ---------------------------------------------------------------------------

current_page = st.session_state.page
if current_page not in PAGES:
    current_page = "Overview"

if current_page == "Overview":
    render_overview()
elif current_page == "Evidence Comparison":
    render_evidence_comparison()
elif current_page == "Evidence Gaps":
    render_evidence_gaps()
elif current_page == "Forensic Timeline":
    render_forensic_timeline()
elif current_page == "MITRE ATT&CK":
    render_mitre()
elif current_page == "Reports":
    render_reports()
