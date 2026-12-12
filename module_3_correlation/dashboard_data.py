"""Read-only data layer for the 6-page Streamlit dashboard.

Reads strictly from the five committed JSON reports in module_3_correlation/.
No file upload, no live correlation runner, no separate API, no database,
and no fabricated or placeholder values.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import streamlit as st

ROOT = Path(__file__).resolve().parent

CUSTOM_CORRELATION = ROOT / "custom_correlation_results.json"
SYSTINTERNALS_CORRELATION = ROOT / "sysinternals_correlation_results.json"
EVIDENCE_GAP_SUMMARY = ROOT / "evidence_gap_summary.json"
MITRE_MAPPING = ROOT / "mitre_mapping_results.json"
FORENSIC_TIMELINE = ROOT / "forensic_timeline.json"

CASE_CONTROLLED_VM = "FG_CUSTOM_001"
CASE_SYSINTERNALS = "FG_SYSINTERNALS_001"

CASE_LABELS = {
    CASE_CONTROLLED_VM: "Controlled Windows VM",
    CASE_SYSINTERNALS: "Historical SysInternals",
}

TIMELINE_TABS = ("Absolute", "Relative", "Undated")


# ---------------------------------------------------------------------------
# Raw report loaders (cached)
# ---------------------------------------------------------------------------

@st.cache_data
def load_custom_correlation() -> Dict[str, Any]:
    """Load custom_correlation_results.json (Case 1 correlation results)."""
    with CUSTOM_CORRELATION.open(encoding="utf-8-sig") as fh:
        return json.load(fh)


@st.cache_data
def load_sysinternals_correlation() -> Dict[str, Any]:
    """Load sysinternals_correlation_results.json (Case 2 correlation results)."""
    with SYSTINTERNALS_CORRELATION.open(encoding="utf-8-sig") as fh:
        return json.load(fh)


@st.cache_data
def load_evidence_gap_summary() -> Dict[str, Any]:
    """Load evidence_gap_summary.json (both cases' gap groups and counts)."""
    with EVIDENCE_GAP_SUMMARY.open(encoding="utf-8-sig") as fh:
        return json.load(fh)


@st.cache_data
def load_mitre_mapping() -> Dict[str, Any]:
    """Load mitre_mapping_results.json (both cases' MITRE techniques)."""
    with MITRE_MAPPING.open(encoding="utf-8-sig") as fh:
        return json.load(fh)


@st.cache_data
def load_forensic_timeline() -> Dict[str, Any]:
    """Load forensic_timeline.json (both cases' timeline sources/analyses/events)."""
    with FORENSIC_TIMELINE.open(encoding="utf-8-sig") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------
# Case-level helpers
# ---------------------------------------------------------------------------

@st.cache_data
def get_case_ids() -> List[str]:
    """Return case IDs in dashboard order: Controlled VM, then SysInternals."""
    return [CASE_CONTROLLED_VM, CASE_SYSINTERNALS]


@st.cache_data
def get_case_label(case_id: str) -> str:
    """Return the human-readable label for a case ID."""
    return CASE_LABELS.get(case_id, case_id)


@st.cache_data
def get_correlation_results(case_id: str) -> Dict[str, Any]:
    """Return the correlation report dict for the given case ID."""
    if case_id == CASE_CONTROLLED_VM:
        return load_custom_correlation()
    if case_id == CASE_SYSINTERNALS:
        return load_sysinternals_correlation()
    raise ValueError("Unknown case ID: %s" % case_id)


@st.cache_data
def get_case_counts(case_id: str) -> Dict[str, int]:
    """Return the status -> count mapping for a case from its correlation report."""
    report = get_correlation_results(case_id)
    counts = report.get("counts", {})
    return {str(k): int(v) for k, v in counts.items()}


@st.cache_data
def get_case_identity(case_id: str) -> Dict[str, Any]:
    """Return the sample identity dict for a case."""
    report = get_correlation_results(case_id)
    if case_id == CASE_CONTROLLED_VM:
        return report.get("endpoint_sample_identity", {})
    return report.get("endpoint_sample_identity", {})


@st.cache_data
def get_case_network_coverage(case_id: str) -> Optional[Dict[str, Any]]:
    """Return network coverage dict for Case 2; None for Case 1."""
    report = get_correlation_results(case_id)
    return report.get("network_coverage")


# ---------------------------------------------------------------------------
# Evidence results (correlation rows)
# ---------------------------------------------------------------------------

@st.cache_data
def get_evidence_results(case_id: str) -> List[Dict[str, Any]]:
    """Return the list of correlation result rows for a case."""
    report = get_correlation_results(case_id)
    return list(report.get("results", []))


@st.cache_data
def filter_evidence_results(
    case_id: str,
    search_text: Optional[str] = None,
    category: Optional[str] = None,
    verdict: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Filter correlation result rows by search text, category, and verdict."""
    rows = get_evidence_results(case_id)
    filtered: List[Dict[str, Any]] = []
    search_lower = (search_text or "").strip().lower()

    for row in rows:
        if category is not None and row.get("category") != category:
            continue
        if verdict is not None and row.get("status") != verdict:
            continue

        if search_lower:
            haystack = " ".join(
                str(row.get(k, "")) for k in (
                    "category", "status", "reason", "confidence_reason",
                )
            )
            sandbox = row.get("sandbox") or {}
            haystack += " " + " ".join(
                str(sandbox.get(k, "")) for k in (
                    "event_id", "action", "target", "source_file", "source_locator",
                )
            )
            for ee in row.get("endpoint_evidence") or []:
                haystack += " " + " ".join(
                    str(ee.get(k, "")) for k in (
                        "event_id", "action", "target", "source_file", "source_locator",
                    )
                )
            if search_lower not in haystack.lower():
                continue

        filtered.append(row)

    return filtered


@st.cache_data
def get_evidence_categories(case_id: str) -> List[str]:
    """Return sorted unique categories for a case's evidence results."""
    rows = get_evidence_results(case_id)
    cats = {row.get("category") for row in rows if row.get("category")}
    return sorted(cats)


@st.cache_data
def get_evidence_verdicts(case_id: str) -> List[str]:
    """Return sorted unique verdict/status values for a case's evidence results."""
    rows = get_evidence_results(case_id)
    statuses = {row.get("status") for row in rows if row.get("status")}
    return sorted(statuses)


@st.cache_data
def get_evidence_row_by_event_id(case_id: str, event_id: str) -> Optional[Dict[str, Any]]:
    """Return the correlation row whose sandbox event_id matches, else None."""
    rows = get_evidence_results(case_id)
    for row in rows:
        sandbox = row.get("sandbox") or {}
        if sandbox.get("event_id") == event_id:
            return row
    return None


@st.cache_data
def get_distinct_supporting_endpoint_records(case_id: str) -> Optional[int]:
    """Case 1: count of distinct supporting endpoint records."""
    report = get_correlation_results(case_id)
    return report.get("distinct_supporting_endpoint_records")


@st.cache_data
def get_candidate_artifact_groups(case_id: str) -> List[Dict[str, Any]]:
    """Case 2: candidate artifact groups (artifact_type + export_records)."""
    report = get_correlation_results(case_id)
    return list(report.get("candidate_artifact_groups", []))


@st.cache_data
def get_endpoint_only_results(case_id: str) -> List[Dict[str, Any]]:
    """Case 2: endpoint-only network rows (no matching sandbox key)."""
    report = get_correlation_results(case_id)
    return list(report.get("endpoint_only_results", []))


# ---------------------------------------------------------------------------
# Gap groups
# ---------------------------------------------------------------------------

@st.cache_data
def get_gap_groups(case_id: str) -> List[Dict[str, Any]]:
    """Return gap groups for a case from evidence_gap_summary.json."""
    summary = load_evidence_gap_summary()
    for case_entry in summary.get("cases", []):
        if case_entry.get("case_id") == case_id:
            return list(case_entry.get("gap_groups", []))
    return []


@st.cache_data
def filter_gap_groups(
    case_id: str,
    search_text: Optional[str] = None,
    category: Optional[str] = None,
    status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Filter gap groups by search text, category, and gap status."""
    groups = get_gap_groups(case_id)
    search_lower = (search_text or "").strip().lower()
    filtered: List[Dict[str, Any]] = []

    for group in groups:
        if category is not None and group.get("category") != category:
            continue
        if status is not None and group.get("status") != status:
            continue
        if search_lower:
            haystack = " ".join(
                str(group.get(k, "")) for k in (
                    "category", "status", "reason", "gap_type",
                )
            )
            haystack += " " + " ".join(group.get("sandbox_event_ids", []))
            if search_lower not in haystack.lower():
                continue
        filtered.append(group)

    return filtered


@st.cache_data
def get_gap_group_by_event_id(case_id: str, event_id: str) -> Optional[Dict[str, Any]]:
    """Return the gap group containing the given sandbox event_id, else None."""
    groups = get_gap_groups(case_id)
    for group in groups:
        if event_id in group.get("sandbox_event_ids", []):
            return group
    return None


@st.cache_data
def get_gap_status_counts(case_id: str) -> Dict[str, int]:
    """Return status -> observation_count from evidence_gap_summary gap groups."""
    summary = load_evidence_gap_summary()
    for case_entry in summary.get("cases", []):
        if case_entry.get("case_id") == case_id:
            counts: Dict[str, int] = {}
            for group in case_entry.get("gap_groups", []):
                st_ = group.get("status")
                cnt = int(group.get("observation_count", 0))
                counts[st_] = counts.get(st_, 0) + cnt
            return counts
    return {}


# ---------------------------------------------------------------------------
# MITRE mapping
# ---------------------------------------------------------------------------

@st.cache_data
def get_mitre_techniques(case_id: str) -> List[Dict[str, Any]]:
    """Return MITRE techniques for a case from mitre_mapping_results.json."""
    mapping = load_mitre_mapping()
    for case_entry in mapping.get("cases", []):
        if case_entry.get("case_id") == case_id:
            return list(case_entry.get("techniques", []))
    return []


@st.cache_data
def get_mitre_technique_by_id(case_id: str, technique_id: str) -> Optional[Dict[str, Any]]:
    """Return a single MITRE technique by technique_id, else None."""
    techniques = get_mitre_techniques(case_id)
    for technique in techniques:
        if technique.get("technique_id") == technique_id:
            return technique
    return None


@st.cache_data
def get_mitre_observations_by_event_id(case_id: str, event_id: str) -> List[Dict[str, Any]]:
    """Return MITRE sandbox observations referencing a given event_id."""
    techniques = get_mitre_techniques(case_id)
    matches: List[Dict[str, Any]] = []
    for technique in techniques:
        for obs in technique.get("sandbox_observations", []):
            if obs.get("sandbox_event_id") == event_id:
                obs_copy = dict(obs)
                obs_copy["technique_id"] = technique.get("technique_id")
                obs_copy["technique_name"] = technique.get("technique_name")
                matches.append(obs_copy)
    return matches


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------

@st.cache_data
def get_timeline_sources(case_id: str) -> List[Dict[str, Any]]:
    """Return timeline sources for a case from forensic_timeline.json."""
    timeline = load_forensic_timeline()
    for case_entry in timeline.get("cases", []):
        if case_entry.get("case_id") == case_id:
            return list(case_entry.get("sources", []))
    return []


@st.cache_data
def get_timeline_analyses(case_id: str) -> List[Dict[str, Any]]:
    """Return all timeline analyses (flattened across sources) for a case."""
    analyses: List[Dict[str, Any]] = []
    for src in get_timeline_sources(case_id):
        for analysis in src.get("analyses", []):
            analysis_copy = dict(analysis)
            analysis_copy["source"] = src.get("source")
            analysis_copy["reported_time_basis"] = src.get("reported_time_basis")
            analyses.append(analysis_copy)
    return analyses


@st.cache_data
def get_timeline_events(
    case_id: str,
    source: Optional[str] = None,
    run_id: Optional[str] = None,
    tab: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return timeline events for a case, optionally filtered by source, run, and tab.

    tab is one of: "Absolute", "Relative", "Undated".
    """
    events: List[Dict[str, Any]] = []
    for analysis in get_timeline_analyses(case_id):
        if source is not None and analysis.get("source") != source:
            continue
        if run_id is not None and analysis.get("run_id") != run_id:
            continue

        if tab == "Absolute":
            batch = list(analysis.get("absolute_events", []))
            tab_label = "absolute"
        elif tab == "Relative":
            batch: List[Dict[str, Any]] = []
            for _basis, basis_events in analysis.get("relative_events_by_basis", {}).items():
                batch.extend(basis_events)
            tab_label = "relative"
        elif tab == "Undated":
            batch = list(analysis.get("undated_events", []))
            tab_label = "undated"
        else:
            batch = (
                list(analysis.get("absolute_events", []))
                + list(analysis.get("undated_events", []))
            )
            for _basis, basis_events in analysis.get("relative_events_by_basis", {}).items():
                batch.extend(basis_events)
            tab_label = "all"

        for event in batch:
            event_copy = dict(event)
            event_copy["analysis_id"] = analysis.get("analysis_id")
            event_copy["platform"] = analysis.get("platform")
            event_copy["run_id"] = analysis.get("run_id")
            event_copy["event_count"] = analysis.get("event_count")
            event_copy["source"] = analysis.get("source")
            event_copy["time_basis"] = analysis.get("reported_time_basis")
            event_copy["timeline_tab"] = tab_label
            events.append(event_copy)

    return events


@st.cache_data
def paginate_events(
    events: List[Dict[str, Any]],
    page: int,
    page_size: int,
) -> Tuple[List[Dict[str, Any]], int, int, int, int]:
    """Paginate a list of timeline events.

    Returns (page_items, total_items, total_pages, start_index, end_index).
    page is 1-based.
    """
    total_items = len(events)
    total_pages = max(1, -(-total_items // page_size)) if total_items else 1
    page = max(1, min(page, total_pages))
    start_index = (page - 1) * page_size
    end_index = min(start_index + page_size, total_items)
    return events[start_index:end_index], total_items, total_pages, start_index, end_index


@st.cache_data
def get_timeline_source_options(case_id: str) -> List[str]:
    """Return unique timeline source names (sandbox / endpoint) for a case."""
    sources = {src.get("source") for src in get_timeline_sources(case_id) if src.get("source")}
    return sorted(sources)


@st.cache_data
def get_timeline_run_options(case_id: str) -> List[str]:
    """Return unique run IDs for a case's timeline analyses."""
    runs = {
        analysis.get("run_id")
        for analysis in get_timeline_analyses(case_id)
        if analysis.get("run_id")
    }
    return sorted(runs)


# ---------------------------------------------------------------------------
# Download payloads
# ---------------------------------------------------------------------------

@st.cache_data
def get_report_download_payload(report_name: str) -> bytes:
    """Return raw bytes for one of the five JSON reports, for st.download_button."""
    path_map = {
        "custom_correlation_results.json": CUSTOM_CORRELATION,
        "sysinternals_correlation_results.json": SYSTINTERNALS_CORRELATION,
        "evidence_gap_summary.json": EVIDENCE_GAP_SUMMARY,
        "mitre_mapping_results.json": MITRE_MAPPING,
        "forensic_timeline.json": FORENSIC_TIMELINE,
    }
    path = path_map[report_name]
    with path.open("rb") as fh:
        return fh.read()


@st.cache_data
def get_all_report_names() -> List[str]:
    """Return the five committed JSON report names."""
    return [
        "custom_correlation_results.json",
        "sysinternals_correlation_results.json",
        "evidence_gap_summary.json",
        "mitre_mapping_results.json",
        "forensic_timeline.json",
    ]
