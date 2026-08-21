import json
import os
import tempfile
from pathlib import Path
from typing import Any, Optional
from ai.copilot import ask_copilot
import pandas as pd
from ui.theme import load_theme
import streamlit as st
from ui.components import info_card
from ui.cards import metric_card
from ui.hero import (
    render_demo_alerts,
    render_hero,
)
from case_manager import (
    get_or_create_case,
    save_case,
)
from pipeline import run_pipeline
from reporting.pdf_report import create_incident_pdf


st.set_page_config(
    page_title="SOC AI Triage Platform",
    page_icon="🛡️",
    layout="wide",
)

load_theme()

MAX_ANALYSES_PER_SESSION = 5

if "analysis_count" not in st.session_state:
    st.session_state["analysis_count"] = 0





def count_iocs(iocs: dict[str, list[str]]) -> int:
    """Count all extracted IOC values."""

    return sum(
        len(values)
        for values in iocs.values()
        if isinstance(values, list)
    )
def get_node_style(value: str) -> tuple[str, str]:
    """Return fill and border colors based on node type."""

    normalized = value.lower()
    # URL (check FIRST)
    if normalized.startswith(
        ("http://", "https://")
    ):
        return "#422006", "#f59e0b"

        if normalized.endswith((".exe", ".dll")):
            return "#172554", "#3b82f6"

    if normalized.endswith(
        (
            ".ps1",
            ".zip",
            ".js",
            ".vbs",
            ".bat",
            ".cmd",
        )
    ):
        return "#14532d", "#22c55e"

    if normalized.startswith(("http://", "https://")):
        return "#422006", "#f59e0b"

    parts = normalized.split(".")

    if (
        len(parts) == 4
        and all(part.isdigit() for part in parts)
    ):
        return "#450a0a", "#ef4444"

    return "#111827", "#6b7280"


def build_attack_graph(
    relationships: list[dict],
) -> str:
    """Build a color-coded Graphviz attack-flow graph."""

    lines = [
        "digraph AttackFlow {",
        'rankdir="LR";',
        'bgcolor="transparent";',
        'graph [pad="0.35", nodesep="0.55", ranksep="0.8"];',
        'node [shape="box", style="rounded,filled", fontcolor="white", penwidth="1.4"];',
        'edge [color="#9ca3af", fontcolor="#d1d5db", penwidth="1.2", arrowsize="0.8"];',
    ]

    styled_nodes: set[str] = set()

    for relationship in relationships:
        source = str(
            relationship.get("source", "Unknown")
        ).replace('"', '\\"')

        target = str(
            relationship.get("target", "Unknown")
        ).replace('"', '\\"')

        relation = str(
            relationship.get(
                "relationship",
                "related_to",
            )
        )

        relation = relation.replace("_", " ").title()
        relation = relation.replace('"', '\\"')

        for node in (source, target):
            if node not in styled_nodes:
                fill, border = get_node_style(node)
                lines.append(
                    f'"{node}" '
                    f'[fillcolor="{fill}", color="{border}"];'
                )
                styled_nodes.add(node)

        lines.append(
            f'"{source}" -> "{target}" '
            f'[label="{relation}"];'
        )

    lines.append("}")

    return "\n".join(lines)


def build_ioc_table(
    iocs: dict[str, list[str]],
) -> pd.DataFrame:
    """Convert extracted IOCs into a table."""

    rows: list[dict[str, str]] = []

    for category, values in iocs.items():
        for value in values:
            rows.append(
                {
                    "IOC Type": category.replace("_", " ").title(),
                    "Value": value,
                }
            )

    return pd.DataFrame(rows)


def build_relationship_table(
    relationships: list[dict[str, Any]],
) -> pd.DataFrame:
    """Convert IOC relationships into a table."""

    return pd.DataFrame(
        [
            {
                "Source": item.get("source", ""),
                "Relationship": item.get("relationship", ""),
                "Target": item.get("target", ""),
                "Evidence": item.get("evidence", ""),
            }
            for item in relationships
        ]
    )


def run_dashboard_pipeline(
    alert_preview: dict[str, Any],
) -> dict[str, Any]:
    """Write the uploaded alert temporarily and run the SOC pipeline."""

    temporary_path: Optional[Path] = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            delete=False,
            encoding="utf-8",
        ) as temporary_file:
            json.dump(
                alert_preview,
                temporary_file,
                indent=2,
            )
            temporary_path = Path(
                temporary_file.name
            )

        progress_bar = st.progress(
            0,
            text="Preparing SOC analysis...",
        )

        status_message = st.empty()

        def dashboard_progress(
            percent: int,
            message: str,
        ) -> None:
            progress_bar.progress(
                percent,
                text=message,
            )
            status_message.caption(
                message
            )

        result = run_pipeline(
            alert_file=temporary_path,
            rules_file=Path(
                "mitre/rules.json"
            ),
            output_directory=Path(
                "reports/dashboard_output"
            ),
            provider=os.getenv(
    "AI_PROVIDER",
    "ollama",
),
model=os.getenv(
    "AI_MODEL",
    "qwen3:8b",
),
            progress_callback=dashboard_progress,
        )

        alert_id = result["alert"].get(
            "alert_id",
            "Unknown",
        )

        current_alert_id = (
            st.session_state.get(
                "current_alert_id"
            )
        )

        if current_alert_id != alert_id:
            case, created = get_or_create_case(
                result["alert"]
            )

            st.session_state[
                "current_case"
            ] = case

            st.session_state[
                "current_alert_id"
            ] = alert_id

        else:
            case = st.session_state.get(
                "current_case"
            )

            # Safety fallback in case session state
            # was cleared but the alert ID remained.
            if case is None:
                case, created = (
                    get_or_create_case(
                        result["alert"]
                    )
                )

                st.session_state[
                    "current_case"
                ] = case

        progress_bar.progress(
            100,
            text="SOC analysis completed.",
        )

        status_message.success(
            "All enrichment and investigation "
            "stages completed."
        )

        return result

    finally:
        if temporary_path is not None:
            try:
                os.unlink(
                    temporary_path
                )
            except OSError:
                pass


st.sidebar.title("SOC AI Console")

st.sidebar.markdown(
    """
This platform performs:

- Alert enrichment
- Risk scoring
- IOC extraction
- Verified MITRE mapping
- IOC relationship analysis
- Local AI-assisted triage
"""
)

st.sidebar.info(
    "The current version recommends investigation and containment "
    "actions but does not execute them."
)


render_hero()

uploaded_file = st.file_uploader(
    "Upload SOC Alert",
    type=["json"],
)

st.markdown(
    "<div style='height:24px'></div>",
    unsafe_allow_html=True,
)

selected_demo_alert = render_demo_alerts()

alert_preview = None

if selected_demo_alert:
    demo_path = Path(
        selected_demo_alert
    )

    try:
        with demo_path.open(
            "r",
            encoding="utf-8",
        ) as demo_file:
            alert_preview = json.load(
                demo_file
            )

    except (
        OSError,
        json.JSONDecodeError,
    ) as error:
        st.error(
            f"Could not load demo alert: {error}"
        )
        st.stop()

elif uploaded_file is not None:
    try:
        alert_preview = json.load(
            uploaded_file
        )

    except json.JSONDecodeError:
        st.error(
            "The uploaded file is not valid JSON."
        )
        st.stop()

else:
    st.info(
        "Upload a JSON alert or choose a sample investigation."
    )
    st.stop()

st.markdown(
    """
    <div class="soc-section-label">
        ALERT PREVIEW
    </div>
    """,
    unsafe_allow_html=True,
)

preview_col1, preview_col2, preview_col3 = st.columns(3)

with preview_col1:
    st.markdown(
        f"""
        <div class="preview-card">
            <div class="preview-label">Alert ID</div>
            <div class="preview-value">
                {alert_preview.get('alert_id', 'Unknown')}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with preview_col2:
    st.markdown(
        f"""
        <div class="preview-card">
            <div class="preview-label">Alert Title</div>
            <div class="preview-value">
                {alert_preview.get('alert_title', 'Unknown')}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with preview_col3:
    st.markdown(
        f"""
        <div class="preview-card">
            <div class="preview-label">Source</div>
            <div class="preview-value">
                {alert_preview.get('alert_source', 'Unknown')}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with st.expander("View Raw Alert JSON"):
    st.json(alert_preview)

analyze_clicked = st.button(
    "Analyze Alert",
    type="primary",
    width="stretch",
)

remaining_runs = (
    MAX_ANALYSES_PER_SESSION
    - st.session_state["analysis_count"]
)

st.caption(
    f"Demo analyses remaining this session: "
    f"{remaining_runs}/{MAX_ANALYSES_PER_SESSION}"
)

if analyze_clicked:
    if (
        st.session_state["analysis_count"]
        >= MAX_ANALYSES_PER_SESSION
    ):
        st.error(
            "Demo analysis limit reached for this browser session."
        )
        st.stop()

    try:
        st.session_state["analysis_result"] = run_dashboard_pipeline(
            alert_preview
        )

        st.session_state["analysis_count"] += 1

        st.session_state["analysis_alert_id"] = alert_preview.get(
            "alert_id",
            "Unknown",
        )

    except Exception as error:
        st.error(
            f"Pipeline failed: {error}"
        )
        st.stop()

result = st.session_state.get("analysis_result")

if result is None:
    st.stop()

alert = result["alert"]
current_case = st.session_state.get("current_case")
normalization = alert.get("normalization", {})

detected_source = normalization.get(
    "detected_source",
    "Unknown",
)

source_format = normalization.get(
    "source_format",
    "Unknown",
)
enrichment = alert.get("enrichment", {})
techniques = alert.get("verified_mitre_attack", [])
iocs = alert.get("extracted_iocs", {})
relationships = alert.get("ioc_relationships", [])
threat_intelligence = alert.get(
    "threat_intelligence",
    [],
)

response_recommendations = alert.get(
    "response_recommendations",
    {},
)

risk_level = enrichment.get(
    "calculated_risk_level",
    "Unknown",
)

risk_score = enrichment.get(
    "calculated_risk_score",
    0,
)

total_iocs = count_iocs(iocs)

st.markdown("## Investigation Summary")

metric_col1, metric_col2, metric_col3, metric_col4 = st.columns(4)

severity_colors = {
    "Critical": "#dc2626",
    "High": "#ef4444",
    "Medium": "#f59e0b",
    "Low": "#22c55e",
}

severity_icons = {
    "Critical": "🔴",
    "High": "🟠",
    "Medium": "🟡",
    "Low": "🟢",
}

severity_accent = severity_colors.get(
    risk_level,
    "#6b7280",
)

severity_icon = severity_icons.get(
    risk_level,
    "⚪",
)

with metric_col1:
    st.markdown(
        metric_card(
            title="Severity",
            value=str(risk_level),
            icon=severity_icon,
            accent=severity_accent,
            subtitle="Current incident classification",
        ),
        unsafe_allow_html=True,
    )

with metric_col2:
    st.markdown(
        metric_card(
            title="Risk Score",
            value=f"{risk_score}/100",
            icon="🎯",
            accent="#5B8FF9",
            subtitle="Calculated investigation risk",
        ),
        unsafe_allow_html=True,
    )

with metric_col3:
    st.markdown(
        metric_card(
            title="MITRE ATT&CK",
            value=str(len(techniques)),
            icon="🛡",
            accent="#A879F7",
            subtitle="Verified techniques mapped",
        ),
        unsafe_allow_html=True,
    )

with metric_col4:
    st.markdown(
        metric_card(
            title="Extracted IOCs",
            value=str(total_iocs),
            icon="🌐",
            accent="#39C6D8",
            subtitle="Indicators identified",
        ),
        unsafe_allow_html=True,
    )
st.divider()
st.markdown("## Case Management")

if current_case:
    case_col1, case_col2, case_col3, case_col4 = st.columns(4)

    with case_col1:
        st.markdown(
        info_card(
            label="Case ID",
            value=current_case.get(
                "case_id",
                "Unknown",
            ),
            accent="#5B8FF9",
        ),
        unsafe_allow_html=True,
    )

    with case_col2:
        new_status = st.selectbox(
            "Status",
            [
                "Open",
                "Investigating",
                "Contained",
                "Closed",
            ],
            index=[
                "Open",
                "Investigating",
                "Contained",
                "Closed",
            ].index(
                current_case.get(
                    "status",
                    "Open",
                )
            ),
        )

    with case_col3:
        new_priority = st.selectbox(
            "Priority",
            [
                "P1",
                "P2",
                "P3",
                "P4",
            ],
            index=[
                "P1",
                "P2",
                "P3",
                "P4",
            ].index(
                current_case.get(
                    "priority",
                    "P1",
                )
            ),
        )

    with case_col4:
        new_assignee = st.text_input(
            "Assigned Analyst",
            value=current_case.get(
                "assigned_to",
                "SOC Analyst",
            ),
        )

    meta_col1, meta_col2 = st.columns(2)

with meta_col1:
    st.markdown(
        info_card(
            label="Created",
            value=current_case.get(
                "created",
                "Unknown",
            ),
            accent="#39C6D8",
        ),
        unsafe_allow_html=True,
    )

with meta_col2:
    st.markdown(
        info_card(
            label="Last Updated",
            value=current_case.get(
                "last_updated",
                "Unknown",
            ),
            accent="#A879F7",
        ),
        unsafe_allow_html=True,
    )

    st.markdown("### Analyst Notes")

    new_note = st.text_area(
        "Add investigation note",
        placeholder=(
            "Example: Confirmed suspicious PowerShell "
            "execution from WINWORD.EXE."
        ),
    )

    save_note_clicked = st.button(
        "Save Case Updates",
        width="stretch",
    )

    if save_note_clicked:
        from datetime import datetime

        current_case["status"] = new_status
        current_case["priority"] = new_priority
        current_case["assigned_to"] = new_assignee
        current_case["last_updated"] = (
            datetime.utcnow().isoformat(
                timespec="seconds"
            )
            + "Z"
        )

        if new_note.strip():
            current_case.setdefault(
                "notes",
                [],
            ).append(
                {
                    "time": current_case[
                        "last_updated"
                    ],
                    "note": new_note.strip(),
                }
            )

        save_case(current_case)

        st.session_state[
            "current_case"
        ] = current_case

        st.success(
            "Case updated successfully."
        )

    notes = current_case.get(
        "notes",
        [],
    )

    if notes:
        st.markdown("### Case History")

        for note in reversed(notes):
            with st.container(border=True):
                st.caption(
                    note.get(
                        "time",
                        "Unknown",
                    )
                )

                st.write(
                    note.get(
                        "note",
                        "",
                    )
                )

        else:
            st.info(
        "No active case is available."
    )

(
    summary_tab,
    mitre_tab,
    ioc_tab,
    threat_intel_tab,
    detection_tab,
    response_tab,
    flow_tab,
    timeline_tab,
    ai_tab,
) = st.tabs(
    [
        "Overview",
        "MITRE ATT&CK",
        "Indicators",
        "Threat Intelligence",
        "Detection Engineering",
        "Response Playbook",
        "Attack Flow",
        "Timeline",
        "AI Investigation",
    ]
)
with summary_tab:
    st.subheader("Alert Context")

    context_col1, context_col2 = st.columns(2)

    user = alert.get("user", {})
    device = alert.get("device", {})
    process = alert.get("process", {})
    network = alert.get("network", {})
    authentication = alert.get("authentication_context", {})
    email = alert.get("email_context", {})

    with context_col1:
        st.write(
            f"**User:** "
            f"{user.get('username', 'Unknown')}"
        )

        st.write(
            f"**Department:** "
            f"{user.get('department', 'Unknown')}"
        )

        st.write(
            f"**Hostname:** "
            f"{device.get('hostname', 'Unknown')}"
        )

        st.write(
            f"**Detected Source:** "
            f"{detected_source}"
        )

        st.write(
            f"**Normalized Format:** "
            f"{source_format}"
        )

    with context_col2:
        st.write(
            f"**Operating System:** "
            f"{device.get('operating_system', 'Unknown')}"
        )

        st.write(
            f"**Internal IP:** "
            f"{device.get('internal_ip', 'Unknown')}"
        )

        st.write(
            f"**Alert Severity:** "
            f"{alert.get('severity', 'Unknown')}"
        )

        st.write(
            f"**Timestamp:** "
            f"{alert.get('timestamp', 'Unknown')}"
        )

    st.divider()

    # Process-based alert
    if process and process.get("process_name") not in {
        None,
        "",
        "Unknown",
    }:
        st.subheader("Process Evidence")

        process_col1, process_col2 = st.columns(2)

        with process_col1:
            st.write(
                f"**Process:** "
                f"{process.get('process_name', 'Unknown')}"
            )

            st.write(
                f"**Parent Process:** "
                f"{process.get('parent_process', 'Unknown')}"
            )

        with process_col2:
            st.write(
                f"**Destination IP:** "
                f"{network.get('destination_ip', 'Unknown')}"
            )

            st.write(
                f"**Destination Port:** "
                f"{network.get('destination_port', 'Unknown')}"
            )

        command_line = process.get("command_line")

        if command_line and command_line != "Unknown":
            st.write("**Command Line:**")
            st.code(
                command_line,
                language="powershell",
            )

    # Authentication-based alert
    if authentication:
        st.subheader("Authentication Evidence")

        auth_col1, auth_col2 = st.columns(2)

        with auth_col1:
            st.write(
                f"**Failed Logins:** "
                f"{authentication.get('failed_logins', 0)}"
            )

            st.write(
                f"**Successful Logins:** "
                f"{authentication.get('successful_logins', 0)}"
            )

            st.write(
                f"**Protocol:** "
                f"{authentication.get('login_protocol', 'Unknown')}"
            )

            st.write(
                f"**Time Window:** "
                f"{authentication.get('time_window_minutes', 'Unknown')} minutes"
            )

        with auth_col2:
            st.write(
                f"**Source IP:** "
                f"{authentication.get('source_ip', 'Unknown')}"
            )

            st.write(
                f"**Destination IP:** "
                f"{authentication.get('destination_ip', 'Unknown')}"
            )

            st.write(
                f"**Account Locked:** "
                f"{authentication.get('account_locked', False)}"
            )

            st.write(
                f"**Last Successful Login:** "
                f"{authentication.get('last_successful_login', 'Unknown')}"
            )

    # Email / phishing alert
    if email:
        st.subheader("Email Evidence")

        email_col1, email_col2 = st.columns(2)

        with email_col1:
            st.write(
                f"**Sender:** "
                f"{email.get('sender', 'Unknown')}"
            )

            st.write(
                f"**Recipient:** "
                f"{email.get('recipient', 'Unknown')}"
            )

            st.write(
                f"**Subject:** "
                f"{email.get('subject', 'Unknown')}"
            )

            st.write(
                f"**Attachment:** "
                f"{email.get('attachment_name', 'None')}"
            )

            st.write(
                f"**Embedded URL:** "
                f"{email.get('embedded_url', 'None')}"
            )

        with email_col2:
            st.write(
                f"**SPF:** "
                f"{email.get('spf_result', 'Unknown')}"
            )

            st.write(
                f"**DKIM:** "
                f"{email.get('dkim_result', 'Unknown')}"
            )

            st.write(
                f"**DMARC:** "
                f"{email.get('dmarc_result', 'Unknown')}"
            )

            clicked = (
                "Yes"
                if email.get("user_clicked_link")
                else "No"
            )

            opened = (
                "Yes"
                if email.get("attachment_opened")
                else "No"
            )

            st.write(
                f"**User Clicked Link:** {clicked}"
            )

            st.write(
                f"**Attachment Opened:** {opened}"
            )

    st.divider()

    st.subheader("Risk Reasons")

    risk_reasons = enrichment.get(
        "risk_reasons",
        [],
    )

    if risk_reasons:
        for reason in risk_reasons:
            st.write(f"- {reason}")
    else:
        st.info(
            "No risk reasons were generated."
        )

    decoded_command = enrichment.get(
        "decoded_command"
    )

    if decoded_command:
        st.subheader(
            "Decoded PowerShell Command"
        )

        st.code(
            decoded_command,
            language="powershell",
        )
with mitre_tab:
    st.subheader("Verified MITRE ATT&CK Mapping")

    if not techniques:
        st.info("No deterministic MITRE techniques matched.")
    else:
        for technique in techniques:
            with st.container(border=True):
                st.markdown(
                    f"### {technique['technique_id']} — "
                    f"{technique['technique_name']}"
                )
                st.write(technique["reason"])
                st.caption(
                    f"Matched rule: "
                    f"{technique.get('matched_rule', 'Unknown')}"
                )

with ioc_tab:
    st.subheader("Extracted Indicators of Compromise")

    ioc_table = build_ioc_table(iocs)

    if ioc_table.empty:
        st.info("No IOCs were extracted.")
    else:
        st.dataframe(
            ioc_table,
            width="stretch",
            hide_index=True,
        )

with threat_intel_tab:
    st.subheader("Threat Intelligence")

    st.caption(
        "Deterministic local enrichment of extracted indicators. "
        "No external reputation service is used in this version."
    )

    if not threat_intelligence:
        st.info(
            "No threat intelligence enrichment is available "
            "for this investigation."
        )

    else:
        for indicator in threat_intelligence:
            value = indicator.get(
                "value",
                "Unknown",
            )

            indicator_type = indicator.get(
                "type",
                "unknown",
            )

            with st.container(border=True):
                st.markdown(
                    f"### {value}"
                )

                if indicator_type == "ipv4":
                    classification = indicator.get(
                        "classification",
                        "unknown",
                    )

                    routable = indicator.get(
                        "routable",
                        False,
                    )

                    intel_col1, intel_col2 = (
                        st.columns(2)
                    )

                    with intel_col1:
                        st.write(
                            f"**Type:** IPv4"
                        )

                        st.write(
                            f"**Classification:** "
                            f"{classification.title()}"
                        )

                    with intel_col2:
                        st.write(
                            f"**Globally Routable:** "
                            f"{'Yes' if routable else 'No'}"
                        )

                elif indicator_type == "url":
                    intel_col1, intel_col2 = (
                        st.columns(2)
                    )

                    with intel_col1:
                        st.write(
                            f"**Type:** URL"
                        )

                        st.write(
                            f"**Hostname:** "
                            f"{indicator.get('hostname', 'Unknown')}"
                        )

                    with intel_col2:
                        st.write(
                            f"**Scheme:** "
                            f"{indicator.get('scheme', 'Unknown')}"
                        )

                        port = indicator.get(
                            "port"
                        )

                        st.write(
                            f"**Port:** "
                            f"{port if port is not None else 'Default'}"
                        )

with detection_tab:
    st.subheader("Detection Engineering")

    st.caption(
        "Validated defensive detection content generated "
        "from the current investigation evidence."
    )

    alert_id = str(
        alert.get(
            "alert_id",
            "UNKNOWN",
        )
    )

    safe_alert_id = alert_id.replace(
        "/",
        "_",
    )

    sigma_path = Path(
        f"detections/sigma/"
        f"{safe_alert_id}_sigma.yml"
    )

    splunk_path = Path(
        f"detections/splunk/"
        f"{safe_alert_id}_splunk.spl"
    )

    kql_path = Path(
        f"detections/kql/"
        f"{safe_alert_id}_kql.kql"
    )

    detection_col1, detection_col2, detection_col3 = (
        st.columns(3)
    )

    with detection_col1:
        st.markdown("### Sigma")

        if sigma_path.exists():
            sigma_content = sigma_path.read_text(
                encoding="utf-8"
            )

            st.code(
                sigma_content,
                language="yaml",
            )

            st.download_button(
                label="Download Sigma Rule",
                data=sigma_content,
                file_name=sigma_path.name,
                mime="text/yaml",
                width="stretch",
            )
        else:
            st.info(
                "No Sigma rule has been generated "
                "for this alert yet."
            )

    with detection_col2:
        st.markdown("### Splunk SPL")

        if splunk_path.exists():
            splunk_content = splunk_path.read_text(
                encoding="utf-8"
            )

            st.code(
                splunk_content,
                language="text",
            )

            st.download_button(
                label="Download Splunk Query",
                data=splunk_content,
                file_name=splunk_path.name,
                mime="text/plain",
                width="stretch",
            )
        else:
            st.info(
                "No Splunk detection has been generated "
                "for this alert yet."
            )

    with detection_col3:
        st.markdown("### Microsoft Defender KQL")

        if kql_path.exists():
            kql_content = kql_path.read_text(
                encoding="utf-8"
            )

            st.code(
                kql_content,
                language="text",
            )

            st.download_button(
                label="Download KQL Query",
                data=kql_content,
                file_name=kql_path.name,
                mime="text/plain",
                width="stretch",
            )
        else:
            st.info(
                "No KQL detection has been generated "
                "for this alert yet."
            )

with response_tab:
    st.subheader("Incident Response Playbook")

    st.warning(
        "These are analyst-review recommendations only. "
        "No containment or remediation actions are executed automatically."
    )

    if not response_recommendations:
        st.info(
            "No response recommendations are available "
            "for this investigation."
        )

    else:
        response_sections = [
            (
                "Immediate Actions",
                "immediate_actions",
            ),
            (
                "Investigation Actions",
                "investigation_actions",
            ),
            (
                "Containment Actions",
                "containment_actions",
            ),
            (
                "Eradication Actions",
                "eradication_actions",
            ),
            (
                "Recovery Actions",
                "recovery_actions",
            ),
        ]

        for title, key in response_sections:
            actions = response_recommendations.get(
                key,
                [],
            )

            with st.container(border=True):
                st.markdown(
                    f"### {title}"
                )

                if actions:
                    for index, action in enumerate(
                        actions,
                        start=1,
                    ):
                        st.write(
                            f"{index}. {action}"
                        )
                else:
                    st.caption(
                        "No recommendations generated."
                    )

        if response_recommendations.get(
            "analyst_review_required",
            True,
        ):
            st.info(
                "Analyst approval is required before "
                "taking response or containment action."
            )

with flow_tab:
    st.subheader("IOC and Process Relationships")

    relationship_table = build_relationship_table(
        relationships
    )

    if relationship_table.empty:
        st.info("No relationships were identified.")
    else:
        st.dataframe(
            relationship_table,
            width="stretch",
            hide_index=True,
        )

        st.markdown("### Visual Attack Graph")

        attack_graph = build_attack_graph(
            relationships
        )

        st.graphviz_chart(
            attack_graph,
            width="stretch",
        )

        st.markdown("### Relationship Details")

        for item in relationships:
            readable_relationship = str(
                item.get(
                    "relationship",
                    "related_to",
                )
            ).replace("_", " ").title()

            st.code(
                f"{item.get('source', 'Unknown')} "
                f"--[{readable_relationship}]--> "
                f"{item.get('target', 'Unknown')}"
            )


with timeline_tab:
    st.subheader("Incident Timeline")

    timeline_events = alert.get(
        "timeline",
        [],
    )

    if not timeline_events:
        st.info(
            "No timeline events were identified."
        )
    else:
        for index, event in enumerate(
            timeline_events,
            start=1,
        ):
            with st.container(border=True):
                st.caption(
                    f"Event {index} • "
                    f"{event.get('time', 'Unknown')}"
                )

                st.markdown(
                    f"### {event.get('event', 'Unknown Event')}"
                )

                st.write(
                    event.get(
                        "details",
                        "No additional details.",
                    )
                )


with ai_tab:
    st.subheader("AI Investigation Report")

    st.warning(
        "This report is an analyst-assistance draft. "
        "Deterministic evidence and verified MITRE mappings "
        "should take priority over AI-generated conclusions."
    )

    st.markdown(result["ai_report"])

    st.divider()

    st.subheader("🧠 SOC AI Copilot")

    st.caption(
        "Ask follow-up questions about the current investigation. "
        "The Copilot uses the analyzed alert evidence and does not "
        "rerun the full pipeline."
    )

    # Create chat history if it does not exist yet.
    if "copilot_messages" not in st.session_state:
        st.session_state["copilot_messages"] = []

    # Suggested analyst questions.
    st.markdown("#### Suggested Questions")

    question_col1, question_col2, question_col3 = st.columns(3)

    with question_col1:
        explain_critical = st.button(
            "Why is this alert Critical?",
            width="stretch",
        )

        false_positive = st.button(
            "Could this be a false positive?",
            width="stretch",
        )

        next_steps = st.button(
            "What should I investigate next?",
            width="stretch",
        )

    with question_col2:
        explain_mitre = st.button(
            "Explain the verified MITRE techniques",
            width="stretch",
        )

        containment = st.button(
            "Recommend containment actions",
            width="stretch",
        )

        sigma_rule = st.button(
            "Generate Sigma rule",
            width="stretch",
        )

    with question_col3:
        splunk_query = st.button(
            "Generate Splunk query",
            width="stretch",
        )

        kql_query = st.button(
            "Generate KQL query",
            width="stretch",
        )

        executive_summary = st.button(
            "Write executive summary",
            width="stretch",
        )

    selected_question = None

    if explain_critical:
        selected_question = (
            "Explain why this alert received its current risk "
            "classification. Use only the supplied evidence."
        )

    elif false_positive:
        selected_question = (
            "Could this alert be a false positive? Explain the "
            "evidence for and against that possibility."
        )

    elif next_steps:
        selected_question = (
            "What are the most important investigation steps "
            "I should take next?"
        )

    elif explain_mitre:
        selected_question = (
            "Explain the verified MITRE ATT&CK techniques in this "
            "investigation and why each one applies. Do not add "
            "any additional MITRE techniques."
        )

    elif containment:
        selected_question = (
            "Recommend appropriate containment actions for this "
            "incident. Explain why each action is appropriate and "
            "make clear that analyst approval is required."
        )

    elif sigma_rule:
        selected_question = (
        "Generate a Sigma detection rule based only on the "
        "observable evidence in this investigation. "
        "Clearly state any assumptions."
    )

    elif splunk_query:
        selected_question = (
            "Generate a practical Splunk search for hunting this "
            "activity. Use only evidence available in the investigation "
            "and clearly state assumptions about field names."
        )

    elif kql_query:
        selected_question = (
            "Generate a Microsoft Defender Advanced Hunting KQL query "
            "for this activity. Use only investigation evidence and "
            "clearly state assumptions about available tables or fields."
        )

    elif executive_summary:
        selected_question = (
            "Write a concise executive summary of this incident for "
            "a security manager. Separate confirmed evidence from "
            "unconfirmed hypotheses."
        )

    st.markdown("#### Ask Anything")

    custom_question = st.chat_input(
        "Ask the SOC Copilot about this investigation..."
    )

    if custom_question:
        selected_question = custom_question

    # Ask Qwen only when the analyst submits a question.
    if selected_question:
        st.session_state["copilot_messages"].append(
            {
                "role": "user",
                "content": selected_question,
            }
        )

        conversation_history = (
            st.session_state["copilot_messages"][:-1]
        )

        try:
            with st.spinner(
                "SOC Copilot is analyzing the investigation..."
            ):
                copilot_answer = ask_copilot(
                    alert=alert,
                    question=selected_question,
                    conversation_history=conversation_history,
                )

            st.session_state["copilot_messages"].append(
                {
                    "role": "assistant",
                    "content": copilot_answer,
                }
            )

        except Exception as error:
            st.error(
                f"SOC Copilot failed: {error}"
            )

    # Display conversation history.
    if st.session_state["copilot_messages"]:
        st.markdown("#### Conversation")

        for message in st.session_state[
            "copilot_messages"
        ]:
            with st.chat_message(
                message["role"]
            ):
                st.markdown(
                    message["content"]
                )

        if st.button(
            "Clear Copilot Conversation",
            width="stretch",
        ):
            st.session_state["copilot_messages"] = []
            st.rerun()

st.divider()

st.subheader("Download Investigation Artifacts")

incident_report_path = Path(
    "reports/incident_reports/"
    f"{alert.get('alert_id', 'UNKNOWN')}_incident_report.pdf"
)

create_incident_pdf(
    alert=alert,
    case=st.session_state.get(
        "current_case"
    ),
    ai_report=result.get(
        "ai_report"
    ),
    output_path=incident_report_path,
)

download_col1, download_col2, download_col3, download_col4 = st.columns(4)

final_json = json.dumps(
    alert,
    indent=2,
)

download_col1.download_button(
    label="Download Final JSON",
    data=final_json,
    file_name="final_analysis.json",
    mime="application/json",
    width="stretch",
)

download_col2.download_button(
    label="Download AI Report",
    data=result["ai_report"],
    file_name="ai_soc_report.txt",
    mime="text/plain",
    width="stretch",
)

prompt_text = result["prompt_path"].read_text(
    encoding="utf-8"
)

download_col3.download_button(
    label="Download AI Analysis Context",
    data=prompt_text,
    file_name="ai_prompt.txt",
    mime="text/plain",
    width="stretch",
)

incident_pdf = incident_report_path.read_bytes()

download_col4.download_button(
    label="Download Incident Report",
    data=incident_pdf,
    file_name=incident_report_path.name,
    mime="application/pdf",
    width="stretch",
)