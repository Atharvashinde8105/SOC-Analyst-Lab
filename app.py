import json
import tempfile
from pathlib import Path

import streamlit as st

from pipeline import run_pipeline

st.set_page_config(
    page_title="SOC AI Triage Platform",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ SOC AI Triage Platform")

st.write(
    "Upload a SOC alert JSON file and let the platform perform "
    "enrichment, MITRE mapping, IOC extraction, relationship analysis, "
    "and AI-assisted investigation."
)

uploaded_file = st.file_uploader(
    "Upload Alert JSON",
    type=["json"],
)

if uploaded_file is not None:

    try:
        alert = json.load(uploaded_file)

        st.subheader("Alert Preview")

        st.write(f"**Alert ID:** {alert.get('alert_id', 'Unknown')}")
        st.write(f"**Title:** {alert.get('alert_title', 'Unknown')}")

        with st.expander("View Raw JSON"):
            st.json(alert)

    except json.JSONDecodeError:
        st.error("Invalid JSON file.")
        st.stop()

    if st.button("Analyze Alert"):

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            delete=False,
            encoding="utf-8",
        ) as temp_file:

            json.dump(alert, temp_file, indent=2)
            temp_path = Path(temp_file.name)

        with st.spinner("Running SOC AI Pipeline..."):

            result = run_pipeline(
                alert_file=temp_path,
                rules_file=Path("mitre/rules.json"),
                output_directory=Path("reports/dashboard_output"),
                provider="ollama",
                model="qwen3:8b",
            )

        st.success("Analysis Complete!")

        enrichment = result["alert"]["enrichment"]

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Risk Level",
            enrichment["calculated_risk_level"],
        )

        col2.metric(
            "Risk Score",
            enrichment["calculated_risk_score"],
        )

        col3.metric(
            "MITRE Matches",
            len(result["alert"]["verified_mitre_attack"]),
        )

        st.subheader("Verified MITRE ATT&CK")

        for technique in result["alert"]["verified_mitre_attack"]:
            st.write(
                f"**{technique['technique_id']} - {technique['technique_name']}**"
            )
            st.caption(technique["reason"])

        st.subheader("Extracted IOCs")

        st.json(result["alert"]["extracted_iocs"])

        st.subheader("IOC Relationships")

        st.json(result["alert"]["ioc_relationships"])

        st.subheader("AI Investigation Report")

        st.markdown(result["ai_report"])

        with st.expander("View Final JSON"):

            st.json(result["alert"])