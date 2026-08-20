from typing import Optional
from textwrap import dedent

import streamlit as st


def render_hero() -> None:
    """Render the premium application hero."""

    hero_html = dedent(
        """
        <div class="soc-hero">
        <div class="soc-hero-badge">SECURITY OPERATIONS</div>
        <h1>SOC AI Triage Platform</h1>
        <p>AI-assisted security investigation, threat intelligence, detection engineering, and incident response in one workspace.</p>
        <div class="soc-hero-status">
        <span class="status-pill status-green">● Pipeline Ready</span>
        <span class="status-pill status-blue">● Local AI</span>
        <span class="status-pill status-purple">● Threat Intel Enabled</span>
        </div>
        </div>
        """
    ).strip()

    st.markdown(
        hero_html,
        unsafe_allow_html=True,
    )


def render_demo_alerts() -> Optional[str]:
    """Render sample investigation cards."""

    section_html = dedent(
        """
        <div class="soc-section-label">TRY SAMPLE INVESTIGATIONS</div>
        """
    ).strip()

    st.markdown(
        section_html,
        unsafe_allow_html=True,
    )

    col1, col2, col3 = st.columns(3)

    selected_alert = None

    with col1:
        powershell_html = dedent(
            """
            <div class="demo-card">
            <div class="demo-icon">⚡</div>
            <div class="demo-title">Encoded PowerShell</div>
            <div class="demo-description">
            Office application launches hidden encoded PowerShell
            and retrieves remote content.
            </div>
            </div>
            """
        ).strip()

        st.markdown(
            powershell_html,
            unsafe_allow_html=True,
        )

        if st.button(
            "Investigate PowerShell",
            key="demo_powershell",
            width="stretch",
        ):
            selected_alert = (
                "alerts/encoded_powershell.json"
            )

    with col2:
        brute_force_html = dedent(
            """
            <div class="demo-card">
            <div class="demo-icon">🔐</div>
            <div class="demo-title">Brute Force Login</div>
            <div class="demo-description">
            Multiple failed RDP authentication attempts
            against a corporate user.
            </div>
            </div>
            """
        ).strip()

        st.markdown(
            brute_force_html,
            unsafe_allow_html=True,
        )

        if st.button(
            "Investigate Brute Force",
            key="demo_bruteforce",
            width="stretch",
        ):
            selected_alert = (
                "alerts/brute_force_login.json"
            )

    with col3:
        phishing_html = dedent(
            """
            <div class="demo-card">
            <div class="demo-icon">✉️</div>
            <div class="demo-title">Phishing Email</div>
            <div class="demo-description">
            Suspicious attachment and embedded URL
            delivered through email.
            </div>
            </div>
            """
        ).strip()

        st.markdown(
            phishing_html,
            unsafe_allow_html=True,
        )

        if st.button(
            "Investigate Phishing",
            key="demo_phishing",
            width="stretch",
        ):
            selected_alert = (
                "alerts/phishing_email.json"
            )

    return selected_alert