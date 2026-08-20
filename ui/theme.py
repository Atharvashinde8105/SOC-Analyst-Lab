from pathlib import Path
import streamlit as st


def load_theme():
    """
    Loads the global CSS theme for the application.
    """

    css_path = (
        Path(__file__).parent
        / "styles.css"
    )

    if css_path.exists():
        with open(
            css_path,
            "r",
            encoding="utf-8",
        ) as css:
            st.markdown(
                f"<style>{css.read()}</style>",
                unsafe_allow_html=True,
            )