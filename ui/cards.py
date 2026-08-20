from typing import Optional
from textwrap import dedent


def metric_card(
    title: str,
    value: str,
    icon: str,
    accent: str,
    subtitle: Optional[str] = None,
) -> str:
    """Return a premium SOC metric card."""

    subtitle_html = ""

    if subtitle:
        subtitle_html = (
            f'<div class="metric-subtitle">{subtitle}</div>'
        )

    return dedent(
        f"""
        <div class="metric-card" style="--accent:{accent};">
        <div class="metric-top">
        <div class="metric-icon">{icon}</div>
        <div class="metric-title">{title}</div>
        </div>
        <div class="metric-value">{value}</div>
        {subtitle_html}
        <div class="metric-glow"></div>
        </div>
        """
    ).strip()