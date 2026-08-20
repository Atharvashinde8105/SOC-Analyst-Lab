from textwrap import dedent


def info_card(
    label: str,
    value: str,
    accent: str = "#5B8FF9",
) -> str:
    """Return a compact premium information card."""

    return dedent(
        f"""
        <div class="info-card" style="--accent:{accent};">
        <div class="info-card-label">{label}</div>
        <div class="info-card-value">{value}</div>
        </div>
        """
    ).strip()