import json
from pathlib import Path
from typing import Any, Optional
import re
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import (
    ParagraphStyle,
    getSampleStyleSheet,
)
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def safe_text(
    value: Any,
    default: str = "Unknown",
) -> str:
    """Convert values into safe display text."""

    if value is None:
        return default

    value = str(value).strip()

    if not value:
        return default

    return value


def build_styles() -> dict[str, ParagraphStyle]:
    """Create report styles."""

    styles = getSampleStyleSheet()

    return {
        "title": ParagraphStyle(
            "ReportTitle",
            parent=styles["Title"],
            fontSize=20,
            leading=24,
            alignment=TA_CENTER,
            spaceAfter=16,
        ),
        "subtitle": ParagraphStyle(
            "Subtitle",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
            alignment=TA_CENTER,
            textColor=colors.HexColor(
                "#555555"
            ),
            spaceAfter=20,
        ),
        "heading": ParagraphStyle(
            "SectionHeading",
            parent=styles["Heading2"],
            fontSize=14,
            leading=18,
            spaceBefore=12,
            spaceAfter=8,
            textColor=colors.HexColor(
                "#111827"
            ),
        ),
        "subheading": ParagraphStyle(
            "SubHeading",
            parent=styles["Heading3"],
            fontSize=11,
            leading=14,
            spaceBefore=8,
            spaceAfter=5,
        ),
        "body": ParagraphStyle(
            "Body",
            parent=styles["BodyText"],
            fontSize=9,
            leading=13,
            spaceAfter=6,
        ),
        "small": ParagraphStyle(
            "Small",
            parent=styles["BodyText"],
            fontSize=8,
            leading=11,
        ),
        "code": ParagraphStyle(
            "Code",
            parent=styles["Code"],
            fontSize=7,
            leading=9,
            leftIndent=8,
            rightIndent=8,
            spaceAfter=8,
        ),
    }


def add_table(
    story: list,
    rows: list[list[Any]],
    widths: Optional[list[float]] = None,
) -> None:
    """Add a formatted table to the report."""

    table = Table(
        rows,
        colWidths=widths,
        repeatRows=1,
    )

    table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor(
                        "#E5E7EB"
                    ),
                ),
                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor(
                        "#111827"
                    ),
                ),
                (
                    "FONTNAME",
                    (0, 0),
                    (-1, 0),
                    "Helvetica-Bold",
                ),
                (
                    "FONTNAME",
                    (0, 1),
                    (-1, -1),
                    "Helvetica",
                ),
                (
                    "FONTSIZE",
                    (0, 0),
                    (-1, -1),
                    8,
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    colors.HexColor(
                        "#D1D5DB"
                    ),
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP",
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    6,
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    6,
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    5,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    5,
                ),
            ]
        )
    )

    story.append(table)
    story.append(
        Spacer(
            1,
            0.12 * inch,
        )
    )


def read_detection(
    alert_id: str,
    detection_type: str,
) -> Optional[str]:
    """Read a saved detection artifact."""

    extension_map = {
        "sigma": ".yml",
        "splunk": ".spl",
        "kql": ".kql",
    }

    folder_map = {
        "sigma": "sigma",
        "splunk": "splunk",
        "kql": "kql",
    }

    extension = extension_map.get(
        detection_type
    )

    folder = folder_map.get(
        detection_type
    )

    if not extension or not folder:
        return None

    safe_alert_id = alert_id.replace(
        "/",
        "_",
    )

    file_path = Path(
        f"detections/{folder}/"
        f"{safe_alert_id}_{detection_type}"
        f"{extension}"
    )

    if not file_path.exists():
        return None

    return file_path.read_text(
        encoding="utf-8"
    )

def add_markdown_like_report(
    story: list,
    text: str,
    styles: dict[str, ParagraphStyle],
) -> None:
    """
    Render simple Markdown-like AI report text cleanly
    inside the PDF.
    """

    lines = text.splitlines()

    for raw_line in lines:
        line = raw_line.strip()

        if not line:
            story.append(
                Spacer(
                    1,
                    0.05 * inch,
                )
            )
            continue

        numbered_heading = re.match(
            r"^\d+\.\s+\*\*(.+?)\*\*$",
            line,
        )

        if numbered_heading:
            story.append(
                Paragraph(
                    numbered_heading.group(1),
                    styles["subheading"],
                )
            )
            continue

        bold_heading = re.match(
            r"^\*\*(.+?)\*\*$",
            line,
        )

        if bold_heading:
            story.append(
                Paragraph(
                    bold_heading.group(1),
                    styles["subheading"],
                )
            )
            continue

        if line.startswith("- "):
            cleaned = line[2:]

            cleaned = re.sub(
                r"\*\*(.+?)\*\*",
                r"<b>\1</b>",
                cleaned,
            )

            cleaned = re.sub(
                r"`(.+?)`",
                r"<font name='Courier'>\1</font>",
                cleaned,
            )

            story.append(
                Paragraph(
                    f"• {cleaned}",
                    styles["body"],
                )
            )
            continue

        cleaned = re.sub(
            r"\*\*(.+?)\*\*",
            r"<b>\1</b>",
            line,
        )

        cleaned = re.sub(
            r"`(.+?)`",
            r"<font name='Courier'>\1</font>",
            cleaned,
        )

        story.append(
            Paragraph(
                cleaned,
                styles["body"],
            )
        )

def create_incident_pdf(
    alert: dict[str, Any],
    case: Optional[dict[str, Any]],
    ai_report: Optional[str],
    output_path: Path,
) -> Path:
    """Generate a SOC incident investigation PDF."""

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    styles = build_styles()

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        rightMargin=0.55 * inch,
        leftMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title="SOC AI Triage Incident Report",
        author="SOC AI Triage Platform",
    )

    story = []

    alert_id = safe_text(
        alert.get("alert_id")
    )

    alert_title = safe_text(
        alert.get("alert_title")
    )

    enrichment = alert.get(
        "enrichment",
        {},
    )

    risk_level = safe_text(
        enrichment.get(
            "calculated_risk_level"
        )
    )

    risk_score = safe_text(
        enrichment.get(
            "calculated_risk_score",
            0,
        )
    )

    # -------------------------------------------------
    # TITLE
    # -------------------------------------------------

    story.append(
        Paragraph(
            "SOC AI Triage Platform",
            styles["title"],
        )
    )

    story.append(
        Paragraph(
            "Incident Investigation Report",
            styles["subtitle"],
        )
    )

    story.append(
        Paragraph(
            alert_title,
            styles["heading"],
        )
    )

    # -------------------------------------------------
    # CASE SUMMARY
    # -------------------------------------------------

    story.append(
        Paragraph(
            "Case Summary",
            styles["heading"],
        )
    )

    case_data = case or {}

    summary_rows = [
        [
            "Field",
            "Value",
        ],
        [
            "Case ID",
            safe_text(
                case_data.get(
                    "case_id"
                ),
                "Not Assigned",
            ),
        ],
        [
            "Alert ID",
            alert_id,
        ],
        [
            "Status",
            safe_text(
                case_data.get(
                    "status"
                ),
                "Open",
            ),
        ],
        [
            "Priority",
            safe_text(
                case_data.get(
                    "priority"
                ),
                "Unknown",
            ),
        ],
        [
            "Assigned Analyst",
            safe_text(
                case_data.get(
                    "assigned_to"
                ),
                "Unassigned",
            ),
        ],
        [
            "Risk Level",
            risk_level,
        ],
        [
            "Risk Score",
            f"{risk_score}/100",
        ],
        [
            "Created",
            safe_text(
                case_data.get(
                    "created"
                )
            ),
        ],
        [
            "Last Updated",
            safe_text(
                case_data.get(
                    "last_updated"
                )
            ),
        ],
    ]

    add_table(
        story,
        summary_rows,
        [
            1.6 * inch,
            5.6 * inch,
        ],
    )

    # -------------------------------------------------
    # EXECUTIVE / AI SUMMARY
    # -------------------------------------------------

    story.append(
        Paragraph(
            "Investigation Summary",
            styles["heading"],
        )
    )

    if ai_report:
        add_markdown_like_report(
            story,
            ai_report,
            styles,
        )
    else:
        story.append(
            Paragraph(
                "No AI investigation summary is available.",
                styles["body"],
            )
        )   
   

    # -------------------------------------------------
    # ALERT CONTEXT
    # -------------------------------------------------

    story.append(
        Paragraph(
            "Alert Context",
            styles["heading"],
        )
    )

    user = alert.get(
        "user",
        {},
    )

    device = alert.get(
        "device",
        {},
    )

    process = alert.get(
        "process",
        {},
    )

    context_rows = [
        [
            "Field",
            "Value",
        ],
        [
            "Source",
            safe_text(
                alert.get(
                    "alert_source"
                )
            ),
        ],
        [
            "Severity",
            safe_text(
                alert.get(
                    "severity"
                )
            ),
        ],
        [
            "Timestamp",
            safe_text(
                alert.get(
                    "timestamp"
                )
            ),
        ],
        [
            "User",
            safe_text(
                user.get(
                    "username"
                )
            ),
        ],
        [
            "Department",
            safe_text(
                user.get(
                    "department"
                )
            ),
        ],
        [
            "Hostname",
            safe_text(
                device.get(
                    "hostname"
                )
            ),
        ],
        [
            "Operating System",
            safe_text(
                device.get(
                    "operating_system"
                )
            ),
        ],
        [
            "Internal IP",
            safe_text(
                device.get(
                    "internal_ip"
                )
            ),
        ],
    ]

    process_name = process.get(
        "process_name"
    )

    if (
        process_name
        and process_name != "Unknown"
    ):
        context_rows.extend(
            [
                [
                    "Process",
                    safe_text(
                        process_name
                    ),
                ],
                [
                    "Parent Process",
                    safe_text(
                        process.get(
                            "parent_process"
                        )
                    ),
                ],
                [
                    "Command Line",
                    safe_text(
                        process.get(
                            "command_line"
                        )
                    ),
                ],
            ]
        )

    add_table(
        story,
        context_rows,
        [
            1.6 * inch,
            5.6 * inch,
        ],
    )

    # -------------------------------------------------
    # RISK REASONS
    # -------------------------------------------------

    story.append(
        Paragraph(
            "Risk Analysis",
            styles["heading"],
        )
    )

    risk_reasons = enrichment.get(
        "risk_reasons",
        [],
    )

    if risk_reasons:
        for reason in risk_reasons:
            story.append(
                Paragraph(
                    f"- {safe_text(reason)}",
                    styles["body"],
                )
            )
    else:
        story.append(
            Paragraph(
                "No risk reasons were recorded.",
                styles["body"],
            )
        )

    # -------------------------------------------------
    # MITRE
    # -------------------------------------------------

    story.append(
        Paragraph(
            "MITRE ATT&CK",
            styles["heading"],
        )
    )

    techniques = alert.get(
        "verified_mitre_attack",
        [],
    )

    if techniques:
        mitre_rows = [
            [
                "Technique",
                "Name",
                "Reason",
            ]
        ]

        for technique in techniques:
            mitre_rows.append(
                [
                    safe_text(
                        technique.get(
                            "technique_id"
                        )
                    ),
                    safe_text(
                        technique.get(
                            "technique_name"
                        )
                    ),
                    safe_text(
                        technique.get(
                            "reason"
                        )
                    ),
                ]
            )

        add_table(
            story,
            mitre_rows,
            [
                1.1 * inch,
                2.1 * inch,
                4.0 * inch,
            ],
        )

    else:
        story.append(
            Paragraph(
                "No verified MITRE ATT&CK techniques were mapped.",
                styles["body"],
            )
        )

    # -------------------------------------------------
    # IOCs
    # -------------------------------------------------

    story.append(
        Paragraph(
            "Indicators of Compromise",
            styles["heading"],
        )
    )

    iocs = alert.get(
        "extracted_iocs",
        {},
    )

    ioc_rows = [
        [
            "IOC Type",
            "Value",
        ]
    ]

    for category, values in iocs.items():
        if not isinstance(
            values,
            list,
        ):
            continue

        for value in values:
            ioc_rows.append(
                [
                    category.replace(
                        "_",
                        " ",
                    ).title(),
                    safe_text(value),
                ]
            )

    if len(ioc_rows) > 1:
        add_table(
            story,
            ioc_rows,
            [
                1.6 * inch,
                5.6 * inch,
            ],
        )
    else:
        story.append(
            Paragraph(
                "No indicators were extracted.",
                styles["body"],
            )
        )

    # -------------------------------------------------
    # THREAT INTELLIGENCE
    # -------------------------------------------------

    story.append(
        Paragraph(
            "Threat Intelligence",
            styles["heading"],
        )
    )

    threat_intel = alert.get(
        "threat_intelligence",
        [],
    )

    if threat_intel:
        intel_rows = [
            [
                "Indicator",
                "Type",
                "Classification",
                "External Status",
            ]
        ]

        for item in threat_intel:
            external = item.get(
                "external_reputation",
                {},
            )

            intel_rows.append(
                [
                    safe_text(
                        item.get(
                            "value"
                        )
                    ),
                    safe_text(
                        item.get(
                            "type"
                        )
                    ),
                    safe_text(
                        item.get(
                            "classification",
                            item.get(
                                "hostname",
                                "N/A",
                            ),
                        )
                    ),
                    safe_text(
                        external.get(
                            "status"
                        ),
                        "Not Checked",
                    ),
                ]
            )

        add_table(
            story,
            intel_rows,
            [
                2.8 * inch,
                0.8 * inch,
                1.5 * inch,
                2.1 * inch,
            ],
        )

    else:
        story.append(
            Paragraph(
                "No threat intelligence enrichment is available.",
                styles["body"],
            )
        )

    # -------------------------------------------------
    # TIMELINE
    # -------------------------------------------------

    story.append(
        Paragraph(
            "Incident Timeline",
            styles["heading"],
        )
    )

    timeline = alert.get(
        "timeline",
        [],
    )

    if timeline:
        timeline_rows = [
            [
                "Time",
                "Event",
                "Details",
            ]
        ]

        for event in timeline:
            timeline_rows.append(
                [
                    safe_text(
                        event.get(
                            "time"
                        )
                    ),
                    safe_text(
                        event.get(
                            "event"
                        )
                    ),
                    safe_text(
                        event.get(
                            "details"
                        )
                    ),
                ]
            )

        add_table(
            story,
            timeline_rows,
            [
                1.6 * inch,
                1.8 * inch,
                3.8 * inch,
            ],
        )

    else:
        story.append(
            Paragraph(
                "No timeline events were recorded.",
                styles["body"],
            )
        )

    # -------------------------------------------------
    # ANALYST NOTES
    # -------------------------------------------------

    story.append(
        Paragraph(
            "Analyst Notes",
            styles["heading"],
        )
    )

    notes = case_data.get(
        "notes",
        [],
    )

    if notes:
        for note in notes:
            story.append(
                Paragraph(
                    (
                        f"<b>{safe_text(note.get('time'))}</b>"
                        f"<br/>{safe_text(note.get('note'))}"
                    ),
                    styles["body"],
                )
            )
    else:
        story.append(
            Paragraph(
                "No analyst notes have been added.",
                styles["body"],
            )
        )

    # -------------------------------------------------
    # DETECTION ENGINEERING
    # -------------------------------------------------

    story.append(
        PageBreak()
    )

    story.append(
        Paragraph(
            "Detection Engineering",
            styles["heading"],
        )
    )

    detections = [
        (
            "Sigma Rule",
            "sigma",
        ),
        (
            "Splunk SPL",
            "splunk",
        ),
        (
            "Microsoft Defender KQL",
            "kql",
        ),
    ]

    for title, detection_type in detections:
        content = read_detection(
            alert_id,
            detection_type,
        )

        story.append(
            Paragraph(
                title,
                styles["subheading"],
            )
        )

        if content:
            escaped_content = (
                content
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\n", "<br/>")
                .replace(" ", "&nbsp;")
            )

            story.append(
                Paragraph(
                    escaped_content,
                    styles["code"],
                )
            )

        else:
            story.append(
                Paragraph(
                    (
                        f"No {title} artifact "
                        "was available for this alert."
                    ),
                    styles["body"],
                )
            )

    # -------------------------------------------------
    # DISCLAIMER
    # -------------------------------------------------

    story.append(
        Spacer(
            1,
            0.2 * inch,
        )
    )

    story.append(
        Paragraph(
            (
                "<b>Analyst Review Notice:</b> "
                "AI-generated analysis and detection content "
                "are analyst-assistance artifacts. "
                "Deterministic evidence and validated telemetry "
                "should take priority before production action."
            ),
            styles["small"],
        )
    )

    document.build(
        story
    )

    return output_path


if __name__ == "__main__":
    alert_path = Path(
        "reports/pipeline_output/final_analysis.json"
    )

    if not alert_path.exists():
        print(
            "No investigation found. "
            "Run pipeline.py first."
        )
        raise SystemExit(1)

    with alert_path.open(
        "r",
        encoding="utf-8",
    ) as file:
        alert = json.load(file)

    alert_id = str(
        alert.get(
            "alert_id",
            "UNKNOWN",
        )
    )

    case = None

    cases_directory = Path(
        "cases"
    )

    if cases_directory.exists():
        for case_file in cases_directory.glob(
            "CASE-*.json"
        ):
            try:
                with case_file.open(
                    "r",
                    encoding="utf-8",
                ) as file:
                    candidate = json.load(
                        file
                    )

                if (
                    candidate.get(
                        "alert_id"
                    )
                    == alert_id
                ):
                    case = candidate
                    break

            except (
                json.JSONDecodeError,
                OSError,
            ):
                continue

    ai_report_path = Path(
        "reports/pipeline_output/"
        "ai_soc_report.txt"
    )

    ai_report = None

    if ai_report_path.exists():
        ai_report = (
            ai_report_path.read_text(
                encoding="utf-8"
            )
        )

    output_path = Path(
        "reports/incident_reports/"
        f"{alert_id}_incident_report.pdf"
    )

    create_incident_pdf(
        alert=alert,
        case=case,
        ai_report=ai_report,
        output_path=output_path,
    )

    print(
        "\nINCIDENT REPORT GENERATED"
    )

    print("=" * 60)

    print(
        output_path.resolve()
    )