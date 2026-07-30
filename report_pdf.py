"""
PDF scan report generator for CyberShield AI.
Builds a one-click, professional-looking summary of the most recent scan:
KPI totals, threat-level, and a per-system breakdown table.
"""

from datetime import datetime
from fpdf import FPDF

NAVY = (10, 1, 24)
CYAN = (0, 160, 200)
DANGER = (200, 30, 60)
GREEN = (20, 140, 90)
AMBER = (190, 120, 10)
MUTED = (110, 110, 130)
TEXT = (20, 20, 30)


class ReportPDF(FPDF):

    def header(self):
        self.set_fill_color(*NAVY)
        self.rect(0, 0, self.w, 22, "F")
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 15)
        self.set_xy(10, 6)
        self.cell(0, 10, "CyberShield AI - Scan Report", ln=False)
        self.set_font("Helvetica", "", 9)
        self.set_xy(-70, 8)
        self.cell(60, 6, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), align="R")
        self.ln(20)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(*MUTED)
        self.cell(0, 10, f"Page {self.page_no()}", align="C")


def status_color(status):
    if status == "Threat":
        return DANGER
    if status == "Needs Review":
        return AMBER
    return GREEN


def build_scan_report_pdf(dashboard, systems, source, output_path):
    """
    dashboard: dict with total_records/attack_records/safe_records/accuracy/threat_level
    systems: list of system dicts (name/status/attack/confidence)
    source: string, where this scan's data came from
    output_path: file path to save the PDF to
    """

    pdf = ReportPDF()
    pdf.add_page()

    # ---- Summary section ----
    pdf.set_text_color(*TEXT)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Scan Summary", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*MUTED)
    pdf.cell(0, 6, f"Source: {source or 'N/A'}", ln=True)
    pdf.ln(4)

    kpi_labels = ["Total Records", "Attack Records", "Safe Records", "Threat Level"]
    kpi_values = [
        str(dashboard.get("total_records", 0)),
        str(dashboard.get("attack_records", 0)),
        str(dashboard.get("safe_records", 0)),
        str(dashboard.get("threat_level", "Low")),
    ]

    col_w = (pdf.w - 20) / 4
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*MUTED)
    for label in kpi_labels:
        pdf.cell(col_w, 6, label, border=0, align="L")
    pdf.ln(6)

    pdf.set_font("Helvetica", "B", 14)
    pdf.set_text_color(*TEXT)
    for value in kpi_values:
        pdf.cell(col_w, 10, value, border=0, align="L")
    pdf.ln(14)

    # ---- Systems table ----
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Monitored Systems", ln=True)
    pdf.ln(2)

    headers = ["System", "Status", "Prediction", "Confidence"]
    widths = [40, 35, 60, 40]

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(230, 230, 235)
    pdf.set_text_color(*TEXT)
    for h, w in zip(headers, widths):
        pdf.cell(w, 8, h, border=1, align="C", fill=True)
    pdf.ln()

    pdf.set_font("Helvetica", "", 9)
    for s in systems:
        pdf.cell(widths[0], 7, s["name"], border=1)

        pdf.set_text_color(*status_color(s["status"]))
        pdf.cell(widths[1], 7, s["status"], border=1, align="C")
        pdf.set_text_color(*TEXT)

        pdf.cell(widths[2], 7, s["attack"], border=1)
        pdf.cell(widths[3], 7, f"{s['confidence']}%", border=1, align="C")
        pdf.ln()

    if not systems:
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(*MUTED)
        pdf.cell(0, 8, "No systems in this scan.", ln=True)

    pdf.output(output_path)
    return output_path
