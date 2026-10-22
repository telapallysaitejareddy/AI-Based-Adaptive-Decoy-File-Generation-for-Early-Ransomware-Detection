import os
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH


def create_decoy_docx(filepath: str, title: str = "Confidential Strategic Planning & Executive Summary") -> str:
    """
    Generate an authentic, highly realistic Microsoft Word (.docx) decoy document.
    """
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
    doc = Document()

    # Document Header / Notice
    sec = doc.sections[0]
    header = sec.header
    hp = header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hrun = hp.add_run("CONFIDENTIAL - INTERNAL AUDIT USE ONLY")
    hrun.font.size = Pt(8.5)
    hrun.font.color.rgb = RGBColor(180, 50, 50)

    # Document Title
    h1 = doc.add_heading(level=0)
    title_run = h1.add_run(title)
    title_run.font.size = Pt(22)
    title_run.font.bold = True
    title_run.font.color.rgb = RGBColor(20, 45, 95)

    doc.add_paragraph("Document Classification: RESTRICTED LEVEL 4 | Retention: 7 Years")
    doc.add_paragraph(f"Generated for: Enterprise Security & Resource Management\nEffective Date: 2026-Q1")

    doc.add_heading("1. Executive Overview & Scope", level=1)
    doc.add_paragraph(
        "This confidential briefing outlines proprietary organizational infrastructure, "
        "strategic cloud asset deployments, and quarterly financial targets. All figures "
        "and operational metrics contained herein represent sensitive internal assets."
    )

    doc.add_heading("2. Credential Management & Master Keys", level=1)
    doc.add_paragraph(
        "The following operational credentials are provisioned for failover emergency access. "
        "Notice: Do not distribute or transmit via unencrypted communication channels."
    )

    # Add a realistic table
    table = doc.add_table(rows=1, cols=3)
    table.style = 'Table Grid'
    hdr_cells = table.rows[0].cells
    hdr_cells[0].text = "Cluster / System"
    hdr_cells[1].text = "Service Principal"
    hdr_cells[2].text = "Status / Token Vault ID"

    sample_rows = [
        ("AWS-Prod-Database-Master", "svc_oracle_master@enterprise.internal", "VAULT-TOKEN-99428-ACTIVE"),
        ("Azure-ActiveDirectory-Sync", "ad_sync_admin@enterprise.internal", "VAULT-TOKEN-71285-ACTIVE"),
        ("Corporate-Financial-Core", "fin_batch_processor@enterprise.internal", "VAULT-TOKEN-44390-ROTATED"),
    ]

    for sys_name, principal, token in sample_rows:
        row_cells = table.add_row().cells
        row_cells[0].text = sys_name
        row_cells[1].text = principal
        row_cells[2].text = token

    doc.add_heading("3. Regulatory & Compliance Notice", level=1)
    doc.add_paragraph(
        "Unauthorized access, modification, or automated extraction of this document triggers "
        "immediate administrative intrusion tracking under Federal & Enterprise Security Policies."
    )

    doc.save(filepath)
    return os.path.abspath(filepath)
