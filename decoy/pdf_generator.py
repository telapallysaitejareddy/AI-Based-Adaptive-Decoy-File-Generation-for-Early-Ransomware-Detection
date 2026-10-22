import os

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    HAS_REPORTLAB = True
except (ImportError, Exception):
    HAS_REPORTLAB = False


def _create_pure_python_pdf(filepath: str, title: str = "Quarterly Financial Statements & Tax Disclosures") -> str:
    """
    Generate a 100% standard-compliant PDF (v1.4) in pure Python without third-party C-extensions.
    Guarantees decoy PDF generation when Windows Application Control restricts DLL loading.
    """
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)

    stream_content = f"""BT
/F1 16 Tf
50 720 Td
({title}) Tj
/F2 9 Tf
0 -25 Td
(RESTRICTED CLASSIFICATION - REGULATORY FINANCIAL AUDIT 2026) Tj
/F2 10 Tf
0 -30 Td
(This confidential audit statement summarizes operational revenues, reserves, and liquid assets.) Tj
0 -18 Td
(Asset Allocation Breakdown:) Tj
0 -20 Td
(  - Cash Equivalents & High-Yield Reserves: $31,050,000) Tj
0 -16 Td
(  - Short-Term US Treasury Notes:          $46,500,000) Tj
0 -16 Td
(  - Commercial Paper & Money Market:       $16,000,000) Tj
0 -16 Td
(  - Total Liquid Operating Reserves:       $93,550,000) Tj
0 -30 Td
(Notice: File integrity is verified with continuous cryptographic SHA256 hashing.) Tj
ET
"""
    stream_bytes = stream_content.encode("latin-1")
    stream_len = len(stream_bytes)

    objects = [
        # Obj 1: Catalog
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        # Obj 2: Pages
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        # Obj 3: Page
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources 4 0 R /MediaBox [0 0 612 792] /Contents 5 0 R >>\nendobj\n",
        # Obj 4: Resources / Fonts
        b"4 0 obj\n<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> /F2 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>\nendobj\n",
        # Obj 5: Contents
        f"5 0 obj\n<< /Length {stream_len} >>\nstream\n".encode("latin-1") + stream_bytes + b"\nendstream\nendobj\n"
    ]

    header = b"%PDF-1.4\n"
    offsets = []
    current_offset = len(header)

    body = b""
    for obj in objects:
        offsets.append(current_offset)
        body += obj
        current_offset += len(obj)

    xref_offset = len(header) + len(body)
    xref = f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("latin-1")
    for off in offsets:
        xref += f"{off:010d} 00000 n \n".encode("latin-1")

    trailer = f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("latin-1")

    with open(filepath, "wb") as f:
        f.write(header + body + xref + trailer)

    return os.path.abspath(filepath)


def create_decoy_pdf(filepath: str, title: str = "Quarterly Financial Statements & Tax Disclosures") -> str:
    """
    Generate an authentic, highly realistic PDF (.pdf) decoy document.
    """
    if HAS_REPORTLAB:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
            doc = SimpleDocTemplate(
                filepath,
                pagesize=letter,
                rightMargin=45,
                leftMargin=45,
                topMargin=45,
                bottomMargin=45
            )
            styles = getSampleStyleSheet()
            story = []

            tag_style = ParagraphStyle(
                'ConfidentialTag',
                parent=styles['Normal'],
                fontName='Helvetica-Bold',
                fontSize=9,
                textColor=colors.HexColor('#B22222'),
                alignment=2
            )
            story.append(Paragraph("STRICTLY CONFIDENTIAL // RESTRICTED ACCESS", tag_style))
            story.append(Spacer(1, 15))

            title_style = ParagraphStyle(
                'DecoyTitle',
                parent=styles['Title'],
                fontName='Helvetica-Bold',
                fontSize=18,
                leading=22,
                textColor=colors.HexColor('#0F2A4A'),
                alignment=0
            )
            story.append(Paragraph(title, title_style))
            story.append(Spacer(1, 10))

            meta_style = ParagraphStyle(
                'DecoyMeta',
                parent=styles['Normal'],
                fontName='Helvetica-Oblique',
                fontSize=10,
                textColor=colors.gray
            )
            story.append(Paragraph("Filing Year: 2025-2026 | Audit Status: Certified Unqualified Opinion", meta_style))
            story.append(Spacer(1, 15))

            body_style = ParagraphStyle(
                'DecoyBody',
                parent=styles['Normal'],
                fontName='Helvetica',
                fontSize=10.5,
                leading=14,
                textColor=colors.HexColor('#222222')
            )
            story.append(Paragraph(
                "This regulatory financial audit statement has been compiled in accordance with standard "
                "Generally Accepted Accounting Principles (GAAP). It summarizes all operating revenues, "
                "treasury reserve holdings, and accounts payable across enterprise divisions.",
                body_style
            ))
            story.append(Spacer(1, 15))

            table_data = [
                ["Asset Class", "Q1 Allocation ($)", "Q2 Allocation ($)", "YTD Balance ($)"],
                ["Cash Equivalents & High-Yield Reserves", "14,250,000", "16,800,000", "31,050,000"],
                ["Short-Term Treasury Bills", "22,500,000", "24,000,000", "46,500,000"],
                ["Commercial Paper & Money Market", "8,100,000", "7,900,000", "16,000,000"],
                ["Restricted Operational Escrow", "5,000,000", "5,000,000", "10,000,000"],
                ["Total Liquid Reserves", "$49,850,000", "$53,700,000", "$103,550,000"],
            ]

            t = Table(table_data, colWidths=[200, 110, 110, 110])
            t.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1B365D')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('ALIGN', (0, 1), (0, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ('BACKGROUND', (0, -1), (-1, -1), colors.HexColor('#EAEAEA')),
                ('FONTNAME', (0, -1), (-1, -1), 'Helvetica-Bold'),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#D0D0D0')),
            ]))

            story.append(t)
            doc.build(story)
            return os.path.abspath(filepath)
        except Exception:
            return _create_pure_python_pdf(filepath, title=title)
    else:
        return _create_pure_python_pdf(filepath, title=title)
