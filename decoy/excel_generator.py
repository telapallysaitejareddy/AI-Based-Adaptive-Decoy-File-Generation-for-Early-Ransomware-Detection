import os
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side


def create_decoy_excel(filepath: str, title: str = "Corporate Payroll & Executive Compensation") -> str:
    """
    Generate an authentic, highly realistic Microsoft Excel (.xlsx) decoy spreadsheet.
    """
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
    wb = openpyxl.Workbook()

    # Sheet 1: Payroll Summary
    ws1 = wb.active
    ws1.title = "Payroll & Compensation 2026"

    # Title Banner
    ws1.merge_cells("A1:G1")
    title_cell = ws1["A1"]
    title_cell.value = title.upper()
    title_cell.font = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
    title_cell.fill = PatternFill(start_color="1F497D", end_color="1F497D", fill_type="solid")
    title_cell.alignment = Alignment(horizontal="center", vertical="center")
    ws1.row_dimensions[1].height = 28

    headers = ["Employee ID", "Full Name", "Department", "Base Salary ($)", "Quarterly Bonus ($)", "Total Comp ($)", "Disbursement Account"]
    for col_idx, header in enumerate(headers, 1):
        cell = ws1.cell(row=2, column=col_idx, value=header)
        cell.font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
        cell.fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
        cell.alignment = Alignment(horizontal="center")

    employees = [
        ("EMP-1082", "Sarah Jenkins", "Executive Management", 245000, 45000, "=D3+E3", "****-****-7819"),
        ("EMP-1145", "David Martinez", "Global Finance", 168000, 22000, "=D4+E4", "****-****-3321"),
        ("EMP-1209", "Aisha Al-Mansoor", "Cyber Operations", 185000, 28000, "=D5+E5", "****-****-9054"),
        ("EMP-1331", "Marcus Vance", "Legal & Compliance", 175000, 25000, "=D6+E6", "****-****-6642"),
        ("EMP-1450", "Elena Rostova", "Cloud Infrastructure", 192000, 31000, "=D7+E7", "****-****-1189"),
    ]

    for row_idx, data in enumerate(employees, 3):
        for col_idx, val in enumerate(data, 1):
            cell = ws1.cell(row=row_idx, column=col_idx, value=val)
            if col_idx in [4, 5, 6] and isinstance(val, (int, float)):
                cell.number_format = '$#,##0'
            cell.alignment = Alignment(horizontal="left" if col_idx in [2, 3] else "center")

    # Summary Row
    sum_row = len(employees) + 3
    ws1.cell(row=sum_row, column=3, value="TOTAL ALLOCATED:").font = Font(bold=True)
    sum_cell = ws1.cell(row=sum_row, column=6, value=f"=SUM(F3:F{sum_row-1})")
    sum_cell.font = Font(bold=True)
    sum_cell.number_format = '$#,##0'

    # Adjust column widths
    for col in ws1.columns:
        max_len = max(len(str(cell.value or '')) for cell in col)
        col_letter = openpyxl.utils.get_column_letter(col[0].column)
        ws1.column_dimensions[col_letter].width = max(max_len + 4, 16)

    # Sheet 2: Banking Vaults
    ws2 = wb.create_sheet(title="Wire Routing & Vaults")
    ws2.append(["Banking Entity", "Routing Transit #", "Swift / BIC", "Vault Allocation Limit"])
    ws2.append(["JPMorgan Chase Institutional", "021000021", "CHASUS33", "$10,000,000"])
    ws2.append(["Goldman Sachs Commercial", "121000247", "GSCOUS33", "$25,000,000"])

    wb.save(filepath)
    return os.path.abspath(filepath)
