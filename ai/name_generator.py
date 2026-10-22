import os
import random
from typing import List, Dict, Any, Optional

# Lure Categories and realistic title fragments
LURE_TEMPLATES = {
    "credentials": [
        "passwords_backup", "vpn_credentials", "root_access_keys",
        "api_secrets_prod", "server_logins", "database_connection_strings",
        "cloud_master_keys", "admin_credentials_2026"
    ],
    "financial": [
        "company_payroll_q3", "annual_tax_return_2025", "financial_audit_final",
        "wire_transfer_instructions", "banking_statements_oct", "balance_sheet_2026",
        "client_billing_records", "budget_forecast_q4"
    ],
    "confidential": [
        "confidential_executive_minutes", "strategic_merger_evaluation", "non_disclosure_agreement_signed",
        "customer_credit_cards_raw", "intellectual_property_draft", "internal_investigation_report",
        "source_code_archive_keys", "employee_ssn_records"
    ],
    "operations": [
        "system_recovery_keys", "quarterly_performance_review", "network_topology_map",
        "active_directory_backup", "client_contracts_sealed", "client_nda_agreements"
    ]
}

# Prefixes that place files at alphabetical extremes to catch early directory traversal
EARLY_TRAVERSAL_PREFIXES = ["!00_", "!_", "00_", "AAA_"]
LATE_TRAVERSAL_PREFIXES = ["~zzz_", "zzz_", "zz_"]


def generate_lure_names(
    count: int = 5,
    extensions: Optional[List[str]] = None,
    include_alphabetical_traps: bool = True
) -> List[Dict[str, str]]:
    """
    Generate realistic, high-enticement decoy file names.
    Includes forward and reverse alphabetical traps to catch ransomware directory traversal early.
    """
    if extensions is None:
        extensions = [".docx", ".xlsx", ".pdf", ".png", ".txt"]

    categories = list(LURE_TEMPLATES.keys())
    generated = []
    used_names = set()

    for i in range(count):
        cat = random.choice(categories)
        base = random.choice(LURE_TEMPLATES[cat])
        ext = random.choice(extensions)

        # Apply traversal traps
        if include_alphabetical_traps:
            if i == 0:
                prefix = random.choice(EARLY_TRAVERSAL_PREFIXES)
            elif i == count - 1:
                prefix = random.choice(LATE_TRAVERSAL_PREFIXES)
            else:
                prefix = ""
        else:
            prefix = ""

        filename = f"{prefix}{base}{ext}"
        while filename in used_names:
            extra = random.randint(10, 99)
            filename = f"{prefix}{base}_{extra}{ext}"

        used_names.add(filename)
        generated.append({
            "filename": filename,
            "category": cat,
            "extension": ext,
            "is_trap": bool(prefix)
        })

    return generated


def adapt_to_directory(directory_path: str, count: int = 4) -> List[Dict[str, str]]:
    """
    Adaptively choose decoy names and extensions based on the existing directory's files.
    """
    if not os.path.exists(directory_path):
        return generate_lure_names(count)

    try:
        existing_files = [f for f in os.listdir(directory_path) if os.path.isfile(os.path.join(directory_path, f))]
    except Exception:
        existing_files = []

    ext_counts: Dict[str, int] = {}
    for f in existing_files:
        _, ext = os.path.splitext(f.lower())
        if ext in [".docx", ".xlsx", ".pdf", ".png", ".jpg", ".txt"]:
            ext_counts[ext] = ext_counts.get(ext, 0) + 1

    # If the folder has specific types, bias decoy generation toward them
    popular_exts = sorted(ext_counts, key=ext_counts.get, reverse=True) if ext_counts else [".docx", ".xlsx", ".pdf"]
    if not popular_exts:
        popular_exts = [".docx", ".xlsx", ".pdf", ".txt"]

    return generate_lure_names(count, extensions=popular_exts, include_alphabetical_traps=True)
