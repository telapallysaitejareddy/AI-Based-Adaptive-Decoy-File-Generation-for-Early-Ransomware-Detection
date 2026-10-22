import os
from typing import List, Dict, Any, Optional

from ai.name_generator import adapt_to_directory, generate_lure_names
from ai.kmeans_model import DirectoryRiskClusterer
from decoy.docx_generator import create_decoy_docx
from decoy.excel_generator import create_decoy_excel
from decoy.pdf_generator import create_decoy_pdf
from decoy.image_generator import create_decoy_image
from forensic.hashing import register_decoy, load_registry, save_registry
from forensic.timeline import record_timeline_event


def create_decoy_text(filepath: str, title: str = "Root Credentials & Master API Secrets") -> str:
    """Fallback generator for plain text credentials/keys."""
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
    content = f"""# {title.upper()}
# RESTRICTED ACCESS - SYSTEM RECOVERY ARCHIVE
# GENERATED: 2026-Q1

[AWS_PRODUCTION_CREDENTIALS]
AWS_ACCESS_KEY_ID = AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_DEFAULT_REGION = us-east-1

[DATABASE_MASTER_URL]
DB_PRIMARY_URL = postgresql://admin:P%40ssw0rd2026%21@db-cluster.enterprise.internal:5432/core_production

[SSH_MASTER_KEY_VAULT]
KEY_FINGERPRINT = SHA256:7mN4sB2xZ1qR8yE5vW0pL3kJ6hT9gF1dC4aX8uZ3yQ
VAULT_PASSPHRASE = Ent3rpr!se-M@st3r-2026-S3cur3
"""
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)
    return os.path.abspath(filepath)


def generate_single_decoy(filepath: str, category: str = "general") -> Optional[Dict[str, Any]]:
    """
    Generate a single decoy file based on its extension, and register baseline hash/entropy.
    """
    _, ext = os.path.splitext(filepath.lower())
    norm_path = os.path.abspath(filepath)
    title = os.path.splitext(os.path.basename(filepath))[0].replace("_", " ").title()

    try:
        if ext == ".docx":
            create_decoy_docx(norm_path, title=title)
        elif ext in [".xlsx", ".xls"]:
            create_decoy_excel(norm_path, title=title)
        elif ext == ".pdf":
            create_decoy_pdf(norm_path, title=title)
        elif ext in [".png", ".jpg", ".jpeg"]:
            create_decoy_image(norm_path, title=title)
        elif ext == ".txt":
            create_decoy_text(norm_path, title=title)
        else:
            # Default to text
            create_decoy_text(norm_path, title=title)

        record = register_decoy(norm_path, file_type=ext.lstrip("."), category=category)
        return record
    except Exception as e:
        print(f"[DECOY GENERATION ERROR] Could not create {filepath}: {e}")
        return None


def deploy_decoys_to_directory(directory_path: str, count: Optional[int] = None) -> List[Dict[str, Any]]:
    """
    Deploy an adaptive set of decoy honeypot files to a specific directory.
    Uses AI name generation and directory risk assessment.
    """
    os.makedirs(directory_path, exist_ok=True)
    clusterer = DirectoryRiskClusterer()
    assessment = clusterer.assess_directory(directory_path)

    target_count = count if count is not None else assessment["recommended_decoys"]
    lures = adapt_to_directory(directory_path, count=target_count)

    deployed = []
    for lure in lures:
        filepath = os.path.join(directory_path, lure["filename"])
        # Avoid overwriting regular non-decoy files
        if os.path.exists(filepath):
            continue

        record = generate_single_decoy(filepath, category=lure["category"])
        if record:
            deployed.append(record)

    record_timeline_event(
        event_type="DECOYS_DEPLOYED",
        severity="INFO",
        description=f"Deployed {len(deployed)} adaptive decoy files to {directory_path}",
        details={
            "directory": directory_path,
            "risk_priority": assessment["risk_priority"],
            "count": len(deployed),
            "files": [d["filename"] for d in deployed]
        }
    )

    return deployed


def deploy_default_decoys(base_dirs: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """
    Deploy decoys to default standard sensitive directories (e.g. project test folder, user documents).
    """
    if base_dirs is None:
        user_home = os.environ.get("USERPROFILE", os.path.expanduser("~"))
        base_dirs = [
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "test_environment"),
            os.path.join(user_home, "Documents", "Sensitive_Work"),
            os.path.join(user_home, "Desktop", "Confidential_Archive")
        ]

    all_deployed = []
    for d in base_dirs:
        try:
            records = deploy_decoys_to_directory(d)
            all_deployed.extend(records)
        except Exception as e:
            print(f"[DEPLOY WARNING] Could not deploy to {d}: {e}")

    return all_deployed


def remove_all_decoys() -> int:
    """
    Safely delete all deployed decoy files recorded in the registry and clear registry.
    """
    registry = load_registry()
    removed_count = 0
    for path in list(registry.keys()):
        if os.path.exists(path):
            try:
                os.remove(path)
                removed_count += 1
            except Exception as e:
                print(f"[CLEANUP ERROR] Could not remove {path}: {e}")

    save_registry({})
    record_timeline_event(
        event_type="DECOYS_CLEANED",
        severity="INFO",
        description=f"Removed {removed_count} decoy files from the system"
    )
    return removed_count
