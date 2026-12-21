"""Flask routes for the Decoy File Manager."""

from contextlib import closing
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from flask import Blueprint, abort, render_template, request, session

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from decoy.deletion_manager import (
    connect_db,
    delete_multiple_decoys,
    get_decoys,
    initialize_audit_table,
    validate_decoy_path,
    write_audit,
)

decoy_manager_bp = Blueprint(
    "decoy_manager",
    __name__,
    url_prefix="/decoy-manager"
)

DEFAULT_AGE_CONDITION = "exact"
DEFAULT_AGE_DAYS = 45
VALID_AGE_CONDITIONS = {"older", "newer", "exact"}


def get_csrf_token():
    """Return or create a cryptographically secure per-session CSRF token."""
    token = session.get("csrf_token")
    if not token or not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_same_origin(req):
    """Verify Origin or Referer header matches the request host when present."""
    expected = urlsplit(req.host_url)
    expected_origin = (expected.scheme.casefold(), expected.netloc.casefold())

    origin = req.headers.get("Origin")
    if origin:
        parsed = urlsplit(origin)
        if not parsed.scheme or not parsed.netloc:
            return False
        if (parsed.scheme.casefold(), parsed.netloc.casefold()) != expected_origin:
            return False

    referer = req.headers.get("Referer")
    if referer:
        parsed = urlsplit(referer)
        if not parsed.scheme or not parsed.netloc:
            return False
        if (parsed.scheme.casefold(), parsed.netloc.casefold()) != expected_origin:
            return False

    return True


def validate_csrf_request(req):
    """Enforce same-origin headers and constant-time CSRF token comparison."""
    if not validate_same_origin(req):
        abort(403, description="Cross-origin POST request rejected.")

    expected_token = session.get("csrf_token")
    submitted_token = req.form.get("csrf_token", "")
    if (
        not isinstance(expected_token, str)
        or not expected_token
        or not isinstance(submitted_token, str)
        or not submitted_token
        or not secrets.compare_digest(expected_token, submitted_token)
    ):
        abort(403, description="Missing or invalid CSRF token.")


def calculate_decoy_age_days(created_at, now=None):
    """Return whole elapsed days since created_at (UTC), or None if unparseable."""
    if not created_at:
        return None
    text = str(created_at).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        created_dt = datetime.fromisoformat(text)
    except ValueError:
        return None

    if created_dt.tzinfo is None:
        created_dt = created_dt.replace(tzinfo=timezone.utc)
    else:
        created_dt = created_dt.astimezone(timezone.utc)

    now_dt = now if now is not None else datetime.now(timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    else:
        now_dt = now_dt.astimezone(timezone.utc)

    return max(0, (now_dt - created_dt).days)


def validate_age_filter(condition, raw_days):
    """Validate age condition and positive integer day count."""
    cond = str(condition or DEFAULT_AGE_CONDITION).strip().lower()
    if cond not in VALID_AGE_CONDITIONS:
        raise ValueError("Invalid age condition. Choose Older than, Newer than, or Exactly.")

    if isinstance(raw_days, bool):
        raise ValueError("Age value must be a positive integer (1 or greater).")

    if isinstance(raw_days, int):
        days = raw_days
    else:
        text = str(raw_days if raw_days is not None else "").strip()
        if not text or not text.isdigit():
            raise ValueError("Age value must be a positive integer (1 or greater).")
        days = int(text)

    if days < 1:
        raise ValueError("Age value must be a positive integer (1 or greater).")

    return cond, days


def matches_age_filter(age_days, condition, days):
    """Return True if age_days satisfies the validated condition and day count."""
    if age_days is None:
        return False
    if condition == "older":
        return age_days > days
    if condition == "newer":
        return age_days < days
    if condition == "exact":
        return age_days == days
    return False


def format_age_filter_label(condition, days):
    """Return a clear display label such as 'Exactly 45 days old'."""
    unit = "day" if days == 1 else "days"
    if condition == "older":
        return f"Older than {days} {unit}"
    if condition == "newer":
        return f"Newer than {days} {unit}"
    return f"Exactly {days} {unit} old"


def priority_tier(score):
    val = float(score or 0)
    if val >= 20:
        return "HIGH"
    if val >= 5:
        return "MEDIUM"
    return "LOW"


def classify_block_reason(error):
    """Map validation exceptions to concise, clear UI block reasons."""
    text = str(error)
    lower = text.casefold()

    if "provenance is missing" in lower:
        return "Missing provenance"
    if "marker" in lower or "file size" in lower or "utf-8" in lower:
        return "Missing marker"
    if (
        "resolves to source_path" in lower
        or "file_priority" in lower
        or "referenced as source_path" in lower
        or "original source file" in lower
    ):
        return "Original source file"
    if "protected project" in lower:
        return "Protected project path"
    if any(
        token in lower
        for token in (
            "symbolic-link",
            "suspicious",
            "junction",
            "redirection",
            "traversal",
            "unc",
            "alternate data stream",
            "outside the approved",
            "system directory",
            "must be absolute",
            "decoy path is empty",
        )
    ):
        return "Suspicious path"
    if isinstance(error, FileNotFoundError) or "cannot find the file" in lower:
        return "Missing file on disk"
    if isinstance(error, PermissionError) or "access is denied" in lower:
        return "Access denied"
    if "not a regular file" in lower:
        return "Not a regular file"
    return "Verification failed"


def parse_selected_ids(raw_ids):
    """Validate submitted decoy IDs as unique positive integers."""
    valid_ids = []
    invalid_inputs = []
    seen = set()

    for raw in raw_ids:
        text = str(raw).strip()
        if not text or not text.isdigit():
            invalid_inputs.append(raw)
            continue
        decoy_id = int(text)
        if decoy_id <= 0:
            invalid_inputs.append(raw)
            continue
        if decoy_id not in seen:
            seen.add(decoy_id)
            valid_ids.append(decoy_id)

    return valid_ids, invalid_inputs


def revalidate_selected_ids(valid_ids):
    """
    Re-query exact database records and revalidate each with validate_decoy_path().
    Never trusts browser-submitted paths or eligibility flags.
    """
    verified_records = []
    rejected_records = []

    with closing(connect_db()) as connection:
        for decoy_id in valid_ids:
            row = connection.execute(
                "SELECT * FROM decoy_files WHERE id = ?",
                (decoy_id,),
            ).fetchone()

            if row is None:
                rejected_records.append({
                    "id": decoy_id,
                    "file_name": "Unknown",
                    "file_path": "Record not found",
                    "source_path": "—",
                    "in_db": False,
                    "success": False,
                    "message": "Decoy record not found.",
                    "reason": "Missing record",
                })
                continue

            record = dict(row)
            status = str(record.get("status") or "").upper()
            decoy_name = record.get("file_name") or Path(record.get("file_path") or "").name

            if status in ("DELETED", "DELETING"):
                rejected_records.append({
                    "id": decoy_id,
                    "file_name": decoy_name,
                    "file_path": record.get("file_path") or "",
                    "source_path": record.get("source_path") or "Not recorded",
                    "in_db": True,
                    "success": False,
                    "message": "Decoy is already deleted or being deleted.",
                    "reason": "Already deleted" if status == "DELETED" else "Deletion in progress",
                })
                continue

            try:
                validate_decoy_path(record, connection=connection, require_db_record=True)
                verified_records.append({
                    "id": decoy_id,
                    "file_name": decoy_name,
                    "file_path": record.get("file_path") or "",
                    "source_path": record.get("source_path") or "",
                })
            except Exception as error:
                rejected_records.append({
                    "id": decoy_id,
                    "file_name": decoy_name,
                    "file_path": record.get("file_path") or "",
                    "source_path": record.get("source_path") or "Not recorded",
                    "in_db": True,
                    "success": False,
                    "message": str(error),
                    "reason": classify_block_reason(error),
                })

    return verified_records, rejected_records


def record_rejected_audits(rejected_records):
    """Record FAILED audit entries for registered records blocked during revalidation."""
    auditable = [item for item in rejected_records if item.get("in_db")]
    if not auditable:
        return

    with closing(connect_db()) as connection:
        with connection:
            initialize_audit_table(connection)
            for item in auditable:
                write_audit(
                    connection,
                    item["id"],
                    item["file_path"],
                    "DELETE",
                    "FAILED",
                    item["message"],
                )


def evaluate_decoy_record(item, connection, now=None):
    """Evaluate a registered decoy using validate_decoy_path() without modifying data."""
    record = dict(item)
    source_path = record.get("source_path")
    decoy_path = record.get("file_path") or ""
    status = str(record.get("status") or "UNKNOWN").upper()

    record["source_name"] = Path(source_path).name if source_path else "Not recorded"
    record["decoy_name"] = record.get("file_name") or (
        Path(decoy_path).name if decoy_path else "Unknown"
    )
    record["status_upper"] = status
    record["age_days"] = calculate_decoy_age_days(record.get("created_at"), now=now)
    record["priority_tier"] = priority_tier(record.get("priority_score"))

    if status == "DELETED":
        record["is_eligible"] = False
        record["eligibility"] = "Deleted"
        record["verification_result"] = "Already deleted"
        record["verification_detail"] = "Registered decoy was already removed."
        return record

    if status == "DELETING":
        record["is_eligible"] = False
        record["eligibility"] = "Blocked"
        record["verification_result"] = "Deletion in progress"
        record["verification_detail"] = "Record is currently marked DELETING."
        return record

    try:
        validate_decoy_path(record, connection=connection, require_db_record=True)
        record["is_eligible"] = True
        record["eligibility"] = "Eligible"
        record["verification_result"] = "Verified adaptive decoy"
        record["verification_detail"] = (
            "Registered decoy, provenance, and Marker: ADAPTIVE_DECOY verified."
        )
    except Exception as error:
        record["is_eligible"] = False
        record["eligibility"] = "Blocked"
        record["verification_result"] = classify_block_reason(error)
        record["verification_detail"] = str(error)

    return record


@decoy_manager_bp.route("/", methods=["GET", "POST"])
def index():

    results = []
    confirmation_items = []
    confirmation_rejected = []
    message = None
    message_type = "info"

    if request.method == "POST":
        validate_csrf_request(request)
        action = request.form.get("action", "").strip().lower()
        raw_ids = request.form.getlist("decoy_ids")
        valid_ids, invalid_inputs = parse_selected_ids(raw_ids)

        if not valid_ids and not invalid_inputs:
            message = "Please select at least one verified decoy."
            message_type = "warning"

        elif action == "review" or request.form.get("confirm_delete") != "yes":
            try:
                verified_records, rejected_records = revalidate_selected_ids(valid_ids)
                confirmation_items = verified_records
                confirmation_rejected = rejected_records
                for bad_raw in invalid_inputs:
                    confirmation_rejected.append({
                        "id": bad_raw,
                        "file_name": "Invalid selection",
                        "file_path": "—",
                        "reason": "Invalid ID",
                        "message": "Invalid decoy ID.",
                    })

                if action == "execute" and request.form.get("confirm_delete") != "yes":
                    message = "Please check the confirmation box before deleting selected decoys."
                    message_type = "warning"
                elif confirmation_items:
                    message = (
                        f"Review the {len(confirmation_items)} verified decoy file(s) "
                        "below and confirm permanent deletion."
                    )
                    message_type = "info"
                else:
                    message = "None of the selected records passed safety verification for deletion."
                    message_type = "warning"
            except Exception as error:
                message = f"Verification failed: {error}"
                message_type = "warning"

        else:
            # Confirmed deletion: revalidate every selected record before calling delete_multiple_decoys().
            try:
                verified_records, rejected_records = revalidate_selected_ids(valid_ids)
                record_rejected_audits(rejected_records)

                verified_by_id = {item["id"]: item for item in verified_records}
                verified_ids = [item["id"] for item in verified_records]

                if verified_ids:
                    deletion_outcomes = delete_multiple_decoys(verified_ids)
                    for outcome in deletion_outcomes:
                        meta = verified_by_id.get(outcome["id"], {})
                        results.append({
                            "id": outcome["id"],
                            "file_name": meta.get("file_name", "-"),
                            "file_path": meta.get("file_path", "-"),
                            "success": outcome["success"],
                            "message": outcome["message"],
                        })

                for rejected in rejected_records:
                    results.append({
                        "id": rejected["id"],
                        "file_name": rejected["file_name"],
                        "file_path": rejected["file_path"],
                        "success": False,
                        "message": rejected["message"],
                    })

                for bad_raw in invalid_inputs:
                    results.append({
                        "id": bad_raw,
                        "file_name": "Invalid selection",
                        "file_path": "—",
                        "success": False,
                        "message": "Invalid decoy ID.",
                    })

                successful = sum(1 for r in results if r["success"])
                failed = len(results) - successful
                message = (
                    f"Deletion completed: {successful} successful, "
                    f"{failed} failed."
                )
                message_type = "success" if failed == 0 and successful > 0 else "warning"
            except Exception as error:
                message = f"Deletion aborted due to verification error: {error}"
                message_type = "warning"

    try:
        raw_decoys = get_decoys()
        now_utc = datetime.now(timezone.utc)
        with closing(connect_db()) as connection:
            decoys = [
                evaluate_decoy_record(item, connection, now=now_utc)
                for item in raw_decoys
            ]
        database_error = None

    except Exception as error:
        decoys = []
        database_error = str(error)

    raw_age_condition = request.args.get("age_condition", DEFAULT_AGE_CONDITION)
    raw_age_days = request.args.get("age_days", str(DEFAULT_AGE_DAYS))
    age_enabled = request.args.get("age_enabled", "1").strip().lower() not in {"0", "false", "no", "off"}

    age_error = None
    try:
        age_condition, age_days = validate_age_filter(raw_age_condition, raw_age_days)
        age_label = format_age_filter_label(age_condition, age_days)
    except ValueError as error:
        age_condition = (
            raw_age_condition.strip().lower()
            if str(raw_age_condition).strip().lower() in VALID_AGE_CONDITIONS
            else DEFAULT_AGE_CONDITION
        )
        age_days = raw_age_days
        age_label = "Invalid age filter"
        age_error = str(error)

    age_filter = {
        "enabled": age_enabled,
        "condition": age_condition,
        "days": age_days,
        "label": age_label if age_enabled else "All ages (filter off)",
        "raw_label": age_label,
        "error": age_error,
    }

    counts = {
        "total": len(decoys),
        "active": sum(
            item["status_upper"] == "ACTIVE"
            for item in decoys
        ),
        "triggered": sum(
            item["status_upper"] == "TRIGGERED"
            for item in decoys
        ),
        "eligible": sum(
            item["is_eligible"]
            for item in decoys
        ),
        "blocked": sum(
            item["eligibility"] == "Blocked"
            for item in decoys
        ),
        "deleting": sum(
            item["status_upper"] == "DELETING"
            for item in decoys
        ),
        "deleted": sum(
            item["status_upper"] == "DELETED"
            for item in decoys
        ),
    }

    return render_template(
        "decoy_manager.html",
        decoys=decoys,
        counts=counts,
        results=results,
        confirmation_items=confirmation_items,
        confirmation_rejected=confirmation_rejected,
        age_filter=age_filter,
        csrf_token=get_csrf_token(),
        message=message,
        message_type=message_type,
        database_error=database_error,
        page="decoy_manager"
    )
