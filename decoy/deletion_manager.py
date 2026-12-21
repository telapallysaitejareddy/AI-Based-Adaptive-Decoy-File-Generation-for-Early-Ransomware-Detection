"""
AI Decoy System - Safe Decoy Deletion Manager

Deletes only exact files genuinely generated and registered in decoy_files.
Preserves original source files, protects the project directory,
and records deletion history.
"""

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "data" / "file_activity.db"

TABLE_NAME = "decoy_files"
DECOY_MARKER = "Marker: ADAPTIVE_DECOY"
MAX_DECOY_INSPECT_BYTES = 65536

PROTECTED_PROJECT_SUBDIRS = (
    "dashboard",
    "ai",
    "decoy",
    "decoys",
    "monitoring",
    "forensic",
    "models",
    "data",
    "venv",
    "logs",
)

FORBIDDEN_SYSTEM_PARTS = {
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "$recycle.bin",
    "system volume information",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def connect_db():
    if not DATABASE_PATH.is_file():
        raise FileNotFoundError(
            f"Database not found: {DATABASE_PATH}"
        )

    connection = sqlite3.connect(
        str(DATABASE_PATH),
        timeout=20
    )
    connection.row_factory = sqlite3.Row
    return connection


def initialize_audit_table(connection):
    connection.execute("""
        CREATE TABLE IF NOT EXISTS decoy_deletion_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            decoy_id INTEGER NOT NULL,
            file_path TEXT NOT NULL,
            action TEXT NOT NULL,
            result TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        )
    """)


def get_decoys():
    """Return registered decoys without changing the database."""

    with closing(connect_db()) as connection:
        rows = connection.execute("""
            SELECT
                id,
                file_path,
                file_name,
                extension,
                category,
                created_at,
                status,
                source_path,
                priority_score,
                generation_reason
            FROM decoy_files
            ORDER BY id DESC
        """).fetchall()

        return [dict(row) for row in rows]


def _get_field(record, key):
    if record is None:
        return None
    if isinstance(record, sqlite3.Row):
        return record[key] if key in record.keys() else None
    if isinstance(record, dict):
        return record.get(key)
    raise TypeError("Decoy record must be a mapping or sqlite3.Row.")


def _normalize_path_key(raw_path):
    return str(Path(raw_path).resolve(strict=False)).casefold()


def _check_suspicious_path(raw_path):
    if not isinstance(raw_path, str) or not raw_path:
        raise ValueError("Decoy path is empty.")

    if raw_path != raw_path.strip():
        raise ValueError("Suspicious leading or trailing whitespace in path.")

    if "\x00" in raw_path:
        raise ValueError("Suspicious null byte in path.")

    if raw_path.startswith("\\\\"):
        raise ValueError("UNC and device paths are not allowed.")

    candidate = Path(raw_path)

    if not candidate.is_absolute():
        raise ValueError("Decoy path must be absolute.")

    if ".." in candidate.parts or "." in candidate.parts:
        raise ValueError("Relative traversal segments are not allowed.")

    # Reject NTFS Alternate Data Streams or extra colons after drive prefix.
    after_drive = raw_path[len(candidate.drive):]
    if ":" in after_drive:
        raise ValueError("Suspicious colon or alternate data stream in path.")

    # Refuse symbolic links along every component of the path.
    current = Path(candidate.anchor)
    for part in candidate.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise ValueError("Symbolic-link paths are not allowed.")

    resolved_path = candidate.resolve(strict=True)

    if resolved_path.is_symlink():
        raise ValueError("Symbolic-link target is not allowed.")

    # Reject directory junctions / reparse points where normpath != resolved.
    normalized_candidate = os.path.normcase(os.path.normpath(raw_path))
    if normalized_candidate != str(resolved_path).casefold():
        raise ValueError("Path redirection or junction detected.")

    if not resolved_path.is_file():
        raise ValueError("Registered decoy is not a regular file.")

    lowered_parts = {part.casefold() for part in resolved_path.parts}
    if lowered_parts.intersection(FORBIDDEN_SYSTEM_PARTS):
        raise ValueError("System directory paths cannot be deleted.")

    return resolved_path


def _check_project_protection(resolved_path):
    project_root = PROJECT_ROOT.resolve()
    if resolved_path == project_root or project_root in resolved_path.parents:
        raise ValueError("Protected project directory files cannot be deleted.")

    for subdir in PROTECTED_PROJECT_SUBDIRS:
        protected_dir = (project_root / subdir).resolve()
        if resolved_path == protected_dir or protected_dir in resolved_path.parents:
            raise ValueError(
                f"Protected project folder ({subdir}) cannot be deleted."
            )

    protected_files = {
        DATABASE_PATH.resolve(),
        project_root / "main.py",
        project_root / "requirements.txt",
        project_root / "run_project.bat",
    }
    if resolved_path in protected_files:
        raise ValueError("Protected project file cannot be deleted.")


def _verify_adaptive_marker(resolved_path):
    try:
        file_size = resolved_path.stat().st_size
    except OSError as exc:
        raise ValueError(
            f"Could not inspect candidate decoy file: {exc}"
        ) from exc

    if file_size <= 0 or file_size > MAX_DECOY_INSPECT_BYTES:
        raise ValueError(
            "File size does not match an adaptive decoy placeholder."
        )

    try:
        text = resolved_path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(
            "Candidate file could not be read as UTF-8 adaptive decoy."
        ) from exc

    lines = [line.rstrip("\r\n") for line in text.splitlines()]
    if DECOY_MARKER not in lines:
        raise ValueError(
            f"Missing required decoy marker: {DECOY_MARKER}"
        )


def _verify_database_safety(
    connection,
    resolved_path,
    raw_path,
    record_id=None,
    require_db_record=False,
):
    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    if "decoy_files" not in tables or "file_priority" not in tables:
        raise ValueError(
            "Required database tables unavailable for safety verification."
        )

    if require_db_record:
        if record_id is None:
            raise ValueError("Decoy record ID is required.")
        registered = connection.execute("""
            SELECT id, file_path, source_path, generation_reason, status
            FROM decoy_files
            WHERE id = ? AND file_path = ?
        """, (record_id, raw_path)).fetchone()
        if not registered:
            raise ValueError(
                "No matching registered decoy_files database record found."
            )
        if str(registered["status"]).upper() == "DELETED":
            raise ValueError("Decoy is already marked DELETED.")

    target_key = str(resolved_path).casefold()

    priority_rows = connection.execute(
        "SELECT file_path FROM file_priority WHERE file_path IS NOT NULL"
    ).fetchall()
    for row in priority_rows:
        try:
            if _normalize_path_key(row[0]) == target_key:
                raise ValueError(
                    "Deletion refused: path exists in file_priority."
                )
        except (OSError, RuntimeError, ValueError) as exc:
            if "Deletion refused" in str(exc):
                raise
            continue

    source_rows = connection.execute("""
        SELECT id, source_path
        FROM decoy_files
        WHERE source_path IS NOT NULL AND TRIM(source_path) != ''
    """).fetchall()
    for row in source_rows:
        try:
            if _normalize_path_key(row["source_path"]) == target_key:
                raise ValueError(
                    "Deletion refused: path is referenced as source_path."
                )
        except (OSError, RuntimeError, ValueError) as exc:
            if "Deletion refused" in str(exc):
                raise
            continue


def validate_decoy_path(
    record,
    connection=None,
    require_db_record=False,
):
    """
    Verify that the candidate file is genuinely an adaptive generated decoy.
    Never uses filename matching or extension-based deletion.
    """

    if record is None:
        raise ValueError("Decoy record is missing.")

    raw_path = _get_field(record, "file_path")
    raw_source = _get_field(record, "source_path")
    generation_reason = _get_field(record, "generation_reason")
    record_id = _get_field(record, "id")

    # Block legacy or incomplete records lacking adaptive provenance.
    if not raw_source or not str(raw_source).strip():
        raise ValueError(
            "Deletion blocked: source_path provenance is missing."
        )

    if not generation_reason or not str(generation_reason).strip():
        raise ValueError(
            "Deletion blocked: generation_reason provenance is missing."
        )

    resolved_path = _check_suspicious_path(raw_path)

    # Protect the entire project directory and critical files.
    _check_project_protection(resolved_path)

    # Ensure the file is under the current user's home directory.
    home = Path.home().resolve()
    try:
        resolved_path.relative_to(home)
    except ValueError:
        raise ValueError(
            "Decoy is outside the approved user directory."
        )

    # Protect the original source file.
    if "\x00" in str(raw_source) or str(raw_source).startswith("\\\\"):
        raise ValueError("Suspicious source_path in decoy record.")

    source_path = Path(str(raw_source)).resolve(strict=False)
    if (
        resolved_path == source_path
        or str(resolved_path).casefold() == str(source_path).casefold()
    ):
        raise ValueError(
            "Deletion refused: file_path resolves to source_path."
        )

    # Verify the on-disk file contains the adaptive decoy marker.
    _verify_adaptive_marker(resolved_path)

    # Cross-check against database tables (read-only).
    if connection is not None:
        _verify_database_safety(
            connection,
            resolved_path,
            raw_path,
            record_id=record_id,
            require_db_record=require_db_record,
        )
    else:
        with closing(connect_db()) as db_conn:
            _verify_database_safety(
                db_conn,
                resolved_path,
                raw_path,
                record_id=record_id,
                require_db_record=require_db_record,
            )

    return resolved_path


def write_audit(
    connection,
    decoy_id,
    file_path,
    action,
    result,
    details
):
    connection.execute("""
        INSERT INTO decoy_deletion_audit (
            decoy_id,
            file_path,
            action,
            result,
            details,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        decoy_id,
        str(file_path),
        action,
        result,
        details,
        utc_now()
    ))


def delete_decoy(decoy_id):
    """
    Physically delete one registered decoy.

    Status flow:
    ACTIVE/TRIGGERED -> DELETING -> DELETED

    On failure, restore the original status.

    Limitation: On Windows, validation (open/read/stat) and Path.unlink()
    occur as separate filesystem operations, leaving a tiny OS-level TOCTOU
    window outside the SQLite DELETING claim.
    """

    try:
        decoy_id = int(decoy_id)
    except (ValueError, TypeError):
        return {
            "success": False,
            "message": "Invalid decoy ID."
        }

    # Step 1: Claim the record so the detector can ignore it.
    with closing(connect_db()) as connection:
        initialize_audit_table(connection)

        connection.execute("BEGIN IMMEDIATE")

        record = connection.execute("""
            SELECT *
            FROM decoy_files
            WHERE id = ?
        """, (decoy_id,)).fetchone()

        if not record:
            connection.rollback()
            return {
                "success": False,
                "message": "Decoy record not found."
            }

        previous_status = record["status"]

        if str(previous_status).upper() in (
            "DELETED", "DELETING"
        ):
            connection.rollback()
            return {
                "success": False,
                "message": "Decoy is already deleted or being deleted."
            }

        cursor = connection.execute("""
            UPDATE decoy_files
            SET status = 'DELETING'
            WHERE id = ? AND status = ?
        """, (decoy_id, previous_status))

        if cursor.rowcount != 1:
            connection.rollback()
            return {
                "success": False,
                "message": "Could not safely claim decoy."
            }

        connection.commit()

    raw_path = record["file_path"]

    # Step 2: Validate and delete the exact registered file.
    try:
        # Verify the registration has not changed and validate safely.
        with closing(connect_db()) as connection:
            verified = connection.execute("""
                SELECT *
                FROM decoy_files
                WHERE id = ?
                  AND file_path = ?
                  AND status = 'DELETING'
            """, (decoy_id, raw_path)).fetchone()

            if not verified:
                raise RuntimeError(
                    "Decoy registration changed during deletion."
                )

            resolved_path = validate_decoy_path(
                verified,
                connection=connection,
                require_db_record=True,
            )

        # Only the verified file is physically removed.
        resolved_path.unlink()

        # Step 3: Mark the record deleted and audit success.
        with closing(connect_db()) as connection:
            with connection:
                initialize_audit_table(connection)

                connection.execute("""
                    UPDATE decoy_files
                    SET status = 'DELETED'
                    WHERE id = ? AND status = 'DELETING'
                """, (decoy_id,))

                write_audit(
                    connection,
                    decoy_id,
                    raw_path,
                    "DELETE",
                    "SUCCESS",
                    "Registered decoy physically deleted."
                )

        return {
            "success": True,
            "message": "Decoy file deleted successfully."
        }

    except Exception as error:

        # Restore the previous status if physical deletion failed.
        with closing(connect_db()) as connection:
            with connection:
                initialize_audit_table(connection)

                connection.execute("""
                    UPDATE decoy_files
                    SET status = ?
                    WHERE id = ? AND status = 'DELETING'
                """, (previous_status, decoy_id))

                write_audit(
                    connection,
                    decoy_id,
                    raw_path,
                    "DELETE",
                    "FAILED",
                    str(error)
                )

        return {
            "success": False,
            "message": str(error)
        }


def delete_multiple_decoys(decoy_ids):
    """Delete only explicitly selected registered decoy IDs."""

    results = []

    for decoy_id in dict.fromkeys(decoy_ids):
        result = delete_decoy(decoy_id)

        results.append({
            "id": decoy_id,
            **result
        })

    return results
