"""
Adaptive same-directory decoy generator with learned filename patterns.

Learns naming tokens and separators from file paths already recorded in
file_events and file_priority. It never opens or copies source-file contents.
Each decoy is created beside its source and registered in SQLite.

NOTE: For Office/PDF/image formats this prototype creates a synthetic
placeholder file with the learned/original extension, not a valid document
or image. A later format-specific generator is needed for valid decoy files.
"""

from __future__ import annotations

import argparse
import random
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DB_PATH = PROJECT_ROOT / "data" / "file_activity.db"
USER_ROOT = Path.home().resolve()
DEFAULT_COUNT = None
MAX_COUNT = 100

# These are common filename tokens, not a fixed suffix list used blindly.
FALLBACK_TOKENS = (
    "final", "updated", "backup", "revised", "draft", "old",
    "latest", "copy", "archive", "2026", "v2"
)
TOKEN_RE = re.compile(r"[A-Za-z]+|\d{2,4}")
INVALID_WINDOWS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def normalized(path: Path) -> str:
    return str(path.resolve(strict=False)).casefold()


def is_inside(path: Path, root: Path) -> bool:
    try:
        p = path.resolve(strict=False)
        r = root.resolve(strict=False)
        return p == r or r in p.parents
    except (OSError, RuntimeError, ValueError):
        return False


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS decoy_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL UNIQUE,
            file_name TEXT NOT NULL,
            extension TEXT,
            category TEXT,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE'
        )
    """)
    columns = {r[1] for r in conn.execute("PRAGMA table_info(decoy_files)")}
    migrations = {
        "source_path": "TEXT",
        "priority_score": "REAL DEFAULT 0",
        "generation_reason": "TEXT",
    }
    for name, kind in migrations.items():
        if name not in columns:
            conn.execute(f"ALTER TABLE decoy_files ADD COLUMN {name} {kind}")
    conn.commit()


def get_filename_history(conn: sqlite3.Connection) -> list[str]:
    """Collect names only; never read the contents of user files."""
    names: list[str] = []

    tables = {
        r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }
    if "file_events" in tables:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(file_events)")}
        path_col = "file_path" if "file_path" in cols else None
        if path_col:
            rows = conn.execute(
                "SELECT file_path FROM file_events "
                "WHERE file_path IS NOT NULL ORDER BY rowid DESC LIMIT 50000"
            ).fetchall()
            names.extend(Path(r[0]).name for r in rows if r[0])

    if "file_priority" in tables:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(file_priority)")}
        if "file_path" in cols:
            rows = conn.execute(
                "SELECT file_path FROM file_priority "
                "WHERE file_path IS NOT NULL ORDER BY priority_score DESC LIMIT 10000"
            ).fetchall()
            names.extend(Path(r[0]).name for r in rows if r[0])

    return names


def learn_naming_model(names: list[str]) -> dict:
    """Learn token, separator and suffix preferences from observed names."""
    token_counts: Counter[str] = Counter()
    separator_counts: Counter[str] = Counter()
    suffix_counts: Counter[str] = Counter()
    transitions: dict[str, Counter[str]] = defaultdict(Counter)

    for filename in names:
        stem = Path(filename).stem
        tokens = TOKEN_RE.findall(stem)
        if not tokens:
            continue

        for token in tokens:
            if len(token) > 1:
                token_counts[token] += 1

        if "_" in stem:
            separator_counts["_"] += 1
        if " " in stem:
            separator_counts[" "] += 1
        if "-" in stem:
            separator_counts["-"] += 1

        if len(tokens) >= 2:
            suffix_counts[tokens[-1]] += 1
        for left, right in zip(tokens, tokens[1:]):
            transitions[left.casefold()][right] += 1

    if not token_counts:
        token_counts.update({t: 1 for t in FALLBACK_TOKENS})
    if not separator_counts:
        separator_counts["_"] = 1

    return {
        "tokens": token_counts,
        "separators": separator_counts,
        "suffixes": suffix_counts,
        "transitions": transitions,
    }


def choose_learned_suffix(model: dict, source_stem: str) -> str:
    """Choose a suffix learned from user naming history, with safe fallback."""
    suffixes: Counter[str] = model["suffixes"].copy()
    source_tokens = {t.casefold() for t in TOKEN_RE.findall(source_stem)}

    # Avoid simply repeating a token already present in the source filename.
    for token in list(suffixes):
        if token.casefold() in source_tokens:
            del suffixes[token]

    if suffixes:
        return suffixes.most_common(min(12, len(suffixes)))[0][0]
    return random.choice(FALLBACK_TOKENS)


def build_decoy_name(source: Path, model: dict, occupied: set[str]) -> str:
    stem = source.stem
    suffix = choose_learned_suffix(model, stem)
    separators: Counter[str] = model["separators"]
    separator = separators.most_common(1)[0][0] if separators else "_"

    # Preserve common capitalization style observed in the user's filenames.
    if suffix.isalpha():
        if suffix.isupper():
            pass
        elif suffix[:1].isupper():
            suffix = suffix[:1].upper() + suffix[1:]
        else:
            suffix = suffix.lower()

    candidate_stem = f"{stem}{separator}{suffix}"
    candidate = f"{candidate_stem}{source.suffix}"
    index = 2
    while candidate.casefold() in occupied:
        candidate = f"{candidate_stem}{separator}{index}{source.suffix}"
        index += 1
    return candidate


def synthetic_placeholder(source_name: str) -> bytes:
    stamp = datetime.now(timezone.utc).isoformat()
    text = (
        f"{Path(source_name).stem}\n"
        "Synthetic placeholder generated for defensive security monitoring.\n"
        f"Generated: {stamp}\n"
        "No original user-file contents were read or copied.\n"
        "Marker: ADAPTIVE_DECOY\n"
    )
    return text.encode("utf-8")


def load_sources(conn: sqlite3.Connection, count: int | None = None) -> list[sqlite3.Row]:
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    if "file_priority" not in tables:
        raise RuntimeError(
            "file_priority table not found. Run "
            "python ai\\file_priority_analyzer.py first."
        )

    cols = {r[1] for r in conn.execute("PRAGMA table_info(file_priority)")}
    required = {"file_path", "priority_score"}
    if not required.issubset(cols):
        raise RuntimeError("file_priority is missing file_path or priority_score.")

    total_expr = "total_events" if "total_events" in cols else "0"
    rows = conn.execute(
        f"SELECT file_path, priority_score, {total_expr} AS total_events "
        "FROM file_priority ORDER BY priority_score DESC, total_events DESC "
        "LIMIT 2000"
    ).fetchall()

    selected = []
    seen = set()
    for row in rows:
        raw = row["file_path"]
        if not raw:
            continue
        source = Path(raw).expanduser().resolve(strict=False)
        key = normalized(source)
        if key in seen:
            continue
        seen.add(key)
        if not source.is_file():
            continue
        if not is_inside(source, USER_ROOT):
            continue
        if is_inside(source, PROJECT_ROOT):
            continue
        selected.append(row)
        if count is not None and len(selected) >= max(count * 20, count):
            break
    return selected


def create_decoys(count: int | None = None) -> list[dict]:
    if count is not None and not 1 <= count <= MAX_COUNT:
        raise ValueError(f"Count must be between 1 and {MAX_COUNT}.")
    if not DB_PATH.exists():
        raise FileNotFoundError(f"Database not found: {DB_PATH}")

    created: list[dict] = []
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        ensure_schema(conn)
        model = learn_naming_model(get_filename_history(conn))
        candidates = load_sources(conn, count)

        active_rows = conn.execute(
            "SELECT id, file_path, source_path FROM decoy_files "
            "WHERE source_path IS NOT NULL AND status='ACTIVE'"
        ).fetchall()
        active_by_source = {
            str(r[2]).casefold(): (r[0], Path(r[1])) for r in active_rows
        }
        eligible = [r for r in candidates
                    if str(Path(r["file_path"]).expanduser().resolve(strict=False)).casefold()
                    not in active_by_source]
        if count is None:
            target_count = min(20, max(1, (len(eligible) + 49) // 50)) if eligible else 0
        else:
            target_count = count

        for row in eligible:
            if len(created) >= target_count:
                break

            source = Path(row["file_path"]).expanduser().resolve(strict=False)
            source_key = str(source).casefold()
            if not source.is_file():
                continue

            folder = source.parent
            if not folder.is_dir():
                continue

            if source_key in active_by_source:
                continue
            occupied = {p.name.casefold() for p in folder.iterdir()}
            decoy_name = build_decoy_name(source, model, occupied)
            decoy_path = folder / decoy_name

            try:
                with decoy_path.open("xb") as output:
                    output.write(synthetic_placeholder(source.name))
            except (FileExistsError, OSError):
                continue

            score = float(row["priority_score"] or 0)
            reason = (
                "Filename pattern learned from recorded user filenames; "
                f"source activity priority={score:.2f}."
            )

            try:
                conn.execute("""
                        INSERT INTO decoy_files (
                            file_path, file_name, extension, category,
                            created_at, status, source_path,
                            priority_score, generation_reason
                        )
                        VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)
                """, (
                    str(decoy_path.resolve()), decoy_path.name, source.suffix,
                    source.parent.name, datetime.now(timezone.utc).isoformat(),
                    str(source), score, reason,
                ))
                conn.commit()
            except Exception:
                if decoy_path.exists():
                    decoy_path.unlink(missing_ok=True)
                raise
            created.append({
                "source": source,
                "decoy": decoy_path,
                "score": score,
                "reason": reason,
            })

    return created


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Learn user filename patterns and generate same-folder decoys."
    )
    parser.add_argument("--count", type=int, default=None)
    args = parser.parse_args()
    results = create_decoys(args.count)
    print(f"Generated {len(results)} decoy(s).")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        raise SystemExit(f"Adaptive decoy generation failed: {exc}")
