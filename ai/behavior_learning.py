
import sqlite3
from pathlib import Path

import pandas as pd
from sklearn.ensemble import IsolationForest

# ============================================================
# CONFIGURATION
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "file_activity.db"

MINIMUM_WINDOWS = 20
CONTAMINATION = 0.05


# ============================================================
# LOAD ACTIVITY FROM SQLITE
# ============================================================

def load_activity():
    with sqlite3.connect(DB_PATH) as connection:
        events = pd.read_sql_query(
            """
            SELECT timestamp, event_type, file_path
            FROM file_events
            WHERE timestamp IS NOT NULL
            """,
            connection,
        )

    if events.empty:
        return pd.DataFrame()

    events["timestamp"] = pd.to_datetime(
        events["timestamp"], utc=True, errors="coerce"
    )
    events = events.dropna(subset=["timestamp"])

    if events.empty:
        return pd.DataFrame()

    events["event_type"] = (
        events["event_type"].fillna("UNKNOWN").str.upper()
    )
    events["minute"] = events["timestamp"].dt.floor("min")

    events["is_access"] = (events["event_type"] == "ACCESS").astype(int)
    events["is_created"] = (events["event_type"] == "CREATED").astype(int)
    events["is_modified"] = (events["event_type"] == "MODIFIED").astype(int)
    events["is_deleted"] = (events["event_type"] == "DELETED").astype(int)
    events["is_renamed"] = (events["event_type"] == "RENAMED").astype(int)

    features = events.groupby("minute").agg(
        total_events=("event_type", "size"),
        unique_paths=("file_path", "nunique"),
        access_events=("is_access", "sum"),
        created_events=("is_created", "sum"),
        modified_events=("is_modified", "sum"),
        deleted_events=("is_deleted", "sum"),
        renamed_events=("is_renamed", "sum"),
    )

    return features.sort_index()


# ============================================================
# AI ANOMALY ANALYSIS
# ============================================================

def analyze_activity():
    if not DB_PATH.exists():
        print(f"[ERROR] Database not found: {DB_PATH}")
        return

    features = load_activity()

    if features.empty:
        print("[INFO] No activity records found in the database.")
        return

    if len(features) < MINIMUM_WINDOWS:
        print(f"[INFO] Only {len(features)} active minute-windows found.")
        print(f"At least {MINIMUM_WINDOWS} are needed for this prototype.")
        print("Continue monitoring activity and run the analysis again.")
        return

    model = IsolationForest(
        n_estimators=100,
        contamination=CONTAMINATION,
        random_state=42,
    )

    predictions = model.fit_predict(features)
    scores = model.decision_function(features)

    results = features.copy()
    results["anomaly"] = (predictions == -1).astype(int)
    results["anomaly_score"] = scores
    results = results.reset_index()

    with sqlite3.connect(DB_PATH, timeout=10) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS anomaly_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                window_start TEXT NOT NULL,
                total_events INTEGER,
                unique_paths INTEGER,
                access_events INTEGER,
                created_events INTEGER,
                modified_events INTEGER,
                deleted_events INTEGER,
                renamed_events INTEGER,
                anomaly INTEGER,
                anomaly_score REAL
            )
        """)

        connection.execute("DELETE FROM anomaly_results")

        rows = [
            (
                row["minute"].isoformat(),
                int(row["total_events"]),
                int(row["unique_paths"]),
                int(row["access_events"]),
                int(row["created_events"]),
                int(row["modified_events"]),
                int(row["deleted_events"]),
                int(row["renamed_events"]),
                int(row["anomaly"]),
                float(row["anomaly_score"]),
            )
            for _, row in results.iterrows()
        ]

        connection.executemany("""
            INSERT INTO anomaly_results (
                window_start, total_events, unique_paths,
                access_events, created_events, modified_events,
                deleted_events, renamed_events, anomaly, anomaly_score
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, rows)

    flagged = results[results["anomaly"] == 1].sort_values(
        "anomaly_score"
    )

    print("\n" + "=" * 60)
    print("AI-BASED FILE BEHAVIOR ANALYSIS")
    print("=" * 60)
    print(f"Active minute-windows analyzed: {len(results)}")
    print(f"Unusual windows flagged: {len(flagged)}")
    print("Results saved to the anomaly_results table.")

    if not flagged.empty:
        print("\nMost unusual activity windows:")
        print(
            flagged[
                [
                    "minute",
                    "total_events",
                    "unique_paths",
                    "created_events",
                    "modified_events",
                    "deleted_events",
                    "renamed_events",
                    "anomaly_score",
                ]
            ].head(10).to_string(index=False)
        )
    else:
        print("\nNo unusual windows were flagged in this run.")

    print("\nNote: An anomaly is not proof of a ransomware attack.")


if __name__ == "__main__":
    analyze_activity()
