
"""
K-Means file behavior clustering for the AI Decoy System.

Learns normal file activity patterns from SQLite.
Does not modify, encrypt, or delete monitored files.
"""

from __future__ import annotations

import sqlite3
import joblib
import json

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler


# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DB_PATH = PROJECT_ROOT / "data" / "file_activity.db"

MODEL_DIR = PROJECT_ROOT / "models"

MODEL_PATH = MODEL_DIR / "kmeans_behavior.pkl"

SCALER_PATH = MODEL_DIR / "kmeans_scaler.pkl"

N_CLUSTERS = 4

MAX_EVENTS = 50000


# --------------------------------------------------
# EXTRACT FEATURES FROM FILE EVENTS
# --------------------------------------------------

def extract_behavior_features(db_path=DB_PATH):

    if not db_path.exists():
        raise FileNotFoundError(
            f"Database not found: {db_path}"
        )

    profiles = defaultdict(
        lambda: {
            "created": 0,
            "modified": 0,
            "deleted": 0,
            "renamed": 0,
            "access": 0,
            "files": set(),
            "total": 0
        }
    )

    with sqlite3.connect(db_path) as connection:

        rows = connection.execute(
            """
            SELECT event_type, file_path
            FROM file_events
            WHERE file_path IS NOT NULL
            ORDER BY id DESC
            LIMIT ?
            """,
            (MAX_EVENTS,)
        ).fetchall()

    for event_type, raw_path in rows:

        try:

            path = Path(raw_path)

            extension = path.suffix.lower() or "NO_EXTENSION"

            # Group activity by directory and extension.
            key = (str(path.parent).lower(), extension)

            profile = profiles[key]

            event_type = str(event_type).upper()

            if event_type == "CREATED":
                profile["created"] += 1

            elif event_type == "MODIFIED":
                profile["modified"] += 1

            elif event_type == "DELETED":
                profile["deleted"] += 1

            elif event_type == "RENAMED":
                profile["renamed"] += 1

            elif event_type == "ACCESS":
                profile["access"] += 1

            profile["files"].add(path.name.lower())

            profile["total"] += 1

        except (OSError, ValueError, TypeError):
            continue

    feature_rows = []
    metadata = []

    for (directory, extension), profile in profiles.items():

        total = profile["total"]

        if total == 0:
            continue

        features = [
            total,
            len(profile["files"]),
            profile["created"],
            profile["modified"],
            profile["deleted"],
            profile["renamed"],
            profile["access"],
            profile["modified"] / total,
            profile["deleted"] / total,
            profile["renamed"] / total,
            profile["access"] / total
        ]

        feature_rows.append(features)

        metadata.append({
            "directory": directory,
            "extension": extension,
            "total_events": total,
            "unique_files": len(profile["files"]),
            "created": profile["created"],
            "modified": profile["modified"],
            "deleted": profile["deleted"],
            "renamed": profile["renamed"],
            "access": profile["access"]
        })

    if len(feature_rows) < 2:
        raise ValueError(
            "Not enough file behavior profiles for K-Means. "
            "At least two different directory-extension profiles are required."
        )

    return feature_rows, metadata


# --------------------------------------------------
# CREATE DATABASE TABLE
# --------------------------------------------------

def create_cluster_table(connection):

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS file_behavior_clusters (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            directory TEXT NOT NULL,

            extension TEXT NOT NULL,

            total_events INTEGER,

            unique_files INTEGER,

            created INTEGER,

            modified INTEGER,

            deleted INTEGER,

            renamed INTEGER,

            access INTEGER,

            cluster_id INTEGER,

            anomaly_distance REAL,

            analyzed_at TEXT NOT NULL,

            UNIQUE(directory, extension)
        )
        """
    )


# --------------------------------------------------
# TRAIN K-MEANS MODEL
# --------------------------------------------------

def train_behavior_model():

    print("\n[1/5] Extracting file behavior from SQLite...")

    features, metadata = extract_behavior_features()

    print(f"[INFO] Behavior profiles found: {len(features)}")

    cluster_count = min(
        N_CLUSTERS,
        len(features)
    )

    print("\n[2/5] Scaling behavior features...")

    scaler = StandardScaler()

    scaled_features = scaler.fit_transform(features)

    print("\n[3/5] Training K-Means model...")

    model = KMeans(
        n_clusters=cluster_count,
        random_state=42,
        n_init=10
    )

    cluster_labels = model.fit_predict(scaled_features)

    distances = model.transform(scaled_features)

    nearest_distances = distances.min(axis=1)

    # Save model and scaler.
    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    joblib.dump(model, MODEL_PATH)

    joblib.dump(scaler, SCALER_PATH)

    print("\n[4/5] Saving clustering results...")

    analyzed_at = datetime.now(
        timezone.utc
    ).isoformat()

    with sqlite3.connect(DB_PATH, timeout=30) as connection:

        create_cluster_table(connection)

        for index, item in enumerate(metadata):

            connection.execute(
                """
                INSERT INTO file_behavior_clusters
                (
                    directory,
                    extension,
                    total_events,
                    unique_files,
                    created,
                    modified,
                    deleted,
                    renamed,
                    access,
                    cluster_id,
                    anomaly_distance,
                    analyzed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

                ON CONFLICT(directory, extension)
                DO UPDATE SET

                    total_events = excluded.total_events,
                    unique_files = excluded.unique_files,
                    created = excluded.created,
                    modified = excluded.modified,
                    deleted = excluded.deleted,
                    renamed = excluded.renamed,
                    access = excluded.access,
                    cluster_id = excluded.cluster_id,
                    anomaly_distance = excluded.anomaly_distance,
                    analyzed_at = excluded.analyzed_at
                """,
                (
                    item["directory"],
                    item["extension"],
                    item["total_events"],
                    item["unique_files"],
                    item["created"],
                    item["modified"],
                    item["deleted"],
                    item["renamed"],
                    item["access"],
                    int(cluster_labels[index]),
                    float(nearest_distances[index]),
                    analyzed_at
                )
            )

        connection.commit()

    print("\n[5/5] Clustering completed!")

    print("\n========== K-MEANS RESULTS ==========")

    print(f"Total profiles: {len(features)}")

    print(f"Clusters created: {cluster_count}")

    for cluster_id in sorted(set(cluster_labels)):

        count = int(
            (cluster_labels == cluster_id).sum()
        )

        print(
            f"Cluster {cluster_id}: {count} profiles"
        )

    print("\nModel saved:", MODEL_PATH)

    print("Scaler saved:", SCALER_PATH)

    print(
        "Database table: file_behavior_clusters"
    )

    print("\n=====================================")


# --------------------------------------------------
# MAIN
# --------------------------------------------------

if __name__ == "__main__":

    try:

        train_behavior_model()

    except Exception as error:

        print(f"\n[ERROR] {error}")

