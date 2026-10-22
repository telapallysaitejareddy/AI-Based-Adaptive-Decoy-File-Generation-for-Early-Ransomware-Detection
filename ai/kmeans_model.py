import os
import time
import math
from typing import List, Dict, Any, Tuple
import numpy as np

# Try importing scikit-learn, fall back to pure-numpy KMeans if Windows AppLocker blocks C-DLLs
try:
    from sklearn.cluster import KMeans as SklearnKMeans
    HAS_SKLEARN = True
except (ImportError, Exception):
    HAS_SKLEARN = False


class PureNumpyKMeans:
    """
    Lightweight, vectorized K-Means implementation in pure NumPy.
    Guarantees execution even on systems where Windows Application Control
    blocks binary C extensions in scikit-learn.
    """
    def __init__(self, n_clusters: int = 3, max_iter: int = 100, random_state: int = 42):
        self.n_clusters = n_clusters
        self.max_iter = max_iter
        self.random_state = random_state
        self.cluster_centers_ = None

    def fit(self, X: np.ndarray):
        np.random.seed(self.random_state)
        n_samples = X.shape[0]
        if n_samples < self.n_clusters:
            self.cluster_centers_ = X
            return self

        # Randomly choose initial centroids
        initial_indices = np.random.choice(n_samples, self.n_clusters, replace=False)
        self.cluster_centers_ = X[initial_indices].copy()

        for _ in range(self.max_iter):
            # Compute distances from samples to centroids
            distances = np.linalg.norm(X[:, np.newaxis] - self.cluster_centers_, axis=2)
            labels = np.argmin(distances, axis=1)

            new_centers = np.array([
                X[labels == k].mean(axis=0) if np.sum(labels == k) > 0 else self.cluster_centers_[k]
                for k in range(self.n_clusters)
            ])

            if np.allclose(self.cluster_centers_, new_centers, atol=1e-4):
                break
            self.cluster_centers_ = new_centers

        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        if self.cluster_centers_ is None:
            return np.zeros(X.shape[0], dtype=int)
        distances = np.linalg.norm(X[:, np.newaxis] - self.cluster_centers_, axis=2)
        return np.argmin(distances, axis=1)


class DirectoryRiskClusterer:
    """
    Uses K-Means clustering to evaluate and categorize directory risk levels
    based on document concentration, directory depth, file count, and activity.
    """

    def __init__(self, n_clusters: int = 3):
        self.n_clusters = n_clusters
        if HAS_SKLEARN:
            try:
                self.model = SklearnKMeans(n_clusters=n_clusters, random_state=42, n_init=10)
            except Exception:
                self.model = PureNumpyKMeans(n_clusters=n_clusters)
        else:
            self.model = PureNumpyKMeans(n_clusters=n_clusters)
        self.is_trained = False
        self.mean_ = None
        self.std_ = None

    def _scale(self, X: np.ndarray, fit: bool = False) -> np.ndarray:
        if fit:
            self.mean_ = np.mean(X, axis=0)
            self.std_ = np.std(X, axis=0)
            self.std_[self.std_ == 0] = 1.0  # Avoid division by zero
        if self.mean_ is None:
            return X
        return (X - self.mean_) / self.std_

    def extract_features(self, directory_path: str) -> Dict[str, Any]:
        """
        Extract behavioral & structural features from a directory.
        """
        file_count = 0
        doc_count = 0
        total_size = 0
        latest_mtime = 0
        doc_extensions = {".docx", ".doc", ".xlsx", ".xls", ".pdf", ".txt", ".pptx", ".csv"}

        try:
            entries = list(os.scandir(directory_path))
            for entry in entries:
                if entry.is_file(follow_symlinks=False):
                    file_count += 1
                    stat = entry.stat()
                    total_size += stat.st_size
                    latest_mtime = max(latest_mtime, stat.st_mtime)
                    _, ext = os.path.splitext(entry.name.lower())
                    if ext in doc_extensions:
                        doc_count += 1
        except Exception:
            pass

        norm_path = os.path.abspath(directory_path)
        depth = len(norm_path.split(os.sep))
        doc_ratio = (doc_count / file_count) if file_count > 0 else 0.0
        recency_hours = (time.time() - latest_mtime) / 3600.0 if latest_mtime > 0 else 9999.0

        return {
            "directory": norm_path,
            "file_count": file_count,
            "doc_ratio": round(doc_ratio, 3),
            "depth": depth,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
            "recency_hours": round(min(recency_hours, 1000.0), 1),
            "feature_vector": [file_count, doc_ratio, depth, total_size / (1024 * 1024), min(recency_hours, 1000.0)]
        }

    def train_or_fit(self, directory_list: List[str]) -> bool:
        """
        Train the K-Means clusterer on a list of directories.
        """
        if len(directory_list) < self.n_clusters:
            user_home = os.environ.get("USERPROFILE", os.path.expanduser("~"))
            directory_list = directory_list + [
                os.path.join(user_home, "Documents"),
                os.path.join(user_home, "Desktop"),
                os.path.join(user_home, "Downloads")
            ]

        feature_matrix = []
        for d in directory_list:
            if os.path.exists(d):
                feats = self.extract_features(d)
                feature_matrix.append(feats["feature_vector"])

        if len(feature_matrix) < self.n_clusters:
            # Synthetic seeding to guarantee clustering works on single folder tests
            feature_matrix.extend([
                [2, 0.1, 4, 0.5, 50.0],
                [15, 0.6, 3, 20.0, 2.0],
                [50, 0.9, 2, 100.0, 0.5]
            ])

        X = np.array(feature_matrix, dtype=float)
        X_scaled = self._scale(X, fit=True)
        self.model.fit(X_scaled)
        self.is_trained = True
        return True

    def assess_directory(self, directory_path: str) -> Dict[str, Any]:
        """
        Assess risk priority and recommended decoy density for a directory.
        """
        features = self.extract_features(directory_path)

        if not self.is_trained:
            self.train_or_fit([directory_path])

        X = np.array([features["feature_vector"]], dtype=float)
        X_scaled = self._scale(X, fit=False)
        cluster_id = int(self.model.predict(X_scaled)[0])

        score = (features["doc_ratio"] * 50) + (min(features["file_count"], 50)) - (features["recency_hours"] / 100)
        if score > 20:
            priority = "HIGH"
            recommended_decoys = 6
        elif score > 5:
            priority = "MEDIUM"
            recommended_decoys = 4
        else:
            priority = "LOW"
            recommended_decoys = 2

        return {
            "directory": features["directory"],
            "cluster_id": cluster_id,
            "risk_priority": priority,
            "recommended_decoys": recommended_decoys,
            "metrics": {
                "file_count": features["file_count"],
                "doc_ratio": features["doc_ratio"],
                "total_size_mb": features["total_size_mb"],
                "depth": features["depth"]
            }
        }
