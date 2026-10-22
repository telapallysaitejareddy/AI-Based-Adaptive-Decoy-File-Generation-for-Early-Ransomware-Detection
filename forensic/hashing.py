import hashlib
import json
import math
import os
from datetime import datetime
from typing import Dict, Any, Optional

REGISTRY_PATH = os.path.join(os.path.dirname(__file__), "decoy_registry.json")


def calculate_sha256(filepath: str) -> Optional[str]:
    """Calculate the SHA-256 hash of a file."""
    if not os.path.isfile(filepath):
        return None
    hasher = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception as e:
        print(f"[HASH ERROR] Could not hash {filepath}: {e}")
        return None


def calculate_md5(filepath: str) -> Optional[str]:
    """Calculate the MD5 hash of a file."""
    if not os.path.isfile(filepath):
        return None
    hasher = hashlib.md5()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception as e:
        print(f"[HASH ERROR] Could not hash {filepath}: {e}")
        return None


def calculate_entropy(filepath: str) -> float:
    """
    Calculate Shannon Entropy of a file (range: 0.0 to 8.0).
    Normal office documents and images typically have entropy between 3.0 and 6.5.
    Ransomware-encrypted files typically have high entropy > 7.4.
    """
    if not os.path.isfile(filepath):
        return 0.0
    try:
        file_size = os.path.getsize(filepath)
        if file_size == 0:
            return 0.0

        byte_counts = [0] * 256
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                for byte in chunk:
                    byte_counts[byte] += 1

        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                p = count / file_size
                entropy -= p * math.log2(p)

        return round(entropy, 4)
    except Exception as e:
        print(f"[ENTROPY ERROR] Could not calculate entropy for {filepath}: {e}")
        return 0.0


def load_registry() -> Dict[str, Any]:
    """Load the decoy file registry from disk."""
    if os.path.exists(REGISTRY_PATH):
        try:
            with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"[REGISTRY ERROR] Failed to load registry: {e}")
    return {}


def save_registry(registry: Dict[str, Any]) -> bool:
    """Save the decoy file registry to disk."""
    try:
        os.makedirs(os.path.dirname(REGISTRY_PATH), exist_ok=True)
        with open(REGISTRY_PATH, "w", encoding="utf-8") as f:
            json.dump(registry, f, indent=4)
        return True
    except Exception as e:
        print(f"[REGISTRY ERROR] Failed to save registry: {e}")
        return False


def register_decoy(filepath: str, file_type: str, category: str = "general") -> Dict[str, Any]:
    """
    Register a newly deployed decoy file with baseline hashes and entropy.
    """
    norm_path = os.path.abspath(filepath)
    sha256 = calculate_sha256(norm_path)
    md5 = calculate_md5(norm_path)
    entropy = calculate_entropy(norm_path)
    size = os.path.getsize(norm_path) if os.path.exists(norm_path) else 0

    record = {
        "filepath": norm_path,
        "filename": os.path.basename(norm_path),
        "file_type": file_type,
        "category": category,
        "sha256_baseline": sha256,
        "md5_baseline": md5,
        "entropy_baseline": entropy,
        "size_baseline": size,
        "created_at": datetime.now().isoformat(),
        "status": "intact",  # intact, modified, encrypted, deleted
        "last_checked": datetime.now().isoformat()
    }

    registry = load_registry()
    registry[norm_path] = record
    save_registry(registry)
    return record


def verify_file_integrity(filepath: str) -> Dict[str, Any]:
    """
    Check current state of a decoy file against its baseline.
    Detects modifications, deletions, and likely ransomware encryption.
    """
    norm_path = os.path.abspath(filepath)
    registry = load_registry()
    baseline = registry.get(norm_path)

    if not baseline:
        # Not in registry, check standalone
        exists = os.path.exists(norm_path)
        return {
            "is_decoy": False,
            "filepath": norm_path,
            "exists": exists,
            "current_entropy": calculate_entropy(norm_path) if exists else 0.0,
            "tampered": False
        }

    exists = os.path.exists(norm_path)
    if not exists:
        return {
            "is_decoy": True,
            "filepath": norm_path,
            "exists": False,
            "tampered": True,
            "status": "deleted",
            "entropy_delta": 0.0,
            "baseline": baseline
        }

    current_sha256 = calculate_sha256(norm_path)
    current_entropy = calculate_entropy(norm_path)
    entropy_delta = current_entropy - baseline.get("entropy_baseline", 0.0)
    hash_matched = (current_sha256 == baseline.get("sha256_baseline"))

    is_encrypted = (not hash_matched and (current_entropy > 7.3 or entropy_delta > 2.0))
    status = "intact" if hash_matched else ("encrypted" if is_encrypted else "modified")

    return {
        "is_decoy": True,
        "filepath": norm_path,
        "exists": True,
        "tampered": not hash_matched,
        "status": status,
        "is_encrypted": is_encrypted,
        "current_sha256": current_sha256,
        "baseline_sha256": baseline.get("sha256_baseline"),
        "current_entropy": current_entropy,
        "baseline_entropy": baseline.get("entropy_baseline"),
        "entropy_delta": round(entropy_delta, 4),
        "current_size": os.path.getsize(norm_path)
    }


def is_registered_decoy(filepath: str) -> bool:
    """Return True if the filepath is in the active decoy registry."""
    norm_path = os.path.abspath(filepath)
    registry = load_registry()
    return norm_path in registry
