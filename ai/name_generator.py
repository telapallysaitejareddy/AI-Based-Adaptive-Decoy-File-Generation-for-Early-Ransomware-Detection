"""Markov-chain filename generator for the adaptive decoy system.

This module learns filename patterns from file_events. It never reads file
contents and never copies or modifies source files.
"""
from __future__ import annotations

import random
import re
import sqlite3
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "file_activity.db"
SUPPORTED_EXTENSIONS = {".txt", ".csv", ".json", ".md", ".log", ".ini", ".xml"}


def _clean_stem(value: str) -> str:
    value = Path(value).stem.lower()
    value = re.sub(r"[^a-z0-9 _-]", "", value)
    value = re.sub(r"\s+", "_", value).strip("_- ")
    return value[:48]


class MarkovFilenameGenerator:
    """Character-level order-2 Markov model trained on observed file stems."""

    def __init__(self, stems: list[str] | None = None, seed: int | None = None):
        self.transitions: dict[str, list[str]] = defaultdict(list)
        self.fallback: list[str] = []
        self.rng = random.Random(seed)
        for stem in stems or []:
            self.learn(stem)

    def learn(self, filename_or_stem: str) -> None:
        stem = _clean_stem(filename_or_stem)
        if len(stem) < 3:
            return
        self.fallback.append(stem)
        padded = "^^" + stem + "$"
        for index in range(len(padded) - 2):
            self.transitions[padded[index:index + 2]].append(padded[index + 2])

    def generate(self, max_length: int = 24) -> str:
        if not self.transitions:
            return self.rng.choice(
                ["project_notes", "meeting_summary", "budget_report",
                 "system_backup", "work_document"]
            )
        state = self.rng.choice(list(self.transitions.keys()))
        output = ""
        for _ in range(max_length):
            choices = self.transitions.get(state)
            if not choices:
                break
            char = self.rng.choice(choices)
            if char == "$":
                break
            if char != "^":
                output += char
            state = state[1] + char
        output = re.sub(r"[_ -]{2,}", "_", output).strip("_- ")
        if len(output) < 3:
            output = self.rng.choice(self.fallback) if self.fallback else "project_notes"
        return output[:max_length]


def load_filename_model(db_path: Path | str = DB_PATH) -> MarkovFilenameGenerator:
    """Train from filenames only; no file contents are opened."""
    stems: list[str] = []
    path = Path(db_path)
    if not path.exists():
        return MarkovFilenameGenerator()
    with sqlite3.connect(path) as connection:
        rows = connection.execute(
            "SELECT file_path FROM file_events "
            "WHERE file_path IS NOT NULL ORDER BY id DESC LIMIT 10000"
        ).fetchall()
    project = PROJECT_ROOT.resolve()
    for (raw_path,) in rows:
        try:
            candidate = Path(raw_path)
            if candidate.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            resolved = candidate.resolve()
            if resolved == project or project in resolved.parents:
                continue
            stem = _clean_stem(candidate.name)
            if len(stem) >= 3:
                stems.append(stem)
        except (OSError, ValueError, TypeError):
            continue
    return MarkovFilenameGenerator(stems)


def generate_filename(model: MarkovFilenameGenerator, extension: str) -> str:
    extension = extension.lower()
    if not extension.startswith("."):
        extension = "." + extension
    if extension not in SUPPORTED_EXTENSIONS:
        extension = ".txt"
    return model.generate() + extension
