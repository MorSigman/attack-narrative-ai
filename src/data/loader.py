"""Load JSONL and CSV log files into raw dictionaries."""

import json
import csv
import logging
import sys
from pathlib import Path
from typing import List, Dict, Any

logger = logging.getLogger(__name__)


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    """Load a JSONL file, skipping malformed lines."""
    records: List[Dict[str, Any]] = []
    if not path.exists():
        logger.warning("JSONL file not found: %s", path)
        return records
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                logger.error("Line %d in %s: JSON parse error — %s", lineno, path, exc, file=sys.stderr)
    logger.info("Loaded %d records from %s", len(records), path)
    return records


def load_csv(path: Path) -> List[Dict[str, Any]]:
    """Load a CSV file into a list of dicts."""
    records: List[Dict[str, Any]] = []
    if not path.exists():
        logger.warning("CSV file not found: %s", path)
        return records
    with open(path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            records.append(dict(row))
    logger.info("Loaded %d records from %s", len(records), path)
    return records
