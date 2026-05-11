"""
Evaluate detection rule precision/recall/F1 against labeled synthetic data.

Adds a ground_truth_label column to the test CSV to compare with detected rules.
Run with: python -m src.evaluation.evaluate_detection
"""

import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

# Ensure project root is on the path
ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(ROOT))

from src.config import SAMPLE_LOGS_DIR
from src.data.loader import load_csv
from src.data.sample_generator import generate_synthetic_csv_rows
from src.detection.rules import get_all_source_ips, get_triggered_rules, run_all_rules
from src.parsing.log_parser import parse_records

# Ground truth: expected rules per source IP
GROUND_TRUTH: Dict[str, List[str]] = {
    "192.168.10.55": [
        "RULE_BRUTE_FORCE",
        "RULE_PRIVILEGED_USER_TARGET",
        "RULE_SUSPICIOUS_COMMAND",
        "RULE_PAYLOAD_DOWNLOAD",
        "RULE_POSSIBLE_COMPROMISE",
        "RULE_RECON_BEHAVIOR",
    ],
    "10.0.3.77": [
        "RULE_BRUTE_FORCE",
        "RULE_PRIVILEGED_USER_TARGET",
    ],
    "172.16.4.200": [
        "RULE_RECON_BEHAVIOR",
    ],
    "10.20.0.5": [],
    "192.168.20.100": [
        "RULE_PAYLOAD_DOWNLOAD",
        "RULE_SUSPICIOUS_COMMAND",
    ],
}

ALL_RULES = [
    "RULE_BRUTE_FORCE",
    "RULE_PRIVILEGED_USER_TARGET",
    "RULE_SUSPICIOUS_COMMAND",
    "RULE_PAYLOAD_DOWNLOAD",
    "RULE_RECON_BEHAVIOR",
    "RULE_POSSIBLE_COMPROMISE",
]


def _confusion(predicted: List[str], ground_truth: List[str]) -> Tuple[int, int, int, int]:
    """Per-rule TP, FP, FN, TN across all rules."""
    tp = fp = fn = tn = 0
    for rule in ALL_RULES:
        p = rule in predicted
        g = rule in ground_truth
        if p and g:
            tp += 1
        elif p and not g:
            fp += 1
        elif not p and g:
            fn += 1
        else:
            tn += 1
    return tp, fp, fn, tn


def run_evaluation() -> None:
    print("=" * 60)
    print("DETECTION EVALUATION — Attack Narrative AI")
    print("=" * 60)

    rows = generate_synthetic_csv_rows()
    events = parse_records(rows, source_format="csv")
    all_ips = get_all_source_ips(events)

    total_tp = total_fp = total_fn = total_tn = 0

    print(f"\n{'IP Address':<20} {'GT Rules':>4} {'Det Rules':>9} {'TP':>4} {'FP':>4} {'FN':>4}")
    print("-" * 60)

    for ip in all_ips:
        results = run_all_rules(events, ip)
        detected = get_triggered_rules(results)
        ground_truth = GROUND_TRUTH.get(ip, [])

        tp, fp, fn, tn = _confusion(detected, ground_truth)
        total_tp += tp
        total_fp += fp
        total_fn += fn
        total_tn += tn

        status = "✓" if fp == 0 and fn == 0 else "~"
        print(f"{status} {ip:<18} {len(ground_truth):>4} {len(detected):>9} {tp:>4} {fp:>4} {fn:>4}")

    print("=" * 60)
    precision = total_tp / max(total_tp + total_fp, 1)
    recall = total_tp / max(total_tp + total_fn, 1)
    f1 = 2 * precision * recall / max(precision + recall, 1e-9)

    print(f"\nAggregate Metrics (across {len(all_ips)} sessions, {len(ALL_RULES)} rules each):")
    print(f"  Precision : {precision:.3f}")
    print(f"  Recall    : {recall:.3f}")
    print(f"  F1 Score  : {f1:.3f}")
    print(f"\n  Total TP={total_tp}  FP={total_fp}  FN={total_fn}  TN={total_tn}")
    print("=" * 60)


if __name__ == "__main__":
    run_evaluation()
