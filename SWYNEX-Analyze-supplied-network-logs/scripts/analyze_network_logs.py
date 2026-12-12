#!/usr/bin/env python3
"""
Swynex Technologies - Security Analyst Internship (Curriculum V2 / Task 02)
Author: Akshat Jain (GitHub: AkshatJain0318)
Script: analyze_network_logs.py
Purpose: Analyze supplied synthetic network logs (practice-data.csv) anchored to
         the Task 01 Asset Register baseline (task01-asset-register.csv), group
         alerts by asset, and deterministically identify false positives.
"""

import argparse
import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path

REQUIRED_FIELDS = ["event_id", "asset", "service", "severity", "event_type", "decision"]
ALLOWED_SEVERITIES = {"low", "medium", "high"}
ALLOWED_DECISIONS = {"allow", "deny", "review"}


def load_asset_baseline(baseline_path: Path) -> dict:
    if not baseline_path.exists():
        raise FileNotFoundError(f"Task 01 asset baseline not found: {baseline_path}")
    baseline = {}
    with baseline_path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            asset = (row.get("asset") or "").strip()
            if asset:
                baseline[asset] = {
                    "owner_id": (row.get("owner_id") or "").strip(),
                    "owner_role": (row.get("owner_role") or "").strip(),
                }
    if not baseline:
        raise ValueError("Task 01 asset baseline contains 0 assets.")
    return baseline


def validate_and_load_logs(input_path: Path, allowed_assets: set) -> list:
    if not input_path.exists():
        raise FileNotFoundError(f"Input log file not found: {input_path}")

    with input_path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError("Input CSV is empty or missing header row.")

        missing_cols = [c for c in REQUIRED_FIELDS if c not in reader.fieldnames]
        if missing_cols:
            raise ValueError(f"Missing required columns: {missing_cols}")

        rows = list(reader)
        if len(rows) == 0:
            raise ValueError("Input CSV contains 0 data records (empty input).")

        errors = []
        seen_ids = set()
        for idx, row in enumerate(rows, start=2):
            for field in REQUIRED_FIELDS:
                val = row.get(field)
                if val is None or val.strip() == "":
                    errors.append(
                        f"Row {idx}: Missing/empty value in required field '{field}' "
                        f"(missing values are never silently replaced)."
                    )

            event_id = (row.get("event_id") or "").strip()
            asset = (row.get("asset") or "").strip()
            severity = (row.get("severity") or "").strip()
            decision = (row.get("decision") or "").strip()

            if event_id:
                if event_id in seen_ids:
                    errors.append(f"Row {idx}: Duplicate event_id '{event_id}'.")
                seen_ids.add(event_id)

            if asset and asset not in allowed_assets:
                errors.append(
                    f"Row {idx}: Constraint violation — asset '{asset}' is not in "
                    f"Task 01 baseline assets {sorted(allowed_assets)}."
                )
            if severity and severity not in ALLOWED_SEVERITIES:
                errors.append(
                    f"Row {idx}: Constraint violation — severity '{severity}' not in "
                    f"{sorted(ALLOWED_SEVERITIES)}."
                )
            if decision and decision not in ALLOWED_DECISIONS:
                errors.append(
                    f"Row {idx}: Constraint violation — decision '{decision}' not in "
                    f"{sorted(ALLOWED_DECISIONS)}."
                )

        if errors:
            raise ValueError("Validation failed:\n  - " + "\n  - ".join(errors))

        return rows


def classify_alert(row: dict) -> tuple:
    """
    Deterministic SOC triage rules grounded strictly in supplied fields:
      - decision == 'allow'  -> False Positive candidate (authorized activity triggered alert)
          * severity == 'high' -> high_priority_rule_tuning
          * severity in ('low','medium') -> benign_noise_fp
      - decision == 'deny'   -> Confirmed Block / True Positive candidate
      - decision == 'review' -> Needs Analyst Investigation (undetermined; never auto-marked FP)
    """
    decision = row["decision"].strip()
    severity = row["severity"].strip()
    event_type = row["event_type"].strip()

    if decision == "allow":
        if severity == "high":
            return (
                "false_positive_candidate",
                "high_severity_rule_tuning",
                f"Alert ({event_type}, high) was permitted (decision=allow); likely authorized action needing rule tuning.",
            )
        return (
            "false_positive_candidate",
            "benign_noise",
            f"Alert ({event_type}, {severity}) was permitted (decision=allow); classified as routine false-positive noise.",
        )
    if decision == "deny":
        return (
            "true_positive_block",
            "confirmed_block",
            f"Alert ({event_type}, {severity}) was blocked (decision=deny); retained as valid security enforcement.",
        )
    return (
        "needs_investigation",
        "pending_review",
        f"Alert ({event_type}, {severity}) marked decision=review; requires analyst verification before closing.",
    )


def run_analysis(input_path: Path, baseline_path: Path, summary_out: Path, triage_out: Path) -> tuple:
    baseline = load_asset_baseline(baseline_path)
    events = validate_and_load_logs(input_path, set(baseline.keys()))

    triage_rows = []
    grouped = defaultdict(list)

    for row in events:
        triage_class, fp_category, rationale = classify_alert(row)
        enriched = {
            "event_id": row["event_id"].strip(),
            "asset": row["asset"].strip(),
            "owner_id_synthetic": baseline[row["asset"].strip()]["owner_id"],
            "service": row["service"].strip(),
            "severity": row["severity"].strip(),
            "event_type": row["event_type"].strip(),
            "decision": row["decision"].strip(),
            "triage_classification": triage_class,
            "triage_subcategory": fp_category,
            "is_false_positive": "yes" if triage_class == "false_positive_candidate" else "no",
            "rationale": rationale,
            "data_classification": "synthetic_practice_data",
        }
        triage_rows.append(enriched)
        grouped[enriched["asset"]].append(enriched)

    summary_rows = []
    for asset in sorted(grouped.keys()):
        arows = grouped[asset]
        total = len(arows)
        fp_rows = [r for r in arows if r["is_false_positive"] == "yes"]
        tp_rows = [r for r in arows if r["triage_classification"] == "true_positive_block"]
        rev_rows = [r for r in arows if r["triage_classification"] == "needs_investigation"]
        sev = Counter(r["severity"] for r in arows)
        etypes = Counter(r["event_type"] for r in arows)

        summary_rows.append(
            {
                "asset": asset,
                "owner_id_synthetic": baseline[asset]["owner_id"],
                "owner_role_synthetic": baseline[asset]["owner_role"],
                "total_alerts": str(total),
                "false_positive_count": str(len(fp_rows)),
                "false_positive_rate_pct": f"{(len(fp_rows) / total) * 100:.1f}",
                "confirmed_block_count": str(len(tp_rows)),
                "needs_investigation_count": str(len(rev_rows)),
                "severity_high": str(sev.get("high", 0)),
                "severity_medium": str(sev.get("medium", 0)),
                "severity_low": str(sev.get("low", 0)),
                "top_event_types": "; ".join(f"{k}({v})" for k, v in sorted(etypes.items())),
                "false_positive_event_ids": "; ".join(r["event_id"] for r in fp_rows) or "none",
                "high_severity_fp_ids": "; ".join(
                    r["event_id"] for r in fp_rows if r["severity"] == "high"
                ) or "none",
                "data_classification": "synthetic_practice_data",
            }
        )

    summary_out.parent.mkdir(parents=True, exist_ok=True)
    with summary_out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        w.writeheader()
        w.writerows(summary_rows)

    triage_out.parent.mkdir(parents=True, exist_ok=True)
    with triage_out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(triage_rows[0].keys()))
        w.writeheader()
        w.writerows(triage_rows)

    return summary_rows, triage_rows


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze supplied synthetic network logs by asset.")
    parser.add_argument("--input", type=Path, default=Path("input/practice-data.csv"))
    parser.add_argument("--baseline", type=Path, default=Path("input/task01-asset-register.csv"))
    parser.add_argument("--summary-output", type=Path, default=Path("output/log-analysis-by-asset.csv"))
    parser.add_argument("--triage-output", type=Path, default=Path("output/alert-triage-log.csv"))
    args = parser.parse_args()

    try:
        summary, triage = run_analysis(
            args.input, args.baseline, args.summary_output, args.triage_output
        )
        fp_total = sum(int(r["false_positive_count"]) for r in summary)
        print(
            f"SUCCESS: Analyzed {len(triage)} alerts across {len(summary)} assets "
            f"({[r['asset'] for r in summary]}). Identified {fp_total} false-positive candidates."
        )
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
