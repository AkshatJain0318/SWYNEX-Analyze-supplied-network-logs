#!/usr/bin/env python3
"""
Swynex Technologies - Security Analyst Internship (Curriculum V2 / Task 02)
Author: Akshat Jain (GitHub: AkshatJain0318)
Script: run_validation_tests.py
Purpose: Execute automated validation cases (T01-T04), log real CLI output in
         evidence/validation-test-log.txt, and write output/validation-results.csv.
"""

import csv
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOG_FILE = ROOT / "evidence" / "validation-test-log.txt"
RESULTS_CSV = ROOT / "output" / "validation-results.csv"


def run_case(cmd: list) -> tuple:
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
    combined = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, combined.strip()


def main() -> int:
    log_lines = [
        "========================================================================",
        "SWYNEX SECURITY ANALYST INTERNSHIP - TASK 02 VALIDATION TEST LOG",
        "Intern / Author : Akshat Jain",
        f"Executed (UTC)  : {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "Data Classification: Synthetic practice inputs only (no real PII/assets)",
        "========================================================================",
        "",
    ]

    cases = [
        {
            "test_id": "T01",
            "test_case": "Normal input (input/practice-data.csv, 24 records)",
            "cmd": [
                sys.executable,
                "scripts/analyze_network_logs.py",
                "--input", "input/practice-data.csv",
                "--baseline", "input/task01-asset-register.csv",
                "--summary-output", "output/log-analysis-by-asset.csv",
                "--triage-output", "output/alert-triage-log.csv",
            ],
            "expected": (
                "Exit code 0; groups all 24 alerts across 3 baseline assets (LAB-01, LAB-02, LAB-03), "
                "identifies 7 false-positive candidates, and writes both output CSVs."
            ),
            "check": lambda rc, out: rc == 0
            and "24 alerts across 3 assets" in out
            and "7 false-positive candidates" in out
            and (ROOT / "output/log-analysis-by-asset.csv").exists()
            and (ROOT / "output/alert-triage-log.csv").exists(),
        },
        {
            "test_id": "T02",
            "test_case": "Missing or empty input (tests/test-empty-input.csv, 0 data rows)",
            "cmd": [
                sys.executable,
                "scripts/analyze_network_logs.py",
                "--input", "tests/test-empty-input.csv",
                "--baseline", "input/task01-asset-register.csv",
                "--summary-output", "evidence/tmp-t02-summary.csv",
                "--triage-output", "evidence/tmp-t02-triage.csv",
            ],
            "expected": (
                "Exit code 1; rejects empty input with explicit error and writes no output files."
            ),
            "check": lambda rc, out: rc == 1
            and "0 data records" in out
            and not (ROOT / "evidence/tmp-t02-summary.csv").exists(),
        },
        {
            "test_id": "T03",
            "test_case": "Constraint violation (tests/test-constraint-violation.csv: UNAUTH-99 & invalid decision 'bypass')",
            "cmd": [
                sys.executable,
                "scripts/analyze_network_logs.py",
                "--input", "tests/test-constraint-violation.csv",
                "--baseline", "input/task01-asset-register.csv",
                "--summary-output", "evidence/tmp-t03-summary.csv",
                "--triage-output", "evidence/tmp-t03-triage.csv",
            ],
            "expected": (
                "Exit code 1; blocks asset 'UNAUTH-99' not in Task 01 baseline and invalid decision 'bypass'."
            ),
            "check": lambda rc, out: rc == 1
            and "UNAUTH-99" in out
            and "bypass" in out
            and not (ROOT / "evidence/tmp-t03-summary.csv").exists(),
        },
        {
            "test_id": "T04",
            "test_case": "Missing field without silent fill (tests/test-missing-field.csv: blank decision)",
            "cmd": [
                sys.executable,
                "scripts/analyze_network_logs.py",
                "--input", "tests/test-missing-field.csv",
                "--baseline", "input/task01-asset-register.csv",
                "--summary-output", "evidence/tmp-t04-summary.csv",
                "--triage-output", "evidence/tmp-t04-triage.csv",
            ],
            "expected": (
                "Exit code 1; flags blank required field 'decision' without silently replacing or defaulting it."
            ),
            "check": lambda rc, out: rc == 1
            and "Missing/empty value in required field 'decision'" in out
            and not (ROOT / "evidence/tmp-t04-summary.csv").exists(),
        },
    ]

    results = []
    all_passed = True
    for tc in cases:
        rc, out = run_case(tc["cmd"])
        passed = tc["check"](rc, out)
        if not passed:
            all_passed = False

        status = "PASS" if passed else "FAIL"
        observed = f"Exit code {rc}. Output: {out.replace(chr(10), ' | ')}"
        evidence_ref = f"evidence/validation-test-log.txt (Section {tc['test_id']}); input={tc['cmd'][3]}"

        results.append(
            {
                "test_id": tc["test_id"],
                "test_case": tc["test_case"],
                "expected": tc["expected"],
                "observed": observed,
                "pass_fail": status,
                "evidence": evidence_ref,
            }
        )

        log_lines.extend(
            [
                f"--- [{tc['test_id']}] {tc['test_case']} ---",
                f"Command   : python3 {' '.join(tc['cmd'][1:])}",
                f"Exit Code : {rc}",
                f"Status    : {status}",
                "Output    :",
                out,
                "",
            ]
        )

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    LOG_FILE.write_text("\n".join(log_lines), encoding="utf-8")

    RESULTS_CSV.parent.mkdir(parents=True, exist_ok=True)
    with RESULTS_CSV.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f, fieldnames=["test_id", "test_case", "expected", "observed", "pass_fail", "evidence"]
        )
        w.writeheader()
        w.writerows(results)

    print(f"Task 02 validation complete: {sum(1 for r in results if r['pass_fail'] == 'PASS')}/{len(results)} tests passed.")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
