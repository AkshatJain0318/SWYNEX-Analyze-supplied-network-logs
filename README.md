# SWYNEX-Analyze-supplied-network-logs

**Task 02: Analyze Supplied Network Logs — Security Analyst Internship (Curriculum V2)**  
**Intern / Author:** Akshat Jain (`AkshatJain0318`)  
**Project:** Authorized Practice Lab Audit (Simulated)  
**Organization:** Swynex Technologies  

> **Notice:** This project is a simulated authorized practice lab audit using **synthetic data only**. It does not represent a real client engagement and contains no passwords, API keys, personal identifiable information (PII), or production system logs.

## 1. Objective & Scope

Analyze the supplied synthetic network log dataset (`input/practice-data.csv`, 24 records across 6 fields) starting from the **Task 01 Asset Register baseline** (`input/task01-asset-register.csv`), group all sample alerts by asset (`LAB-01`, `LAB-02`, `LAB-03`), deterministically identify **false-positive candidates**, and verify the workflow with automated test evidence.

## 2. Project Structure (Original-to-Output Workflow)

```text
SWYNEX-Analyze-supplied-network-logs/
├── README.md                              # Documentation: tools, triage rules, decisions, results & limitations
├── input/
│   ├── practice-data.csv                  # Original unmodified Task 02 supplied logs (24 synthetic rows)
│   ├── data-dictionary.csv                # Original unmodified dataset guide (6 fields)
│   ├── validation-template.csv            # Original unmodified validation template
│   └── task01-asset-register.csv          # Preceding Task 01 asset & synthetic owner baseline
├── scripts/
│   ├── analyze_network_logs.py            # Validation, asset grouping & false-positive triage script (Python 3 stdlib)
│   └── run_validation_tests.py            # Automated validation suite (T01-T04)
├── tests/
│   ├── test-empty-input.csv               # Synthetic test input: empty file (0 data rows)
│   ├── test-missing-field.csv             # Synthetic test input: blank required field (decision)
│   └── test-constraint-violation.csv      # Synthetic test input: unknown asset UNAUTH-99 & invalid decision 'bypass'
├── output/
│   ├── log-analysis-by-asset.csv          # Asset-grouped alert summary & false-positive rates
│   ├── alert-triage-log.csv               # Full 24-record alert triage log with rationale
│   └── validation-results.csv             # Completed validation cases (T01-T04) with expected, observed & evidence
└── evidence/
    └── validation-test-log.txt            # Raw captured CLI execution log for all validation tests
```

## 3. Tools & Reproducibility

* **Runtime:** Python 3.8+ (standard library only: `csv`, `argparse`, `collections`, `pathlib`, `subprocess`). Zero external packages required.
* **Environment:** Local sandbox only; no real accounts or production systems accessed.

```bash
# Step 1: Run log analysis & false-positive triage anchored to Task 01 baseline
python3 scripts/analyze_network_logs.py

# Step 2: Execute validation suite (T01-T04) and regenerate evidence logs
python3 scripts/run_validation_tests.py
```

## 4. Triage Rules, Decisions & Assumptions

1. **Anchored to Task 01 Baseline:** Every log record's `asset` is validated against `input/task01-asset-register.csv` (`LAB-01`, `LAB-02`, `LAB-03`) and enriched with its synthetic owner ID (`SYNTH-OWN-01`..`03`). Unrecognized assets fail validation immediately.
2. **Deterministic False-Positive Criteria:**
   * **`decision == allow` → `false_positive_candidate`:** Alert fired on activity that policy/analysts explicitly permitted. Further split into `benign_noise` (`low`/`medium` severity) and `high_severity_rule_tuning` (`high` severity alerts that were allowed, e.g., `EVENT-0004`, `EVENT-0022` on `LAB-02`, signaling noisy detection rules).
   * **`decision == deny` → `true_positive_block`:** Confirmed policy enforcement / blocked activity; never marked as false positive.
   * **`decision == review` → `needs_investigation`:** Pending analyst triage; explicitly kept separate so unresolved alerts are never prematurely dismissed as false positives.
3. **Fail-Closed Validation:** Original field names (`event_id`, `asset`, `service`, `severity`, `event_type`, `decision`) and string `event_id` values are preserved verbatim; missing or empty values are rejected instead of silently imputed.

## 5. Log Analysis Results (`output/log-analysis-by-asset.csv`)

| Asset | Owner (Synthetic) | Total Alerts | False Positives (`allow`) | FP Rate | Confirmed Blocks (`deny`) | Needs Review (`review`) | False-Positive Event IDs |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `LAB-01` | `SYNTH-OWN-01` | 8 | 1 | 12.5% | 2 | 5 | `EVENT-0024` |
| `LAB-02` | `SYNTH-OWN-02` | 10 | 5 | **50.0%** | 1 | 4 | `EVENT-0001`, `EVENT-0004` (high), `EVENT-0010`, `EVENT-0015`, `EVENT-0022` (high) |
| `LAB-03` | `SYNTH-OWN-03` | 6 | 1 | 16.7% | 2 | 3 | `EVENT-0007` |
| **Total** | — | **24** | **7** | **29.2%** | **5** | **12** | **7 FP candidates (2 high-severity tuning targets on `LAB-02`)** |

**Key Finding:** `LAB-02` generates **71.4% of all false-positive candidates** (5 of 7) and **100% of high-severity false positives** (`EVENT-0004` login, `EVENT-0022` configuration_change), making `LAB-02` the top priority for detection-rule tuning. Meanwhile, `LAB-01` has the highest unresolved review backlog (5 of 8 alerts).

## 6. Validation Evidence (`output/validation-results.csv`)

| Test ID | Test Case | Result | Observed Evidence |
| :--- | :--- | :---: | :--- |
| `T01` | Normal input (`input/practice-data.csv`, 24 records) | **PASS** | Exit code `0`; 24 alerts grouped across 3 assets, 7 false positives identified (`evidence/validation-test-log.txt`, Section T01) |
| `T02` | Missing or empty input (`tests/test-empty-input.csv`) | **PASS** | Exit code `1`; rejected with `"Input CSV contains 0 data records"`, no outputs written (`evidence/validation-test-log.txt`, Section T02) |
| `T03` | Constraint violation (`UNAUTH-99` & decision `bypass`) | **PASS** | Exit code `1`; blocked unauthorized asset & invalid decision enum (`evidence/validation-test-log.txt`, Section T03) |
| `T04` | Missing field without silent fill (blank `decision`) | **PASS** | Exit code `1`; flagged missing `'decision'` field without imputing a default (`evidence/validation-test-log.txt`, Section T04) |

## 7. Limitations

* **Synthetic Practice Data:** All logs and asset owners are fictional; findings cannot be applied to real production networks.
* **Decision-Proxy Triage:** Because `practice-data.csv` omits timestamps, source/destination IPs, user accounts, and packet payloads, false-positive identification relies on the `decision` field as a documented proxy rather than full forensic packet inspection.
* **Unresolved Review Backlog:** 12 of 24 alerts (`50.0%`) have `decision=review` and remain classified as `needs_investigation` until additional telemetry is available.

## 8. Submission Hygiene Confirmation

* Zero passwords, API keys, tokens, real student/customer records, or confidential files.
* All inputs and supplementary baseline mappings are explicitly labeled `synthetic`.
* Clean separation between untouched originals (`input/`), scripts (`scripts/`), outputs (`output/`), and raw CLI evidence (`evidence/`).
