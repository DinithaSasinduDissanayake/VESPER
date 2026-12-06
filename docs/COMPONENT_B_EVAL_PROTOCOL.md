# Component B: evaluation protocol

These rules are fixed **before** the week-1 baselines are run. A result that is reported must follow them, whichever model wins.

## 1. Data and cohort
- Survival table: one row per CVE. The clock starts at NVD publication and stops at the CISA KEV listing (`event = 1`) or at the snapshot date of 2026-10-01 (`event = 0`, censored) (`survival_table.py:60-63`).
- Main cohort: `post_kev`, meaning CVEs published on or after 2021-11-03. `full` is reported as a comparison (`study_design.py:38-45`).
- Rows are dropped for two reasons only: `already_exploited` rows (listed in KEV before publication), and rows without a CVSS 3.x score. Every dropped row is counted and reported.

## 2. Split (no look-ahead)
- Cut-offs: 2022-01-01, 2022-07-01, 2023-01-01, 2024-01-01 and **2024-07-01 (main)** (`study_design.py:21-28`).
- Train set: CVEs published before the cut-off. A train event that happens after the cut-off is re-censored at the cut-off (`split_data.py:51-74`).
- Test set: CVEs published in the 365 days from the cut-off (`split_data.py:77-87`).
- **All 5 cut-offs are reported.** A cut-off may not be dropped because its result is bad.

## 3. Minimum training events
- A cut-off whose train set has **fewer than 100 events** is still run and reported, marked *"too few events to trust"* (`split_data.py:24`). It is never left out.

## 4. Horizons and metrics
| Metric | Horizons | Notes |
|---|---|---|
| Harrell's C-index | whole follow-up | A tied risk counts ½ (`evaluate.py:50-75`). |
| IPCW Brier score and Brier skill against KM | 30 / 90 / 365 days | Only for models that give probabilities. A horizon longer than the train follow-up is marked as extrapolated. |
| Precision@100 | label = listed within 365 days | CVEs tied at place 100 are shared out evenly (expected value) (`evaluate.py:114-130`). |
| Logistic baseline | its own horizon (30 / 90 / 365 days) | Scored with the same `evaluate.py` functions: C-index, IPCW Brier at its own horizon, P@100, on the same test CVEs as every other model. AUC per horizon is an extra. Train CVEs censored before the horizon are left out; the count is reported per horizon. |

## 5. Uncertainty and comparison
- 1,000 bootstrap resamples of the test set, with seed 20261001 and a 95% percentile CI (`evaluate.py:26-29`).
- **Paired** bootstrap: every model is scored on the same resamples, and each difference (model − CVSS) gets its own 95% CI (`evaluate.py:186-208`).
- Models compared: Cox, logistic (per horizon), the rule baseline (exploit at publication first, then CVSS), CVSS rank, and KM reference.
- Paired C-index pairs: cox vs cvss_rank, logistic vs cvss_rank, logistic vs cox, rule_baseline vs cvss_rank.

## 6. Success rule
Cox is judged **better than CVSS** only if, at the **main cut-off 2024-07-01** (`post_kev`), the 95% CI of the paired C-index difference (Cox − CVSS) lies entirely above 0. All 5 cut-offs are reported with their CIs whatever the result, but only 2024-07-01 decides success. Precision@100 and Brier are reported next to the C-index, win or lose.

This protocol was written after the PP1 results (C-index 0.773 vs 0.731 at 2024-07-01) were already known.

## 7. Honesty rules
- No hyper-parameter, feature or cut-off is changed after the test results have been seen.
- Every number in the report names its output file under `outputs/b_survival/`.
