# Component B: landmark analysis (secondary)

This note explains the landmark analysis of Component B and its results. Each number names its source file. All files are under `outputs/b_survival/landmark/`, and the paths below are relative to that folder. The main cohort is `post_kev` and the main cut-off is 2024-07-01. Confidence intervals are 95% paired bootstrap intervals with 1,000 resamples.

## 1. Why landmarks

The day-0 model only sees what is known on the day a CVE is published. A public proof-of-concept (PoC) often appears on GitHub a few days later, and the day-0 model cannot use it. A landmark model asks the question again on a later day L:

- **Landmarks.** L = 0, 7 and 30 days after publication. L0 uses the same rows as the day-0 data.
- **At-risk rule.** A CVE is kept at landmark L only if it was not listed in KEV and not censored by day L. CVEs already listed in KEV are dropped, because nothing remains to predict for them.
- **Clock restart.** Time is counted from day L, not from publication. The outcome is a KEV listing after day L.
- **As-of-L features.** `poc_features_at` builds the PoC features from what was public by publication + L:
  - a PoC flag;
  - the log number of PoC repos;
  - the days since the first PoC.

  An Exploit-DB flag at L is built the same way. Nothing dated after L is used.

**Two versions of the PoC data at L7:**

- **As-known (main).** Counts the repos nomi-sec had listed by publication + L, including repos deleted later. It is rebuilt from the git history of nomi-sec/PoC-in-GitHub. Files have an `_asknown` suffix.
- **Snapshot (check).** Counts only the repos still present in the current nomi-sec snapshot. These are the files without the suffix.

## 2. Status

This analysis was added after the Week 1 evaluation protocol (`docs/COMPONENT_B_EVAL_PROTOCOL.md`), so it is **secondary**. The main claim of Component B does not change: the day-0 Cox model reaches a C-index of 0.773, against 0.731 for CVSS (`landmark_comparison.csv`, post_kev, L0, `day0_cox` and `cvss_rank`).

## 3. Results (post_kev, 2024-07-01)

**C-index [CI] and P@100.**

- L7 comes from `landmark_comparison_L7_asknown.csv` (as-known).
- L0 comes from `landmark_comparison.csv`. At L0 the two versions are almost the same, because few PoCs exist by publication day.

| model | L0 C-index | L0 P@100 | L7 C-index | L7 P@100 |
|---|---|---|---|---|
| landmark Cox | 0.775 [0.744–0.807] | 0.04 | **0.799 [0.751–0.845]** | **0.19 [0.11–0.27]** |
| day-0 Cox | 0.773 [0.741–0.805] | 0.03 | 0.757 [0.714–0.801] | 0.02 |
| CVSS | 0.731 [0.697–0.764] | 0.05 | 0.743 [0.692–0.791] | 0.04 |
| logistic 365d | 0.775 [0.744–0.808] | 0.01 | 0.750 [0.701–0.800] | 0.00 |

The L0 test set has 199 events and the L7 test set has 101.

**Paired differences, landmark Cox minus each baseline.** L7 comes from `landmark_differences_L7_asknown.csv`; L0 comes from `landmark_differences.csv`, which has the C-index only.

| compared with | L0 C-index | L7 C-index | L7 P@100 |
|---|---|---|---|
| day-0 Cox | +0.002 [−0.007, 0.014] | **+0.042 [0.018, 0.067]** | **+0.165 [0.088, 0.237]** |
| CVSS | **+0.045 [0.025, 0.067]** | **+0.056 [0.021, 0.092]** | **+0.153 [0.077, 0.224]** |
| logistic 365d | +0.000 [−0.015, 0.018] | **+0.049 [0.017, 0.080]** | **+0.19 [0.11, 0.27]** |

At L0 the landmark model adds nothing over the day-0 model, as expected. At L7 it beats every baseline on both metrics.

**As-known vs snapshot at L7.**

- As-known: `checks/as_known_refit_L7.csv`, `landmark_comparison_L7_asknown.csv`, `checks/p_at_k_L7_asknown.csv`.
- Snapshot: `landmark_comparison.csv`, `landmark_differences.csv`, `ablation/ablation_differences.csv`, `checks/p_at_k_L7.csv`.

| measure | as-known (main) | snapshot (check) |
|---|---|---|
| C-index | 0.799 [0.751–0.845] | 0.797 [0.750–0.843] |
| P@100 | 0.19 [0.11–0.27] | 0.17 [0.10–0.25] |
| Δ C-index vs day-0 Cox | +0.042 [0.018, 0.067] | +0.040 [0.015, 0.066] |
| Δ P@100 vs day-0 Cox | +0.165 [0.088, 0.237] | +0.145 [0.074, 0.222] |
| test CVEs with a PoC by day 7 | 801 | 705 |

The paired differences between the two versions are +0.002 [−0.002, 0.006] for the C-index and +0.02 [−0.03, 0.06] for P@100 (`checks/as_known_refit_L7_differences.csv`).

**P@k at L7, as-known** (`checks/p_at_k_L7_asknown.csv`). "Ties" gives the range of P@k over the possible orderings of tied scores. The snapshot check is in `checks/p_at_k_L7.csv`.

| model | P@50 | P@100 | P@200 |
|---|---|---|---|
| landmark Cox | 0.19 [0.08–0.30], ties 0.18–0.20 | 0.19 [0.11–0.27], 19 hits | 0.11 [0.065–0.155], 22 hits |
| CVSS | 0.04 (ties 0.00–0.10) | 0.04 (ties 0.00–0.05) | 0.03 (ties 0.025–0.03) |
| day-0 Cox | 0.02 (ties 0.00–0.10) | 0.02 (ties 0.00–0.05) | 0.03 |

With the snapshot data, the landmark P@50 was higher: 0.26 [0.12–0.40], with 13 hits.

**Other cut-offs and the full cohort.** These use the snapshot data only (`landmark_comparison.csv`, `landmark_differences.csv`).

- In post_kev, the L7 landmark C-index is 0.75, 0.74 and 0.80 at the 2022-07, 2023-01 and 2024-01 cut-offs. The 2022-01 cut-off has no train events at L7, so it was not fitted.
- In the full cohort, the landmark model beats day-0 Cox at L7 at all five cut-offs; every CI is above zero.

## 4. Ablation

Features were added in steps:

- (a) CVSS
- (b) CWE
- (c) Exploit-DB
- (d) PoC flag
- (e) repo count and days since the first PoC

L7 uses the as-known data (`ablation/ablation_metrics_L7_asknown.csv`, `ablation/ablation_differences_L7_asknown.csv`). L0 uses the snapshot files (`ablation/ablation_metrics.csv`, `ablation/ablation_differences.csv`).

- **CWE drives L0.** At L0, adding CWE raises the C-index by +0.043 [0.027, 0.060]. Later steps change almost nothing.
- **The PoC flag drives L7.** At L7 it adds +0.033 [0.012, 0.056] to the C-index and +0.089 [0.044, 0.140] to P@100. Exploit-DB adds nothing measurable.
- **The repo count lifts only the top of the list.** At L7 step (e) leaves the C-index flat at +0.003 [−0.001, 0.007]. It raises P@100 from 0.11 to 0.19 (+0.077 [0.004, 0.137]) and removes the ties: with the flag alone, the tie range was 0.10–0.18.

The snapshot check gives the same picture: +0.034 and +0.076 for step (d), and +0.070 in P@100 for step (e).

## 5. Checks

**Survivor bias** (`checks/survivor_bias_history.csv`). A PoC repo can be deleted from GitHub, so the current snapshot may miss PoCs that were public at the time. We replayed the full git history of nomi-sec/PoC-in-GitHub to count them.

- Over all CVEs, 59.4% of the repos ever listed are gone from the current snapshot.
- For the test CVEs, 26.6% are gone: 1,076 of 4,043 repos. For 214 test CVEs, every repo is gone.
- The as-known version, which counts these repos, gives the same C-index as the snapshot (Section 3). Survivor bias therefore does not inflate the L7 model.

**Listing lag** (same file). How quickly does nomi-sec list a new repo?

- The median time from repo creation to first listing is 0.16 days for test CVEs.
- 92.4% of repos are listed within 7 days.

So the repo creation date is a fair proxy for the date a PoC became known.

**Reverse causation** (`ablation/reverse_causation.csv`, snapshot data). A PoC may follow exploitation rather than predict it.

- CVEs that gained a first PoC between day 1 and day 7 were listed in KEV within 7 days after L at a rate of 0.85%. CVEs with no PoC were listed at 0.012%, about 70 times less often.
- Of 254 test CVEs whose first PoC came between day 1 and day 7, 14 were already in KEV on or before the PoC day.

With these data we cannot tell whether PoCs lead to exploitation or whether both follow attention to the same flaw. The landmark model should be read as a warning signal, not as evidence of cause.

## 6. Examples

The top 20 of the as-known L7 model are in `checks/top20_L7_asknown.csv`; the top 200 are in `checks/top200_L7_asknown.csv`. The snapshot check is in `checks/top20_L7.csv`.

All top 20 have a PoC by day 7, and 4 of them are hits (6 in the snapshot list). Three examples where the GitHub PoC came before both KEV and Exploit-DB:

- **GeoServer, CVE-2024-36401.** Rank 21 as-known (rank 20 in the snapshot list). Published 1 July 2024, PoC on 4 July, KEV on 15 July. It has no Exploit-DB entry.
- **ServiceNow, CVE-2024-4879.** Rank 20 as-known. Published 10 July 2024, PoC on 12 July, KEV on 29 July, Exploit-DB on 11 August 2025.
- **Apache Tomcat, CVE-2025-24813.** Rank 17 as-known. Published 10 March 2025, PoC on 13 March, KEV on 1 April, Exploit-DB on 7 April.

The as-known top 100 contains 81 misses (`checks/top200_L7_asknown.csv`), and they follow a clear pattern:

- **Attention, not exploitation.** All 81 have a PoC and a high CVSS score (median 9.1), but none was ever listed in KEV. Examples are OpenSSH CVE-2024-6387 (77 repos), Next.js and Vite.
- **No CPE.** 26 of the 81 misses have no CPE in NVD, against none of the 19 hits. These are niche or not-yet-analysed products.
- **Research PoCs.** Many misses are popular open-source and developer tools. Their PoCs come from researchers and from scanner tests, not from attacks.
- **Late NVD publication.** This pattern is new in the as-known list. Four old CVEs enter the top 20: three from 2018 (Android) and one from 2023 (FortiOS). NVD published them only in 2024–2025, years after a PoC was listed, so their "days since the first PoC" are 750 to 1,870 days. Their repos were deleted later, so the snapshot data did not show them.

## 7. Limitations

- **L30 is thin.** Only 105 train events remain at 2024-07-01. Its hazard ratios are implausibly large: 10.5 for the PoC flag and 38 for the log repo count in post_kev, and 67 for the PoC flag in the full cohort (`landmark_hazard_ratios_2024-07-01.csv`, snapshot). At the 2022-07-01 cut-off its C-index falls to 0.43 (`landmark_comparison.csv`). L30 is therefore not reported as a result.
- **Few hits.** P@100 rests on 17 hits (snapshot) to 19 hits (as-known), so its intervals are wide. P@50 moves from 0.26 to 0.19 between the two versions.
- **KEV is a lower bound.** KEV lists only exploitation that CISA has confirmed. Some "misses" may in fact be exploited.
- **"First" is measured only against Exploit-DB and KEV.** Vendor advisories, news and scanner signatures were not checked.
- **Vendor and product names are a heuristic.** They come from the CNA "affected" entry whose product the description names, else the CPE whose product it names, else the first CNA entry. NVD lists downstream products too, so the description decides. OpenSSH CVE-2024-6387 therefore shows as OpenBSD / OpenSSH, not Red Hat.
- **Only L7 at the main cut-off has an as-known version.** The other cut-offs, L0, the reverse-causation check and the hazard ratios use the snapshot data.

## 8. Calibration (post_kev, 2024-07-01)

The score export gives each CVE a 30, 90 and 365-day risk from both models (`d0_risk_*`, `lm_risk_*`). Both are conditional on the CVE's age at the decision day: the chance of a KEV listing in the next h days, given none so far. We checked whether these numbers can be read as probabilities (`calibration/calibration_summary.csv`, `calibration_bins.csv`, `reliability.png`).

The test CVEs are binned into deciles and a top-1% bin by predicted risk. Observed = 1 − Kaplan-Meier at h; expected = the sum of the predicted risks. The calibration slope is a Cox fit on the log of the predicted risk; 1 means well spread. The intervals are bootstrap 95% intervals. The L7 risk is counted from day 7, as in Section 3.

| Model | h (days) | Expected | Observed | E/O [95% CI] | Slope [95% CI] |
|---|---|---|---|---|---|
| Day-0 Cox | 30 | 89.0 | 124 | 0.72 [0.61–0.87] | 3.68 [3.15–4.21] |
| Day-0 Cox | 90 | 107.8 | 154 | 0.70 [0.60–0.82] | |
| Day-0 Cox | 365 | 151.6 | 191 | 0.79 [0.69–0.92] | |
| L7 as-known | 30 | 23.8 | 37 | 0.64 [0.48–0.93] | 1.27 [1.15–1.38] |
| L7 as-known | 90 | 42.9 | 58 | 0.74 [0.59–1.01] | |
| L7 as-known | 365 | 82.6 | 93 | 0.89 [0.73–1.10] | |

The slope is one number per model, so it is given once.

- **Too few listings.** Both models predict 11–36% fewer KEV listings than happened (E/O below 1).
- **Too flat.** Both slopes are above 1. The top-ranked CVEs are under-estimated several times over: in the top 1% the observed 30-day rate is 4 times the prediction for day-0 and 9 times for L7. The low deciles are over-estimated, but they hold few events.
- **The ranking is not affected.** The C-index and P@k in Section 3 measure the order, not the level.

**The risk columns are ranking scores, not probabilities.** The export metadata says so (`calibration` in `b_exploit_timing_scores.csv.metadata.json`), and the frontend is to show High / Medium / Low levels instead of percentages. Recalibration, for example with the slope above, is future work.
