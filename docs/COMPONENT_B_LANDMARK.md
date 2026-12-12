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

## 2. Status

This analysis was added after the Week 1 evaluation protocol (`docs/COMPONENT_B_EVAL_PROTOCOL.md`), so it is **secondary**. The main claim of Component B does not change: the day-0 Cox model reaches a C-index of 0.773, against 0.731 for CVSS (`landmark_comparison.csv`, post_kev, L0, `day0_cox` and `cvss_rank`).

For L7, the **main version** of the PoC features is the *as-known* version. It counts the repos nomi-sec had listed by publication + 7, including repos deleted later. The version built from the current snapshot is kept as a check.

## 3. Results (post_kev, 2024-07-01)

**C-index [CI] and P@100** (`landmark_comparison.csv`, snapshot PoC data):

| model | L0 C-index | L0 P@100 | L7 C-index | L7 P@100 |
|---|---|---|---|---|
| landmark Cox | 0.775 [0.744–0.807] | 0.04 | 0.797 [0.750–0.843] | 0.17 |
| day-0 Cox | 0.773 [0.741–0.805] | 0.03 | 0.757 [0.714–0.801] | 0.02 |
| CVSS | 0.731 [0.697–0.764] | 0.05 | 0.743 [0.692–0.791] | 0.04 |
| logistic 365d | 0.775 [0.744–0.808] | 0.01 | 0.750 [0.701–0.800] | 0.00 |

The L0 test set has 199 events and the L7 test set has 101.

**Paired C-index differences, landmark Cox minus each baseline** (`landmark_differences.csv`):

| compared with | L0 | L7 |
|---|---|---|
| day-0 Cox | +0.002 [−0.007, 0.014] | **+0.040 [0.015, 0.066]** |
| CVSS | **+0.045 [0.025, 0.067]** | **+0.054 [0.019, 0.090]** |
| logistic 365d | +0.000 [−0.015, 0.018] | **+0.046 [0.015, 0.079]** |

At L0 the landmark model adds nothing over the day-0 model, as expected, since few PoCs exist on day 0. At L7 it beats every baseline. The paired P@100 differences at L7 are +0.145 [0.074, 0.222] against day-0 Cox and +0.133 [0.068, 0.208] against CVSS (`ablation/ablation_differences.csv`, `e_full`).

**As-known (main) vs snapshot (check), L7** (`checks/as_known_refit_L7.csv`, `checks/as_known_refit_L7_differences.csv`):

| PoC data | C-index | P@100 |
|---|---|---|
| as-known (main) | 0.799 [0.751–0.845] | 0.19 [0.11–0.27] |
| snapshot (check) | 0.797 [0.750–0.843] | 0.17 [0.10–0.25] |
| difference | +0.002 [−0.002, 0.006] | +0.02 [−0.03, 0.06] |

With the as-known data, the number of test CVEs with a PoC by day 7 rises from 705 to 801. The flag changes for 172 test CVEs and 1,503 train CVEs, yet the results barely move.

**P@k at L7** (`checks/p_at_k_L7.csv`, snapshot model). "Ties" gives the range of P@k over the possible orderings of tied scores.

| model | P@50 | P@100 | P@200 |
|---|---|---|---|
| landmark Cox | 0.26 [0.12–0.40], 13 hits | 0.17 [0.10–0.25], 17 hits | 0.10 [0.06–0.14], 20 hits |
| CVSS | 0.04 (ties 0.00–0.10) | 0.04 (ties 0.00–0.05) | 0.03 (ties 0.025–0.03) |
| day-0 Cox | 0.02 (ties 0.00–0.10) | 0.02 (ties 0.00–0.05) | 0.03 |

**Other cut-offs and the full cohort** (`landmark_comparison.csv`, `landmark_differences.csv`):

- In post_kev, the L7 landmark C-index is 0.75, 0.74 and 0.80 at the 2022-07, 2023-01 and 2024-01 cut-offs. The 2022-01 cut-off has no train events at L7, so it was not fitted.
- In the full cohort, the landmark model beats day-0 Cox at L7 at all five cut-offs; every CI is above zero.

## 4. Ablation

Features were added in steps (a) CVSS, (b) CWE, (c) Exploit-DB, (d) PoC flag and (e) repo count and days since the first PoC. Source: `ablation/ablation_metrics.csv` and `ablation/ablation_differences.csv`.

- **CWE drives L0.** Adding CWE raises the C-index by +0.043 [0.027, 0.060]. Later steps change almost nothing at L0.
- **The PoC flag drives L7.** It adds +0.034 [0.014, 0.056] to the C-index and +0.076 [0.030, 0.124] to P@100. Exploit-DB adds nothing measurable.
- **The repo count lifts only the top of the list.** At L7 it leaves the C-index flat (−0.000 [−0.006, 0.006]) but raises P@100 from 0.10 to 0.17 (+0.070 [0.019, 0.131]). It also removes the ties: the tie range was 0.07–0.15 with the flag alone.

## 5. Checks

**Survivor bias** (`checks/survivor_bias_history.csv`). A PoC repo can be deleted from GitHub, so the current snapshot may miss PoCs that were public at the time. We replayed the full git history of nomi-sec/PoC-in-GitHub to count them.

- Over all CVEs, 59.4% of the repos ever listed are gone from the current snapshot.
- For the test CVEs, 26.6% are gone: 1,076 of 4,043 repos. For 214 test CVEs, every repo is gone.
- The as-known refit in Section 3 gives the same result, so survivor bias does not inflate the L7 model.

**Listing lag** (same file). How quickly does nomi-sec list a new repo?

- The median time from repo creation to first listing is 0.16 days for test CVEs.
- 92.4% of repos are listed within 7 days.

So the repo creation date is a fair proxy for the date a PoC became known.

**Reverse causation** (`ablation/reverse_causation.csv`). A PoC may follow exploitation rather than predict it.

- CVEs that gained a first PoC between day 1 and day 7 were listed in KEV within 7 days after L at a rate of 0.85%. CVEs with no PoC were listed at 0.012%, about 70 times less often.
- Of 254 test CVEs whose first PoC came between day 1 and day 7, 14 were already in KEV on or before the PoC day.

With these data we cannot tell whether PoCs lead to exploitation or whether both follow attention to the same flaw. The landmark model should be read as a warning signal, not as evidence of cause.

## 6. Examples

The top 20 of the snapshot L7 model are in `checks/top20_L7.csv`, and the top 200 are in `checks/top200_L7.csv`. All top 20 have a PoC by day 7, and 6 of them are hits. In these three hits, the GitHub PoC came before both KEV and Exploit-DB:

- **GeoServer, CVE-2024-36401.** Published 1 July 2024, PoC on 4 July, KEV on 15 July. It has no Exploit-DB entry.
- **ServiceNow, CVE-2024-4879.** Published 10 July 2024, PoC on 12 July, KEV on 29 July, Exploit-DB on 11 August 2025.
- **Apache Tomcat, CVE-2025-24813.** Published 10 March 2025, PoC on 13 March, KEV on 1 April, Exploit-DB on 7 April.

The top 100 contains 83 misses, and they follow a clear pattern:

- **Attention, not exploitation.** All 83 have a PoC and a high CVSS score (median 8.8), but none was ever listed in KEV. Examples are OpenSSH CVE-2024-6387 (62 repos), Next.js and Vite.
- **No CPE.** 32 of the 83 misses have no CPE in NVD, against none of the 17 hits. These are niche or not-yet-analysed products.
- **Research PoCs.** Many misses are popular open-source and developer tools. Their PoCs come from researchers and from scanner tests, not from attacks.

## 7. Limitations

- **L30 is thin.** Only 105 train events remain at 2024-07-01. Its hazard ratios are implausibly large: 10.5 for the PoC flag and 38 for the log repo count in post_kev, and 67 for the PoC flag in the full cohort (`landmark_hazard_ratios_2024-07-01.csv`). At the 2022-07-01 cut-off its C-index falls to 0.43 (`landmark_comparison.csv`). L30 is therefore not reported as a result.
- **Few hits.** P@100 rests on 17 hits (snapshot) to 19 hits (as-known), so its intervals are wide.
- **KEV is a lower bound.** KEV lists only exploitation that CISA has confirmed. Some "misses" may in fact be exploited.
- **"First" is measured only against Exploit-DB and KEV.** Vendor advisories, news and scanner signatures were not checked.
- **Vendor and product names are a heuristic.** In the top-20 table they are chosen from the NVD CPE list, preferring the product named in the description.
