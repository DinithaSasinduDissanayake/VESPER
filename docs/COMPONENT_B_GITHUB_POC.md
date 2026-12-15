# Component B: GitHub proof-of-concept (PoC) data

This note describes the GitHub PoC data that Component B links to its survival table. Every number in it comes from one of the files named in brackets.

## 1. Source

- **Repository:** nomi-sec/PoC-in-GitHub
- **Commit:** `f1be676` (commit date 2026-12-06)
- **Downloaded:** 2026-12-06
- **Licence:** CC0-1.0
- **Size:** 12,750 CVE files

[`data/raw/github_poc/manifest.json`]

| Source | Dates per repo | Reproducible snapshot | Licence | Decision |
|---|---|---|---|---|
| nomi-sec/PoC-in-GitHub | Yes: `created_at` for each repo | Yes: a pinned git commit | CC0 | **Used** |
| trickest/cve | No: lists links without repo creation dates | Yes | MIT | Not used |
| GitHub search API | Yes | No: rate limits, a cap of 1,000 results per query, and results that change over time | GitHub terms | Used only for the hand check |

## 2. Cleaning

| Step | Count |
|---|---|
| CVE files in the download | 12,750 |
| Dropped: the file name is not a valid CVE ID | −17 |
| Dropped: empty or unreadable | 0 |
| **CVEs after cleaning** | **12,733** |
| Repos listed | 30,008 |
| Dropped: forks, bad dates, duplicates | 0, 0, 0 |
| **Repos after cleaning** | **30,008** |
| CVEs whose first PoC is after the snapshot | 1,809 |

[`data/processed/b_survival/github_poc_clean_report.csv`]

The 17 files with a bad ID hold 18 more repos, so the raw repo total is 30,026. Those 18 repos are not part of the 30,008 above. The cleaner writes one row per CVE (`github_poc_clean.csv`) and one row per repo (`github_poc_repos.csv`).

## 3. Date rules

1. **First-seen date.** A repo's GitHub `created_at` is used as the date its PoC was first seen. A CVE's PoC date is the earliest `created_at` among its repos.
2. **PoC before publication.** If the PoC date is before the CVE's publication date, the days to PoC are set to 0 and `poc_before_publication` is set to 1.
3. **After the snapshot.** PoCs created after the data snapshot are ignored.
4. **Decision rule.** All model code gets its PoC columns from `poc_features_at(table, repos, decision)` in `poc_features.py`. This function counts only repos created on or before the decision day.
   - **Train splits:** the decision day is the day before the cut-off.
   - **Test splits:** the decision day is each CVE's own publication day. So on day 0, the only PoC feature a model may use is `github_poc_at_publication`.
5. **Same-day repos.** A repo created on the decision day counts as known, even if it was created hours later. The Exploit-DB flag follows the same rule.

Tests in `tests/components/b_survival/test_poc_features.py` check that a PoC dated one day after the decision day is not seen, in both train and test splits.

## 4. Quality

All numbers in this section come from [`outputs/b_survival/github_poc_quality.csv`]. In the test-set column, PoCs are counted as of the snapshot, so they include PoCs created after each CVE's publication.

**Coverage**

| | All CVEs | 2024-07-01 test set (post_kev) |
|---|---|---|
| CVEs | 308,574 | 43,213 |
| With a GitHub PoC | 3.2% | 3.1% |
| KEV CVEs with a PoC | 54.8% (840 of 1,534) | 49.2% (98 of 199) |

**Lead time**

| | All CVEs | 2024-07-01 test set |
|---|---|---|
| CVEs with both a PoC and an Exploit-DB entry | 1,141 | 98 |
| PoC before Exploit-DB / on the same day | 54.6% / 6.7% | 82.7% / 2.0% |
| Median days from PoC to Exploit-DB | 1 | 40.5 |
| PoC before KEV listing / on the same day | 66.0% / 3.9% | 49.0% / 2.0% |
| Median lead from PoC to KEV listing (days) | 31.5 | 0 |

**Days from publication to first PoC** (number of CVEs)

| | 0 | 1–7 | 8–30 | 31–90 | 91–365 | >365 |
|---|---|---|---|---|---|---|
| All CVEs | 3,462 | 1,501 | 1,079 | 1,028 | 1,365 | 1,495 |
| 2024-07-01 test set | 476 | 260 | 160 | 124 | 220 | 102 |

The 0-day bin includes the 2,710 CVEs whose PoC came before publication [`data/processed/b_survival/survival_table.csv`, column `poc_before_publication`].

**Hand checks**

- **20 KEV CVEs, checked against GitHub search.** The first-PoC date matched in 15 of 20. In 2 cases, nomi-sec missed an earlier repo: one plain miss and one repo named for two CVEs. In the other 3, GitHub search found a repo that is not a real PoC for this CVE. [`outputs/b_survival/github_poc/hand_check.csv`]
- **20 random repos created before publication** (out of 2,710). Of the 20:
  - 13 are real early PoCs or disclosures by the reporter
  - 4 hold only advisory text
  - 2 are uncertain, because their last push came months after creation
  - 1 is an older tool that was later tagged with the CVE

  [`outputs/b_survival/github_poc/prepublication_hand_check.csv`]

## 5. Limitations

- **Repo date, not code date.** `created_at` is when the repo was created, which can be before the exploit code was added. Repos that are pushed to much later, or reused, can make a PoC look earlier than it was.
- **Survivor bias.** Repos deleted before the snapshot are missing, so PoCs that were taken down are not counted.
- **Repos for two CVEs.** nomi-sec can miss a repo whose name covers two CVEs (1 of the 20 KEV checks).
- **Not all day-0 PoCs are exploits.** In the pre-publication sample, 7 of 20 were advisories, uncertain or reused repos, so `github_poc_at_publication` sometimes flags something that is not exploit code.
- **Recent CVEs show a weaker lead over KEV.** For all CVEs, the median lead is 31.5 days. In the 2024-07-01 test set, it is 0 days. Recent CVEs have had less time to gain a PoC before the snapshot, and KEV now lists CVEs faster.
- **A missing PoC does not mean there is no exploit.** Only 54.8% of KEV CVEs, which are known to be exploited, have a GitHub PoC.

## 6. What this means for modelling

At publication, only a small share of CVEs have a GitHub PoC: 476 of the 43,213 in the main test set, counted as of the snapshot. So a day-0 PoC flag alone can change few scores. Most PoCs appear in the days and months after publication. The next step is a landmark model that scores CVEs at days 0, 7 and 30 after publication, with PoC features at each landmark taken from `poc_features_at`.
