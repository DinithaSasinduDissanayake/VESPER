"""Landmark datasets: the at-risk CVEs at day L after publication.

For a landmark L (days after publication) a CVE is kept only if it was still
at risk at day L, and its clock is restarted at L. Its features are those
known on its decision day, publication + L. No model is fitted here.

Rules (L > 0):
  - an event (KEV listing) on or before day L: left out
  - censored before day L: left out (censored exactly at day L is kept)
  - train: publication + L must be before the cut-off day
Landmark 0 is the existing day-0 data: every row of split_at_cutoff is kept,
including the KEV listings on the publication day itself.

New columns, all worked out at the decision day (publication + L):
  exploitdb_by_L, github_poc_by_L, github_poc_repo_count_by_L,
  days_since_first_poc_at_L (missing if no PoC yet).
The existing day-0 columns are left unchanged.
"""

import pandas as pd

from vesper.components.b_survival.link_sources import as_day
from vesper.components.b_survival.poc_features import load_poc_repos, poc_features_at
from vesper.components.b_survival.split_data import (
    MIN_TRAIN_EVENTS,
    load_survival_table,
    save_split,
    split_at_cutoff,
)
from vesper.components.b_survival.study_design import (
    COHORTS,
    CUTOFF_DATES,
    PROCESSED_SUBFOLDER,
)
from vesper.components.b_survival.survival_table import OUTPUT_FILE_NAME, filter_cohort
from vesper.config import load_settings

LANDMARKS = (0, 7, 30)
LANDMARK_SUBFOLDER = "landmark"
SUMMARY_FILE_NAME = "landmark_summary.csv"
LANDMARK_COLUMNS = [
    "exploitdb_by_L",
    "github_poc_by_L",
    "github_poc_repo_count_by_L",
    "days_since_first_poc_at_L",
]


def at_risk(split, landmark, cutoff=None):
    """Boolean mask of the rows still at risk at day `landmark`."""
    duration = split["duration_days"]
    event = split["event"] == 1
    if landmark == 0:
        keep = pd.Series(True, index=split.index)
    else:
        keep = (event & (duration > landmark)) | (~event & (duration >= landmark))
    if cutoff is not None:
        decision_day = split["published_at"].dt.normalize() + pd.Timedelta(days=landmark)
        keep &= decision_day < as_day(cutoff)
    return keep


def landmark_features(rows, landmark, repos):
    """The four *_by_L columns, from what was known on publication + landmark."""
    decision_day = rows["published_at"].dt.normalize() + pd.Timedelta(days=landmark)
    out = pd.DataFrame(index=rows.index)
    exploit_day = rows["exploit_first_date"].dt.normalize()
    out["exploitdb_by_L"] = (exploit_day <= decision_day).to_numpy()

    if repos is None:
        raise ValueError("The GitHub PoC repo table is needed for landmark features")
    poc = poc_features_at(rows[["cve_id", "published_at"]], repos, decision_day)
    count = poc["github_poc_repo_count"].to_numpy()
    out["github_poc_by_L"] = count > 0
    out["github_poc_repo_count_by_L"] = count
    first = pd.Series(pd.to_datetime(poc["github_poc_date"].to_numpy(), utc=True), index=rows.index)
    out["days_since_first_poc_at_L"] = (decision_day - first) / pd.Timedelta(days=1)
    return out


def build_landmark(split, landmark, repos, cutoff=None):
    """Landmark dataset of one train or test split.

    split     a train or test table from split_at_cutoff (day-0 data)
    landmark  days after publication (L)
    repos     the GitHub PoC repo table (cve_id, created_at)
    cutoff    give it for a train split: publication + L must be before it
    """
    kept = split[at_risk(split, landmark, cutoff)].copy()
    kept["duration_days"] = kept["duration_days"] - landmark
    kept = pd.concat([kept, landmark_features(kept, landmark, repos)], axis=1)
    kept.insert(kept.columns.get_loc("duration_days"), "landmark_days", landmark)
    return kept.reset_index(drop=True)


def summary_row(cohort, cutoff, landmark, train, test, min_events=MIN_TRAIN_EVENTS):
    train_events = int(train["event"].sum())
    return {
        "cohort": cohort,
        "cutoff": cutoff.isoformat(),
        "landmark_days": landmark,
        "train_rows": len(train),
        "train_events": train_events,
        "test_rows": len(test),
        "test_events": int(test["event"].sum()),
        "test_pct_github_poc_by_L": 100 * test["github_poc_by_L"].mean() if len(test) else None,
        "too_few_events": train_events < min_events,
    }


def print_summary(rows):
    print()
    print(
        f"  {'cohort':<9}{'cut-off':<12}{'L':>3}{'train rows':>11}{'events':>8}"
        f"{'test rows':>11}{'events':>8}{'test %PoC':>10}"
    )
    for r in rows:
        mark = "  too few events to trust" if r["too_few_events"] else ""
        print(
            f"  {r['cohort']:<9}{r['cutoff']:<12}{r['landmark_days']:>3}{r['train_rows']:>11}"
            f"{r['train_events']:>8}{r['test_rows']:>11}{r['test_events']:>8}"
            f"{r['test_pct_github_poc_by_L']:>9.2f}%{mark}"
        )


def main(settings=None, cutoffs=CUTOFF_DATES, cohorts=COHORTS, landmarks=LANDMARKS):
    """Build and save every cohort x cut-off x landmark dataset."""
    settings = settings or load_settings()
    processed_dir = settings.data_processed / PROCESSED_SUBFOLDER
    out_dir = processed_dir / LANDMARK_SUBFOLDER

    table = load_survival_table(processed_dir / OUTPUT_FILE_NAME)
    repos = load_poc_repos(processed_dir)
    rows = []
    for cohort in cohorts:
        cohort_table = filter_cohort(table, cohort)
        for cutoff in cutoffs:
            train, test, _ = split_at_cutoff(cohort_table, cutoff, poc_repos=repos)
            for landmark in landmarks:
                lm_train = build_landmark(train, landmark, repos, cutoff=cutoff)
                lm_test = build_landmark(test, landmark, repos)
                folder = out_dir / cohort / f"L{landmark}"
                folder.mkdir(parents=True, exist_ok=True)
                save_split(lm_train, folder / f"train_{cutoff.isoformat()}.csv")
                save_split(lm_test, folder / f"test_{cutoff.isoformat()}.csv")
                rows.append(summary_row(cohort, cutoff, landmark, lm_train, lm_test))
    print_summary(rows)
    pd.DataFrame(rows).to_csv(out_dir / SUMMARY_FILE_NAME, index=False)
    print("Saved to:", out_dir)
    return out_dir


if __name__ == "__main__":
    main()
