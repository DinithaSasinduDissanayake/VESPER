"""Landmark Cox models, compared with the day-0 models on the same at-risk CVEs.

For each cohort x cut-off x landmark L, a Cox model (penalizer 0.01) is fitted
on the landmark train set with the day-0 features plus the as-of-L features:
  exploitdb_by_L, github_poc_by_L, log1p(github_poc_repo_count_by_L),
  days_since_first_poc_at_L (0 when there is no PoC; github_poc_by_L is the
  has-PoC indicator).
A train set with fewer than MIN_FIT_EVENTS events is not fitted.

Every model is scored on the SAME landmark test CVEs (still at risk at day L,
clock restarted at L) with the protocol metrics of evaluate.py:
  landmark_cox   the landmark model
  day0_cox       the existing day-0 Cox (fitted on the L=0 train set); its
                 Brier uses the conditional estimate 1 - S(L + t) / S(L)
  cvss_rank      the CVSS score
  logistic_365d  the existing day-0 logistic model; it estimates "listed within
                 365 days of publication", so its Brier is given only at L=0
Brier is at 30/90/365 days from L; P@100 counts a CVE as positive when it is
listed within 365 days from L.

Outputs (outputs/b_survival/landmark/):
  landmark_comparison.csv, landmark_differences.csv,
  landmark_hazard_ratios_<main cut-off>.csv
"""

import os
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd

from vesper.components.b_survival.cox_model import HORIZONS, fit_cox, hazard_ratios
from vesper.components.b_survival.evaluate import (
    N_BOOTSTRAP,
    all_metrics,
    bootstrap_c_index_difference,
    bootstrap_metrics,
)
from vesper.components.b_survival.features import FeatureEncoder, drop_missing_cvss
from vesper.components.b_survival.landmark import LANDMARK_SUBFOLDER, LANDMARKS
from vesper.components.b_survival.logistic_baseline import fit_logistic
from vesper.components.b_survival.split_data import MIN_TRAIN_EVENTS, load_survival_table
from vesper.components.b_survival.study_design import (
    COHORTS,
    CUTOFF_DATES,
    MAIN_CUTOFF,
    PROCESSED_SUBFOLDER,
)
from vesper.config import load_settings

MIN_FIT_EVENTS = 10
MAIN_COHORT = "post_kev"
THIN_LANDMARK = 30
MODELS = ("landmark_cox", "day0_cox", "cvss_rank", "logistic_365d")
PAIRS = (
    ("landmark_cox", "cvss_rank"),
    ("landmark_cox", "day0_cox"),
    ("landmark_cox", "logistic_365d"),
)
NEW_FEATURES = [
    "exploitdb_by_L",
    "github_poc_by_L",
    "log1p_github_poc_repo_count_by_L",
    "days_since_first_poc_at_L",
]
TOO_FEW = "too few events to trust"
NOT_FITTED = "not fitted"


class LandmarkEncoder(FeatureEncoder):
    """The day-0 encoding plus the as-of-L features.

    A new feature that is an exact copy of an earlier column in train (for
    example exploitdb_by_L and exploit_at_publication at L=0) is dropped, so
    the two are not split between two coefficients.
    """

    def fit(self, train):
        super().fit(train)
        features = self._encode(train, warn=False)[self.columns]
        self.dropped_duplicate = []
        for column in NEW_FEATURES:
            if column not in self.columns:
                continue
            earlier = self.columns[: self.columns.index(column)]
            if any(features[column].equals(features[c]) for c in earlier):
                self.dropped_duplicate.append(column)
        self.columns = [c for c in self.columns if c not in self.dropped_duplicate]
        return self

    def _encode(self, rows, warn):
        features = super()._encode(rows, warn)
        has_poc = rows["github_poc_by_L"].astype(bool)
        features["exploitdb_by_L"] = rows["exploitdb_by_L"].astype(bool).astype(int)
        features["github_poc_by_L"] = has_poc.astype(int)
        features["log1p_github_poc_repo_count_by_L"] = np.log1p(
            rows["github_poc_repo_count_by_L"].astype(float)
        )
        days = rows["days_since_first_poc_at_L"].astype(float)
        features["days_since_first_poc_at_L"] = days.where(has_poc, 0.0).fillna(0.0)
        return features


def fit_landmark_cox(train):
    """The landmark Cox model, or None if the train set has too few events."""
    if int(train["event"].sum()) < MIN_FIT_EVENTS:
        return None
    return fit_cox(train, LandmarkEncoder().fit(train), name="landmark_cox")


def landmark_predictions(landmark_model, day0_cox, logistic, test, landmark, horizons=HORIZONS):
    """{model: (risk, listed-by-t-days-from-L or None)} on the landmark test rows."""
    result = {}
    if landmark_model is not None:
        result["landmark_cox"] = (
            landmark_model.risk(test),
            landmark_model.listed_by(test, horizons),
        )
    ages = np.full(len(test), float(landmark))
    day0_listed = np.column_stack(
        [day0_cox.listed_within_next(test, ages, days) for days in horizons]
    )
    result["day0_cox"] = (day0_cox.risk(test), day0_listed)
    result["cvss_rank"] = (test["cvss_base_score"].to_numpy(dtype=float), None)
    chance = logistic.predict(test)
    listed = np.full((len(test), len(horizons)), np.nan)
    if landmark == 0 and 365 in horizons:
        listed[:, list(horizons).index(365)] = chance
    result["logistic_365d"] = (chance, listed if landmark == 0 else None)
    return result


def evaluate_landmark(
    day0_train, train, test, cohort, cutoff, landmark, n_resamples=N_BOOTSTRAP, models=None
):
    """Metric rows, difference rows and the landmark model of one cell.

    `models` may give the fitted day-0 Cox and logistic model (reused across L).
    """
    day0_train, _ = drop_missing_cvss(day0_train)
    train, _ = drop_missing_cvss(train)
    test, test_out = drop_missing_cvss(test)
    if models is None:
        day0_cox = fit_cox(day0_train, name="day0_cox")
        models = (day0_cox, fit_logistic(day0_train, 365, day0_cox.encoder))
    day0_cox, logistic = models
    landmark_model = fit_landmark_cox(train)
    predictions = landmark_predictions(landmark_model, day0_cox, logistic, test, landmark)

    time, event = test["duration_days"].to_numpy(), test["event"].to_numpy()
    train_events = int(train["event"].sum())
    trust = TOO_FEW if train_events < MIN_TRAIN_EVENTS else "ok"
    common = {
        "cohort": cohort,
        "cutoff": cutoff.isoformat(),
        "landmark_days": landmark,
        "main_cohort": cohort == MAIN_COHORT,
        "main_cutoff": cutoff == MAIN_CUTOFF,
        "thin": landmark == THIN_LANDMARK,
        "trust": trust,
        "train_rows": len(train),
        "train_events": train_events,
        "test_rows": len(test),
        "test_events": int(event.sum()),
        "test_left_out_no_cvss": test_out["rows"],
    }
    intervals = bootstrap_metrics(time, event, predictions, n_resamples)
    metric_rows = []
    for name in MODELS:
        row = {**common, "model": name}
        if name not in predictions:
            row["status"] = NOT_FITTED
            metric_rows.append(row)
            continue
        row["status"] = "fitted"
        risk, listed_by = predictions[name]
        for metric, value in all_metrics(time, event, risk, listed_by, fast=False).items():
            row[metric] = value
            row[f"{metric}_ci_lower"], row[f"{metric}_ci_upper"] = intervals[name][metric]
        metric_rows.append(row)

    difference_rows = []
    for name_a, name_b in PAIRS:
        row = {
            **{k: common[k] for k in ("cohort", "cutoff", "landmark_days", "thin", "trust")},
            "model": name_a,
            "compared_with": name_b,
        }
        if name_a in predictions:
            point, lower, upper = bootstrap_c_index_difference(
                time, event, predictions[name_a][0], predictions[name_b][0], n_resamples
            )
            row.update(
                status="fitted",
                c_index_difference=point,
                ci_lower=lower,
                ci_upper=upper,
                ci_above_zero=bool(lower > 0),
                ci_below_zero=bool(upper < 0),
            )
        else:
            row["status"] = NOT_FITTED
        difference_rows.append(row)
    return metric_rows, difference_rows, landmark_model


def new_feature_ratios(model, cohort, cutoff, landmark):
    """Hazard ratios with 95% CIs of the as-of-L features of one fitted model."""
    ratios = hazard_ratios(model)
    ratios = ratios[ratios["feature"].isin(NEW_FEATURES)].copy()
    ratios.insert(0, "landmark_days", landmark)
    ratios.insert(0, "cutoff", cutoff.isoformat())
    ratios.insert(0, "cohort", cohort)
    dropped = getattr(model.encoder, "dropped_duplicate", []) + [
        c for c in model.encoder.dropped_constant if c in NEW_FEATURES
    ]
    for column in dropped:
        ratios.loc[len(ratios)] = {
            "cohort": cohort,
            "cutoff": cutoff.isoformat(),
            "landmark_days": landmark,
            "feature": f"{column} (dropped: duplicate or constant in train)",
        }
    return ratios


def run_cutoff(landmark_dir, cohort, cutoff, landmarks, n_resamples):
    """Every landmark of one cohort and cut-off. The day-0 models are fitted once."""

    def load(landmark, part):
        path = landmark_dir / cohort / f"L{landmark}" / f"{part}_{cutoff.isoformat()}.csv"
        return load_survival_table(path)

    day0_train, _ = drop_missing_cvss(load(0, "train"))
    day0_cox = fit_cox(day0_train, name="day0_cox")
    models = (day0_cox, fit_logistic(day0_train, 365, day0_cox.encoder))
    metrics, differences, ratios = [], [], []
    for landmark in landmarks:
        m, d, model = evaluate_landmark(
            day0_train,
            load(landmark, "train"),
            load(landmark, "test"),
            cohort,
            cutoff,
            landmark,
            n_resamples,
            models,
        )
        metrics += m
        differences += d
        if model is not None and cutoff == MAIN_CUTOFF:
            ratios.append(new_feature_ratios(model, cohort, cutoff, landmark))
    return metrics, differences, ratios


def main(
    settings=None,
    cohorts=COHORTS,
    cutoffs=CUTOFF_DATES,
    landmarks=LANDMARKS,
    n_resamples=N_BOOTSTRAP,
    workers=None,
):
    settings = settings or load_settings()
    landmark_dir = settings.data_processed / PROCESSED_SUBFOLDER / LANDMARK_SUBFOLDER
    output_dir = settings.outputs / PROCESSED_SUBFOLDER / LANDMARK_SUBFOLDER
    output_dir.mkdir(parents=True, exist_ok=True)

    jobs = [(landmark_dir, c, k, landmarks, n_resamples) for c in cohorts for k in cutoffs]
    workers = workers or min(len(jobs), os.cpu_count() or 1)
    if workers == 1:
        results = [run_cutoff(*job) for job in jobs]
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(run_cutoff, *zip(*jobs, strict=True)))

    metrics = pd.DataFrame([row for r in results for row in r[0]])
    differences = pd.DataFrame([row for r in results for row in r[1]])
    ratio_frames = [frame for r in results for frame in r[2]]
    metrics.to_csv(output_dir / "landmark_comparison.csv", index=False)
    differences.to_csv(output_dir / "landmark_differences.csv", index=False)
    if ratio_frames:
        pd.concat(ratio_frames).to_csv(
            output_dir / f"landmark_hazard_ratios_{MAIN_CUTOFF.isoformat()}.csv", index=False
        )
    print("Saved to:", output_dir)
    return output_dir


if __name__ == "__main__":
    main()
