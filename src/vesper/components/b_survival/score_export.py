"""Export Component B exploit-timing scores for Component D, as shared Score records."""

import dataclasses
import json
import os
import tempfile
import warnings
from datetime import UTC, datetime, time
from pathlib import Path

import numpy as np
import pandas as pd

from vesper.components.b_survival.cox_model import fit_cox
from vesper.components.b_survival.features import NUMERIC_COLUMN, drop_missing_cvss
from vesper.components.b_survival.landmark import (
    LANDMARK_SUBFOLDER,
    build_landmark,
    landmark_features,
)
from vesper.components.b_survival.landmark_model import fit_landmark_cox
from vesper.components.b_survival.poc_history import (
    LISTINGS_FILE_NAME,
    as_known_repos,
    read_listings,
)
from vesper.components.b_survival.reasons import reasons_for_rows
from vesper.components.b_survival.split_data import load_survival_table, split_at_cutoff
from vesper.components.b_survival.study_design import (
    KEV_START_DATE,
    PROCESSED_SUBFOLDER,
    SNAPSHOT_DATE,
)
from vesper.components.b_survival.survival_table import OUTPUT_FILE_NAME, filter_cohort
from vesper.config import load_settings
from vesper.contracts.score import Component, Score, ScoreKind, ScoreStatus

# The look-ahead window, in days. Component D's fusion uses 30.
HORIZON_DAYS = 30
COHORT = "post_kev"
# 0.2: piecewise-constant baseline hazard (0.1 used the Breslow step baseline)
MODEL_VERSION_SUFFIX = "0.2"
RAW_OUTPUT_FILE = "b_exploit_timing_probability.csv"
OUTPUT_FILE = "b_exploit_timing_scores.csv"
SCORE_COLUMNS = [
    "cve_id",
    "component",
    "decision_time",
    "horizon_days",
    "score",
    "score_kind",
    "status",
    "reason",
    "model_version",
    "trained_through",
    "snapshot_date",
]

REASON_ALREADY_EXPLOITED = "Listed in CISA KEV before the decision time."
REASON_NOT_ELIGIBLE = (
    f"Published before the KEV catalogue started ({KEV_START_DATE.isoformat()}); "
    "outside the post_kev modelling cohort."
)
REASON_NO_CVSS = "No CVSS 3.x score: a model input is missing."
REASON_EXTRAPOLATED = "The horizon reaches past the longest train follow-up; not extrapolated."

# Extra columns after the 11 Score columns. Component D reads only the 11; these
# add the 30/90/365-day estimates of both models, the L7 landmark ("updated
# forecast", as-known GitHub PoC listings) and three plain-word reasons.
RISK_HORIZONS = (30, 90, 365)
LANDMARK_DAYS = 7
LANDMARK_VERSION_SUFFIX = "0.1"
LATE_NVD_DAYS = 365
EXTRA_COLUMNS = [
    "known_kev",
    *[f"d0_risk_{h}d" for h in RISK_HORIZONS],
    "landmark_used",
    *[f"lm_risk_{h}d" for h in RISK_HORIZONS],
    "lm_model_version",
    "lm_status",
    "lm_reason",
    "reason_1",
    "reason_2",
    "reason_3",
    f"poc_repos_by_L{LANDMARK_DAYS}",
    f"days_since_first_poc_at_L{LANDMARK_DAYS}",
    "lm_percentile_30",
    "level_source",
    "first_poc_date",
]
REASON_TOO_YOUNG = (
    f"Younger than {LANDMARK_DAYS} days: the updated (L{LANDMARK_DAYS}) forecast starts on "
    f"day {LANDMARK_DAYS}."
)
REASON_NO_LANDMARK = "No L7 landmark model: the GitHub PoC listings were not available."
REASON_LATE_NVD = "PoC existed over 1 year before NVD publication (late NVD entry)"
EXTRA_SEMANTICS = {
    "known_kev": "Listed in CISA KEV before the decision day; every forecast column is empty.",
    "d0_risk_<h>d": "Day-0 Cox: 1 - S(age + h | x) / S(age | x), the chance of a KEV listing "
    "in the next h days given none so far. Empty past the longest train follow-up.",
    "landmark_used": "L7 when the updated forecast is given, otherwise none.",
    "lm_risk_<h>d": "L7 landmark Cox (as-known GitHub PoC listings by publication + 7): "
    "1 - S_L(a + h) / S_L(a), a = age - 7, the chance of a KEV listing in the next h days "
    "given none so far. At age 7 this is the chance from day 7.",
    "lm_status, lm_reason": "As status and reason, for the L7 forecast. lm_reason also flags "
    "a late NVD entry (first PoC over 1 year before publication); the score is kept.",
    "reason_<n>": "Plain-word reasons from the factors that raise the risk most "
    "(coef x (value - train mean)); from the L7 model when it is used, else day-0.",
    "poc_repos_by_L7, days_since_first_poc_at_L7": "The L7 PoC inputs (as-known).",
    "lm_percentile_30": "Percentile of lm_risk_30d among the CVEs with landmark_used = L7 "
    "(rank / N, average ranks for ties within 1e-9 relative, in (0, 1]). Empty when L7 "
    "is not used.",
    "level_source": "Which percentile gives the High/Medium/Low level: L7 (lm_percentile_30) "
    "when landmark_used = L7, day0 (score) for the other available CVEs, else empty.",
    "first_poc_date": "Day of the first GitHub PoC repo nomi-sec had listed before the "
    "decision time (as-known listings, forks left out). Empty without a listing or "
    "without the listings cache.",
}
LANDMARK_CONDITIONING = (
    "lm_risk_<h>d is conditional on the CVE's current age, like d0_risk_<h>d: the chance "
    "of a KEV listing in the next h days from the decision day, given none so far. It is "
    "not counted from day 7, except for a CVE that is exactly 7 days old."
)
LISTINGS_DEPENDENCY = (
    "The L7 columns need the as-known GitHub PoC listings cache "
    "data/processed/b_survival/github_poc_listings.csv (written by landmark_checks.py from "
    "the nomi-sec history; gitignored). Without it the export warns and gives day-0 only. "
    "Listings dated on or after the decision time are ignored."
)
CALIBRATION_NOTE = (
    "d0_risk_* and lm_risk_* are ranking scores, not probabilities. On the post_kev "
    "2024-07-01 test set both models predict fewer KEV listings than happened "
    "(expected/observed below 1) and are too flat (calibration slope above 1): the "
    "top-ranked CVEs are under-estimated several times over."
)
CALIBRATION_FILE_PARTS = (LANDMARK_SUBFOLDER, "calibration", "calibration_summary.csv")


def start_of_day(day):
    """00:00 UTC of a date, as a timezone-aware datetime."""
    return datetime.combine(day, time(0, 0), tzinfo=UTC)


def model_version(trained_through, kind="cox"):
    return f"b_survival-{kind}-{trained_through.date().isoformat()}-{MODEL_VERSION_SUFFIX}"


def scoring_train(table, trained_through, cohort=COHORT):
    """The cohort's CVEs published before trained_through, with a CVSS score."""
    train, _, _ = split_at_cutoff(filter_cohort(table, cohort), trained_through.date())
    return drop_missing_cvss(train)[0]


def fit_scoring_model(table, trained_through, cohort=COHORT):
    """Fit the Cox model on the cohort's CVEs published before trained_through."""
    return fit_cox(scoring_train(table, trained_through, cohort))


def landmark_model_version(trained_through):
    day = trained_through.date().isoformat()
    return f"b_survival-landmark{LANDMARK_DAYS}-asknown-{day}-{LANDMARK_VERSION_SUFFIX}"


def known_repos(listings, decision_time):
    """As-known repo table: repos nomi-sec had listed before the decision time."""
    listed = listings[listings["first_listed"] < pd.Timestamp(decision_time)]
    return as_known_repos(listed)


def fit_landmark_scoring_model(table, trained_through, listings, cohort=COHORT):
    """The L7 landmark Cox model and its train rows (None, None if too few events)."""
    train = scoring_train(table, trained_through, cohort)
    repos = known_repos(listings, trained_through)
    rows = build_landmark(train, LANDMARK_DAYS, repos, cutoff=trained_through.date())
    model = fit_landmark_cox(rows)
    return (model, rows) if model is not None else (None, None)


def build_extra_columns(
    table,
    records,
    decision_time,
    model,
    train,
    landmark_model=None,
    landmark_train=None,
    listings=None,
    trained_through=None,
    *,
    d0_means=None,
    lm_means=None,
    repos=None,
    lm_population=None,
):
    """The EXTRA_COLUMNS for the records of build_timing_scores, in the same order.

    d0_means, lm_means and repos may be given to skip recomputing them (the API
    scores one CVE at a time): the train feature means of each model, and
    known_repos(listings, decision_time). lm_population is the sorted lm_risk_30d of
    every CVE with L7 used; lm_percentile_30 is then the rank among them (with the
    CVE itself in it). Without it the rows given are the population.
    """
    decision = pd.Timestamp(decision_time).tz_convert("UTC")
    rows = table[table["published_at"] < decision].reset_index(drop=True)
    if list(rows["cve_id"]) != [r.cve_id for r in records]:
        raise ValueError("The records do not match the survival table rows")
    age = (decision.normalize() - rows["published_at"].dt.normalize()).dt.days.to_numpy()
    status = np.array([r.status.value for r in records])
    has_cvss = rows[NUMERIC_COLUMN].notna().to_numpy()
    out = pd.DataFrame(index=rows.index, columns=EXTRA_COLUMNS, dtype=object)
    out["known_kev"] = status == ScoreStatus.ALREADY_EXPLOITED.value

    # Day-0 model, from the CVE's age
    available = status == ScoreStatus.AVAILABLE.value
    for h in RISK_HORIZONS:
        ok = available & (age + h <= model.train_max_follow_up)
        values = np.full(len(rows), np.nan)
        if ok.any():
            values[ok] = model.listed_within_next(rows[ok], age[ok], h)
        out[f"d0_risk_{h}d"] = values

    # L7 landmark model, from day 7
    out["landmark_used"] = "none"
    eligible = (status != ScoreStatus.NOT_ELIGIBLE.value) & ~out["known_kev"].to_numpy()
    lm_status = np.where(
        out["known_kev"], ScoreStatus.ALREADY_EXPLOITED.value, ScoreStatus.NOT_ELIGIBLE.value
    ).astype(object)
    lm_reason = np.where(out["known_kev"], REASON_ALREADY_EXPLOITED, REASON_NOT_ELIGIBLE)
    lm_reason = lm_reason.astype(object)
    lm_status[eligible & ~has_cvss] = ScoreStatus.ABSTAINED.value
    lm_reason[eligible & ~has_cvss] = REASON_NO_CVSS
    candidates = eligible & has_cvss
    young = candidates & (age < LANDMARK_DAYS)
    lm_status[young] = ScoreStatus.ABSTAINED.value
    lm_reason[young] = REASON_TOO_YOUNG
    old_enough = candidates & ~young
    if repos is None and listings is not None:
        repos = known_repos(listings, decision)
    if landmark_model is None:
        lm_status[old_enough] = ScoreStatus.ABSTAINED.value
        lm_reason[old_enough] = REASON_NO_LANDMARK
        old_enough = np.zeros(len(rows), dtype=bool)
    for h in RISK_HORIZONS:
        out[f"lm_risk_{h}d"] = np.nan
    lm_used = np.zeros(len(rows), dtype=bool)
    if old_enough.any():
        lm_rows = rows[old_enough].copy()
        lm_rows = pd.concat(
            [lm_rows, landmark_features(lm_rows, LANDMARK_DAYS, repos)],
            axis=1,
        )
        since = (age[old_enough] - LANDMARK_DAYS).astype(float)
        idx = np.flatnonzero(old_enough)
        for h in RISK_HORIZONS:
            ok = since + h <= landmark_model.train_max_follow_up
            values = np.full(len(lm_rows), np.nan)
            if ok.any():
                values[ok] = landmark_model.listed_within_next(lm_rows[ok], since[ok], h)
            out.loc[idx, f"lm_risk_{h}d"] = values
        has_30 = out.loc[idx, f"lm_risk_{RISK_HORIZONS[0]}d"].notna().to_numpy()
        lm_status[idx] = np.where(has_30, ScoreStatus.AVAILABLE.value, ScoreStatus.ABSTAINED.value)
        lm_reason[idx] = np.where(has_30, None, REASON_EXTRAPOLATED)
        lm_used[idx[has_30]] = True
        count = lm_rows["github_poc_repo_count_by_L"].to_numpy()
        days = lm_rows["days_since_first_poc_at_L"].to_numpy(dtype=float)
        out.loc[idx, f"poc_repos_by_L{LANDMARK_DAYS}"] = count
        out.loc[idx, f"days_since_first_poc_at_L{LANDMARK_DAYS}"] = days
        late = has_30 & (days - LANDMARK_DAYS > LATE_NVD_DAYS)
        lm_reason[idx[late]] = REASON_LATE_NVD
    out.loc[lm_used, "landmark_used"] = f"L{LANDMARK_DAYS}"
    lm_30 = out.loc[lm_used, f"lm_risk_{RISK_HORIZONS[0]}d"].to_numpy(dtype=float)
    out["lm_percentile_30"] = np.nan
    if lm_used.any():
        population = np.sort(lm_30) if lm_population is None else lm_population
        out.loc[lm_used, "lm_percentile_30"] = rank_in(population, lm_30)
    out["level_source"] = np.where(lm_used, "L7", np.where(available, "day0", None))
    out["first_poc_date"] = first_poc_dates(rows["cve_id"], repos)
    out["lm_status"] = lm_status
    out["lm_reason"] = lm_reason
    if trained_through is not None:
        out.loc[lm_used, "lm_model_version"] = landmark_model_version(trained_through)

    # Reasons: from the L7 model when it is used, else from day-0
    reasons = [[] for _ in range(len(rows))]
    d0_only = available & ~lm_used
    if d0_only.any():
        d0_rows = rows[d0_only]
        means = model.features(train).mean() if d0_means is None else d0_means
        texts = reasons_for_rows(model, d0_rows, means, d0_rows[NUMERIC_COLUMN])
        for i, text in zip(np.flatnonzero(d0_only), texts, strict=True):
            reasons[i] = text
    if lm_used.any():
        position = {cve: i for i, cve in enumerate(rows["cve_id"])}
        used_rows = lm_rows[lm_used[idx]]
        means = landmark_model.features(landmark_train).mean() if lm_means is None else lm_means
        texts = reasons_for_rows(
            landmark_model, used_rows, means, used_rows[NUMERIC_COLUMN], LANDMARK_DAYS
        )
        for cve, text in zip(used_rows["cve_id"], texts, strict=True):
            reasons[position[cve]] = text
    for n in range(3):
        out[f"reason_{n + 1}"] = [text[n] if len(text) > n else None for text in reasons]
    repos = f"poc_repos_by_L{LANDMARK_DAYS}"
    out[repos] = pd.to_numeric(out[repos]).astype("Int64")
    out["known_kev"] = out["known_kev"].astype(bool)
    return out.reset_index(drop=True)


def build_timing_scores(
    table,
    model,
    *,
    decision_time,
    trained_through,
    snapshot_date=SNAPSHOT_DATE,
    horizon_days=HORIZON_DAYS,
    cohort=COHORT,
):
    """Raw estimates for every CVE of the survival table published before decision_time.

    Returns one Score per CVE, in the order of the table.
    """
    if decision_time.tzinfo is None or trained_through.tzinfo is None:
        raise ValueError("decision_time and trained_through must include a time zone")
    if trained_through > decision_time:
        raise ValueError("trained_through must not be after decision_time")
    if isinstance(horizon_days, bool) or not isinstance(horizon_days, int) or horizon_days <= 0:
        raise ValueError("horizon_days must be a positive integer")
    if table["cve_id"].duplicated().any():
        raise ValueError("The survival table has duplicate CVE IDs")

    decision = pd.Timestamp(decision_time).tz_convert("UTC")
    decision_day = decision.normalize()
    rows = table[table["published_at"] < decision].reset_index(drop=True)
    published_day = rows["published_at"].dt.normalize()
    age_days = (decision_day - published_day).dt.days.to_numpy()

    # The KEV day is only rebuilt here to decide the status, never used as an input
    kev_day = published_day + pd.to_timedelta(rows["duration_days"], unit="D")
    listed_before = ((rows["event"] == 1) & (kev_day < decision_day)).to_numpy()
    in_cohort = rows["cve_id"].isin(set(filter_cohort(rows, cohort)["cve_id"])).to_numpy()
    has_cvss = rows[NUMERIC_COLUMN].notna().to_numpy()
    too_far = age_days + horizon_days > model.train_max_follow_up

    status = np.select(
        [listed_before, ~in_cohort, ~has_cvss, too_far],
        [
            ScoreStatus.ALREADY_EXPLOITED,
            ScoreStatus.NOT_ELIGIBLE,
            ScoreStatus.ABSTAINED,
            ScoreStatus.ABSTAINED,
        ],
        default=ScoreStatus.AVAILABLE,
    )
    reason = np.select(
        [listed_before, ~in_cohort, ~has_cvss, too_far],
        [REASON_ALREADY_EXPLOITED, REASON_NOT_ELIGIBLE, REASON_NO_CVSS, REASON_EXTRAPOLATED],
        default="",
    )

    score = np.full(len(rows), np.nan)
    available = status == ScoreStatus.AVAILABLE
    if available.any():
        score[available] = model.listed_within_next(
            rows[available], age_days[available], horizon_days
        )

    version = model_version(trained_through)
    return [
        Score(
            cve_id=cve_id,
            component=Component.B_SURVIVAL,
            decision_time=decision_time,
            horizon_days=horizon_days,
            score=float(value) if state == ScoreStatus.AVAILABLE else None,
            score_kind=ScoreKind.RANKING_SCORE,
            status=ScoreStatus(state),
            reason=text or None,
            model_version=version,
            trained_through=trained_through,
            snapshot_date=snapshot_date,
        )
        for cve_id, state, text, value in zip(rows["cve_id"], status, reason, score, strict=True)
    ]


def percentile_ranks(values):
    """rank / N with average ranks for ties: in (0, 1], the highest value gets 1."""
    values = pd.Series(values, dtype=float)
    if not np.isfinite(values).all():
        raise ValueError("Percentiles need finite values")
    return (values.rank(method="average") / len(values)).to_numpy()


TIE_TOLERANCE = 1e-9


def rank_in(population, values):
    """percentile_ranks of values that are part of the sorted population: the
    average rank of each value's ties, / N. Values within TIE_TOLERANCE (relative)
    count as ties: one CVE scored alone can differ from the full run by ~1e-16."""
    population = np.asarray(population, dtype=float)
    values = np.asarray(values, dtype=float)
    below = np.searchsorted(population, values * (1 - TIE_TOLERANCE), side="left")
    up_to = np.searchsorted(population, values * (1 + TIE_TOLERANCE), side="right")
    return (below + (up_to - below + 1) / 2) / len(population)


def landmark_population(extra):
    """Sorted lm_risk_30d of the rows of build_extra_columns with L7 used: the
    population of lm_percentile_30, for scoring a few CVEs at a time."""
    used = extra["landmark_used"] == f"L{LANDMARK_DAYS}"
    values = extra.loc[used, f"lm_risk_{RISK_HORIZONS[0]}d"].to_numpy(dtype=float)
    return np.sort(values, kind="stable")


def first_poc_dates(cve_ids, repos):
    """ISO day of each CVE's first as-known PoC repo, or None (repos None: unknown)."""
    if repos is None:
        return [None] * len(cve_ids)
    first = repos.groupby("cve_id")["created_at"].min()
    days = pd.Series(list(cve_ids)).map(first)
    return [None if pd.isna(d) else d.date().isoformat() for d in days]


def percentile_scores(records, trained_through):
    """The same records with each available score replaced by its percentile rank
    among the available records. Statuses, reasons and times are unchanged."""
    available = [i for i, record in enumerate(records) if record.status is ScoreStatus.AVAILABLE]
    ranks = percentile_ranks([records[i].score for i in available])
    new_score = dict(zip(available, ranks, strict=True))
    version = model_version(trained_through, kind="cox-percentile")
    return [
        dataclasses.replace(
            record,
            score=float(new_score[i]) if i in new_score else None,
            model_version=version,
        )
        for i, record in enumerate(records)
    ]


def scores_to_frame(records):
    """Score records as a table with exactly SCORE_COLUMNS, dates as ISO text."""
    rows = []
    for record in records:
        row = {key: getattr(record, key) for key in SCORE_COLUMNS}
        row["component"] = record.component.value
        row["score_kind"] = record.score_kind.value
        row["status"] = record.status.value
        row["decision_time"] = record.decision_time.isoformat()
        row["trained_through"] = record.trained_through.isoformat()
        row["snapshot_date"] = record.snapshot_date.isoformat()
        rows.append(row)
    return pd.DataFrame(rows, columns=SCORE_COLUMNS)


def write_atomically(path, write):
    """Write to a temporary file next to `path`, then replace `path` with it."""
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            write(stream)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def export_scores(records, output_path, model, score_semantics, extra=None, extra_columns=None):
    """Write one scores CSV and a metadata JSON next to it. Returns the counts per status.

    extra_columns: a table in the records' order, added after the Score columns.
    """
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    frame = scores_to_frame(records)
    if extra_columns is not None:
        frame = pd.concat([frame, extra_columns.reset_index(drop=True)], axis=1)
    write_atomically(output_path, lambda stream: frame.to_csv(stream, index=False))

    counts = {state.value: int((frame["status"] == state.value).sum()) for state in ScoreStatus}
    available = frame.loc[frame["status"] == ScoreStatus.AVAILABLE.value, "score"]
    first = records[0] if records else None
    metadata = {
        "component": Component.B_SURVIVAL.value,
        "model_version": first.model_version if first else None,
        "score_kind": ScoreKind.RANKING_SCORE.value,
        "score_semantics": score_semantics,
        "cohort": COHORT,
        "decision_time": first.decision_time.isoformat() if first else None,
        "trained_through": first.trained_through.isoformat() if first else None,
        "snapshot_date": first.snapshot_date.isoformat() if first else None,
        "horizon_days": first.horizon_days if first else None,
        "train_rows": model.train_rows,
        "train_events": model.train_events,
        "train_max_follow_up_days": model.train_max_follow_up,
        "target_count": len(records),
        "status_counts": counts,
        "score_distribution": {
            "min": float(available.min()) if len(available) else None,
            "median": float(available.median()) if len(available) else None,
            "max": float(available.max()) if len(available) else None,
        },
        "output_columns": list(frame.columns),
        **(extra or {}),
    }
    metadata_path = output_path.with_suffix(output_path.suffix + ".metadata.json")
    write_atomically(metadata_path, lambda stream: stream.write(json.dumps(metadata, indent=2)))
    return counts


RAW_SEMANTICS = (
    "Cox model estimate of 'listed in CISA KEV within the next horizon_days days', given "
    "the CVE is still unlisted at the decision time: 1 - S(age + h | x) / S(age | x). "
    "A ranking score: its calibration has not been checked on held-out data, so it is "
    "not a probability."
)
PERCENTILE_SEMANTICS = (
    "Percentile rank of the raw 30-day estimate among the available CVEs: rank / N, "
    "ties share the average rank, in (0, 1]. Higher = listed in KEV sooner relative to "
    "the other CVEs. A relative ranking, not an exploitation probability."
)


def calibration_info(settings):
    """The calibration note, with the E/O ratio and slope of landmark_calibration.py
    when its summary file exists."""
    path = settings.outputs.joinpath(PROCESSED_SUBFOLDER, *CALIBRATION_FILE_PARTS)
    info = {"note": CALIBRATION_NOTE, "source_file": None, "rows": []}
    if not path.is_file():
        return info
    summary = pd.read_csv(path)
    info["source_file"] = "/".join(CALIBRATION_FILE_PARTS)

    def pair(low, high):
        return [round(float(low), 3), round(float(high), 3)]

    for row in summary.itertuples():
        info["rows"].append(
            {
                "model": row.model,
                "horizon_days": int(row.horizon_days),
                "expected_events": round(float(row.expected_events), 1),
                "observed_events": int(round(row.observed_events)),
                "expected_observed_ratio": round(float(row.expected_observed_ratio), 3),
                "ratio_ci": pair(row.ratio_ci_lower, row.ratio_ci_upper),
                "calibration_slope": round(float(row.calibration_slope), 3),
                "slope_ci": pair(row.slope_ci_lower, row.slope_ci_upper),
            }
        )
    return info


def print_summary(raw, counts, model):
    print()
    print(f"Model: {raw[0].model_version if raw else '-'}")
    print(f"  train rows {model.train_rows}, events {model.train_events}")
    print("Rows per status (the same in both files):")
    for state, count in counts.items():
        print(f"  {state:<18}{count:>9}")
    scores = pd.Series([r.score for r in raw if r.score is not None], dtype=float)
    if len(scores):
        quantiles = scores.quantile([0, 0.5, 0.9, 0.99, 1])
        print("Raw estimates: " + ", ".join(f"q{q:g}={v:.5f}" for q, v in quantiles.items()))
        print(f"  mean {scores.mean():.5f}")


def main(settings=None, decision_time=None, snapshot_date=SNAPSHOT_DATE, trained_through=None):
    """Fit the scoring model, score every CVE, and write both files and their metadata.

    decision_time and trained_through are timezone-aware datetimes. By default the
    decision time is 00:00 UTC on SNAPSHOT_DATE and trained_through is the start
    of the decision day (never later than the snapshot).
    """
    # Folders come from vesper.config
    settings = settings or load_settings()
    table = load_survival_table(settings.data_processed / PROCESSED_SUBFOLDER / OUTPUT_FILE_NAME)
    decision_time = decision_time or start_of_day(SNAPSHOT_DATE)
    if decision_time.tzinfo is None:
        raise ValueError("decision_time must include a time zone")
    decision_day = decision_time.astimezone(UTC).date()
    if decision_day > SNAPSHOT_DATE:
        warnings.warn(
            f"The decision day {decision_day} is after the data snapshot {SNAPSHOT_DATE}: "
            "KEV listings and CVEs after the snapshot are not known",
            stacklevel=2,
        )
    trained_through = trained_through or start_of_day(min(decision_day, SNAPSHOT_DATE))

    train = scoring_train(table, trained_through)
    model = fit_cox(train)
    listings_path = settings.data_processed / PROCESSED_SUBFOLDER / LISTINGS_FILE_NAME
    if listings_path.exists():
        listings = read_listings(listings_path)
        landmark_model, landmark_train = fit_landmark_scoring_model(
            table, trained_through, listings
        )
    else:
        warnings.warn(f"{listings_path} not found: no L7 forecast", stacklevel=2)
        listings, landmark_model, landmark_train = None, None, None
    raw = build_timing_scores(
        table,
        model,
        decision_time=decision_time,
        trained_through=trained_through,
        snapshot_date=snapshot_date,
    )
    ranked = percentile_scores(raw, trained_through)
    extra_columns = build_extra_columns(
        table,
        raw,
        decision_time,
        model,
        train,
        landmark_model,
        landmark_train,
        listings,
        trained_through,
    )
    landmark_info = {
        "extra_columns": EXTRA_SEMANTICS,
        "landmark_model_version": landmark_model_version(trained_through)
        if landmark_model is not None
        else None,
        "landmark_train_rows": landmark_model.train_rows if landmark_model else None,
        "landmark_train_events": landmark_model.train_events if landmark_model else None,
        "landmark_train_max_follow_up_days": landmark_model.train_max_follow_up
        if landmark_model
        else None,
        "poc_listings_file": LISTINGS_FILE_NAME if listings is not None else None,
        "landmark_conditioning": LANDMARK_CONDITIONING,
        "listings_dependency": LISTINGS_DEPENDENCY,
        "calibration": calibration_info(settings),
    }

    output_dir = settings.outputs / PROCESSED_SUBFOLDER
    raw_path, output_path = output_dir / RAW_OUTPUT_FILE, output_dir / OUTPUT_FILE
    counts = export_scores(
        raw, raw_path, model, RAW_SEMANTICS, extra=landmark_info, extra_columns=extra_columns
    )
    export_scores(
        ranked,
        output_path,
        model,
        PERCENTILE_SEMANTICS,
        extra={
            "source_file": RAW_OUTPUT_FILE,
            "source_model_version": raw[0].model_version if raw else None,
            "percentile_population": counts[ScoreStatus.AVAILABLE.value],
            "percentile_definition": "rank / N, average ranks for ties, in (0, 1]",
            **landmark_info,
        },
        extra_columns=extra_columns,
    )
    print_summary(raw, counts, model)
    print()
    print("Saved:", raw_path)
    print("Saved:", output_path)
    return output_path


if __name__ == "__main__":
    main()
