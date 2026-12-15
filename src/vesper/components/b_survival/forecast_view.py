"""One CVE's forecast as the API and the frontend JSON show it.

The numbers are the score export's (score_export.build_extra_columns); this module
only turns them into JSON values and adds the survival curves for the chart.
"""

import math

import numpy as np
import pandas as pd

from vesper.components.b_survival.landmark import landmark_features
from vesper.components.b_survival.score_export import (
    LANDMARK_DAYS,
    RISK_HORIZONS,
    TIE_TOLERANCE,
)

CURVE_DAYS = 365  # the curves run from publication day 0 to at least day 365
CURVE_STEP = 5  # one point every 5 days (more for an old CVE)
CURVE_MAX_POINTS = 120


def number(value):
    """A float, or None for a missing value."""
    return None if value is None or pd.isna(value) else float(value)


def text(value):
    return None if value is None or pd.isna(value) else str(value)


def curve_days(start, end, age):
    """Points from start to end, every CURVE_STEP days or more (at most about
    CURVE_MAX_POINTS), plus the last day, today (age) and today + 30/90/365."""
    step = max(CURVE_STEP, math.ceil((end - start) / CURVE_MAX_POINTS / CURVE_STEP) * CURVE_STEP)
    marks = [age + h for h in (0, *RISK_HORIZONS)]
    days = np.append(np.arange(start, end + 1, step), [end, *marks])
    return np.unique(days[(days >= start) & (days <= end)])


def survival_curves(model, row, age, landmark_model=None, landmark_row=None):
    """S(t) since publication for the per-CVE chart, t in days.

    day0  S(t | x) = exp(-H0(t) * exp(x·beta)), from day 0
    L7    S(t | x, not listed by day 7) = S_L(t - 7), from day 7; given only with a
          landmark model and the CVE's L7 row (the L7 forecast is used)
    Both stop at the longest train follow-up (no extrapolation). Today (age) and
    today + 30/90/365 are points, so 1 - S(age + h) / S(age) read off a curve is the
    chance of a listing in the next h days (d0_risk_<h>d, lm_risk_<h>d).
    """
    reach = max(CURVE_DAYS, age + max(RISK_HORIZONS))
    days = curve_days(0, min(reach, model.train_max_follow_up), age)
    values = np.exp(-model.cumulative_baseline(days) * float(model.risk(row)[0]))
    curves = {
        "age_days": int(age),
        "day0": [[int(d), round(float(s), 6)] for d, s in zip(days, values, strict=True)],
        "L7": None,
    }
    if landmark_model is not None and landmark_row is not None:
        end = min(reach, LANDMARK_DAYS + landmark_model.train_max_follow_up)
        days = curve_days(LANDMARK_DAYS, end, age)
        risk = float(landmark_model.risk(landmark_row)[0])
        values = np.exp(-landmark_model.cumulative_baseline(days - LANDMARK_DAYS) * risk)
        curves["L7"] = [[int(d), round(float(s), 6)] for d, s in zip(days, values, strict=True)]
    return curves


def landmark_row(row, repos):
    """The one-row table with the L7 as-known PoC features added."""
    return pd.concat([row, landmark_features(row, LANDMARK_DAYS, repos)], axis=1)


def landmark_fields(extra):
    """The L7 columns of one export row, as JSON values."""
    repos = extra[f"poc_repos_by_L{LANDMARK_DAYS}"]
    return {
        "landmark_used": extra["landmark_used"],
        "lm_status": extra["lm_status"],
        "lm_reason": text(extra["lm_reason"]),
        "lm_risk": {str(h): number(extra[f"lm_risk_{h}d"]) for h in RISK_HORIZONS},
        "lm_model_version": text(extra["lm_model_version"]),
        "poc_repos_by_L7": None if pd.isna(repos) else int(repos),
        "days_since_first_poc_at_L7": number(extra[f"days_since_first_poc_at_L{LANDMARK_DAYS}"]),
    }


def d0_fields(extra):
    return {str(h): number(extra[f"d0_risk_{h}d"]) for h in RISK_HORIZONS}


def reason_list(extra):
    """reason_1..3 of one export row, without the empty ones."""
    return [extra[f"reason_{n}"] for n in (1, 2, 3) if text(extra[f"reason_{n}"])]


def uses_landmark(extra):
    return extra["landmark_used"] == f"L{LANDMARK_DAYS}"


def rank_min(population, value):
    """1 + the number of the sorted population above value: ties (within
    TIE_TOLERANCE, relative) share a rank."""
    population = np.asarray(population, dtype=float)
    above = len(population) - np.searchsorted(population, value * (1 + TIE_TOLERANCE), "right")
    return int(above + 1)


def level_fields(extra, score, raw_30d, d0_population, lm_population):
    """The High/Medium/Low level with its source, percentile and rank.

    level_source L7: from lm_percentile_30, ranked among the CVEs with L7 used;
    day0: from the CSV score, ranked among the available CVEs by raw 30-day estimate.
    """
    from vesper.components.b_survival.frontend_export import level_of

    source = text(extra["level_source"])
    percentile = rank = rank_of = None
    if source == f"L{LANDMARK_DAYS}":
        percentile = number(extra["lm_percentile_30"])
        rank = rank_min(lm_population, float(extra[f"lm_risk_{RISK_HORIZONS[0]}d"]))
        rank_of = len(lm_population)
    elif source == "day0" and score is not None:
        percentile = float(score)
        rank = rank_min(d0_population, float(raw_30d))
        rank_of = len(d0_population)
    return {
        "level": level_of(percentile),
        "level_source": source,
        "level_percentile": percentile,
        "rank": rank,
        "rank_of": rank_of,
        "lm_percentile_30": number(extra["lm_percentile_30"]),
        "first_poc_date": text(extra["first_poc_date"]),
    }
