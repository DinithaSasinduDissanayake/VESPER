"""Small fitted-model tests for landmark_model."""

from datetime import date

import numpy as np
import pandas as pd
import pytest

from vesper.components.b_survival.landmark import LANDMARK_COLUMNS
from vesper.components.b_survival.landmark_model import (
    MODELS,
    NEW_FEATURES,
    NOT_FITTED,
    LandmarkEncoder,
    evaluate_landmark,
    fit_landmark_cox,
    new_feature_ratios,
)
from vesper.components.b_survival.survival_table import OUTPUT_COLUMNS

CUTOFF = date(2024, 7, 1)


def landmark_rows(n, seed=0, landmark=7):
    """Made-up landmark rows: a GitHub PoC by L makes a listing much sooner."""
    rng = np.random.default_rng(seed)
    score = rng.choice([4.3, 5.5, 7.5, 8.8, 9.8], n)
    poc = rng.random(n) < 0.2
    risk = np.exp(0.6 * (score - 7) + 1.5 * poc)
    time_to_listing = rng.exponential(1500 / risk)
    follow_up = rng.integers(200, 800, n)
    event = (time_to_listing <= follow_up).astype(int)
    table = pd.DataFrame(
        {
            "cve_id": [f"CVE-2023-{10000 + i}" for i in range(n)],
            "published_at": pd.to_datetime(["2023-03-01"] * n, utc=True),
            "duration_days": np.where(event == 1, np.floor(time_to_listing), follow_up).astype(int),
            "event": event,
            "already_exploited": False,
            "kev_launch_group": False,
            "cvss_base_score": score,
            "cvss_attack_vector": rng.choice(["NETWORK", "LOCAL"], n),
            "cvss_attack_complexity": rng.choice(["LOW", "HIGH"], n),
            "cvss_privileges_required": rng.choice(["NONE", "LOW"], n),
            "cvss_user_interaction": rng.choice(["NONE", "REQUIRED"], n),
            "cvss_missing": False,
            "cvss_is_primary": pd.array([True] * n, dtype="boolean"),
            "cwe_ids": rng.choice(["CWE-79", "CWE-89", None], n),
            "exploit_at_publication": rng.random(n) < 0.05,
            "exploit_first_date": pd.Series(pd.NaT, index=range(n), dtype="datetime64[ns, UTC]"),
        }
    )[OUTPUT_COLUMNS]
    table["landmark_days"] = landmark
    table["exploitdb_by_L"] = table["exploit_at_publication"] | (rng.random(n) < 0.05)
    table["github_poc_by_L"] = poc
    table["github_poc_repo_count_by_L"] = np.where(poc, rng.integers(1, 6, n), 0)
    table["days_since_first_poc_at_L"] = np.where(poc, rng.integers(0, 30, n), np.nan)
    return table


@pytest.fixture(scope="module")
def train():
    return landmark_rows(800, seed=1)


@pytest.fixture(scope="module")
def test_rows():
    return landmark_rows(400, seed=2)


def test_the_encoder_adds_the_new_features_and_fills_missing_days_with_0(train):
    features = LandmarkEncoder().fit(train).transform(train)
    for column in NEW_FEATURES:
        assert column in features
    no_poc = ~train["github_poc_by_L"]
    assert (features.loc[no_poc, "days_since_first_poc_at_L"] == 0).all()
    assert np.allclose(
        features["log1p_github_poc_repo_count_by_L"], np.log1p(train["github_poc_repo_count_by_L"])
    )
    assert not features.isna().any().any()


def test_a_new_feature_equal_to_a_day0_column_is_dropped(train):
    rows = train.copy()
    rows["exploitdb_by_L"] = rows["exploit_at_publication"]
    encoder = LandmarkEncoder().fit(rows)
    assert "exploitdb_by_L" not in encoder.columns
    assert encoder.dropped_duplicate == ["exploitdb_by_L"]


def test_the_landmark_cox_finds_the_poc_effect(train):
    model = fit_landmark_cox(train)
    ratios = new_feature_ratios(model, "post_kev", CUTOFF, 7).set_index("feature")
    assert ratios.loc["github_poc_by_L", "hazard_ratio"] > 2
    assert set(LANDMARK_COLUMNS) - set(train.columns) == set()


def test_fewer_than_10_events_is_not_fitted(train):
    rows = train.copy()
    events = rows.index[rows["event"] == 1]
    rows.loc[events[9:], "event"] = 0
    assert fit_landmark_cox(rows) is None


def test_every_model_is_scored_on_the_same_test_rows(train, test_rows):
    metrics, differences, model = evaluate_landmark(
        train, train, test_rows, "post_kev", CUTOFF, 7, n_resamples=20
    )
    assert model is not None
    assert [row["model"] for row in metrics] == list(MODELS)
    assert len({row["test_rows"] for row in metrics}) == 1
    for row in metrics:
        assert 0 <= row["c_index"] <= 1
        assert row["c_index_ci_lower"] <= row["c_index_ci_upper"]
    by_model = {row["model"]: row for row in metrics}
    assert by_model["landmark_cox"]["c_index"] > by_model["cvss_rank"]["c_index"]
    assert not np.isnan(by_model["day0_cox"]["brier_30d"])
    assert np.isnan(by_model["logistic_365d"]["brier_365d"])  # only given at L=0
    assert [(d["model"], d["compared_with"]) for d in differences] == [
        ("landmark_cox", "cvss_rank"),
        ("landmark_cox", "day0_cox"),
        ("landmark_cox", "logistic_365d"),
    ]


def test_a_cell_with_too_few_events_is_recorded_as_not_fitted(train, test_rows):
    few = train.copy()
    few.loc[few.index[few["event"] == 1][5:], "event"] = 0
    metrics, differences, model = evaluate_landmark(
        train, few, test_rows, "post_kev", CUTOFF, 30, n_resamples=10
    )
    assert model is None
    assert {r["model"]: r["status"] for r in metrics}["landmark_cox"] == NOT_FITTED
    assert all(d["status"] == NOT_FITTED for d in differences)
    assert all(r["thin"] for r in metrics)
