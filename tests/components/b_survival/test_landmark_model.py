"""Small fitted-model tests for landmark_model."""

from datetime import date

import numpy as np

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

CUTOFF = date(2024, 7, 1)


def test_the_encoder_adds_the_new_features_and_fills_missing_days_with_0(landmark_train):
    features = LandmarkEncoder().fit(landmark_train).transform(landmark_train)
    for column in NEW_FEATURES:
        assert column in features
    no_poc = ~landmark_train["github_poc_by_L"]
    assert (features.loc[no_poc, "days_since_first_poc_at_L"] == 0).all()
    assert np.allclose(
        features["log1p_github_poc_repo_count_by_L"],
        np.log1p(landmark_train["github_poc_repo_count_by_L"]),
    )
    assert not features.isna().any().any()


def test_a_new_feature_equal_to_a_day0_column_is_dropped(landmark_train):
    rows = landmark_train.copy()
    rows["exploitdb_by_L"] = rows["exploit_at_publication"]
    encoder = LandmarkEncoder().fit(rows)
    assert "exploitdb_by_L" not in encoder.columns
    assert encoder.dropped_duplicate == ["exploitdb_by_L"]


def test_the_landmark_cox_finds_the_poc_effect(landmark_train):
    model = fit_landmark_cox(landmark_train)
    ratios = new_feature_ratios(model, "post_kev", CUTOFF, 7).set_index("feature")
    assert ratios.loc["github_poc_by_L", "hazard_ratio"] > 2
    assert set(LANDMARK_COLUMNS) - set(landmark_train.columns) == set()


def test_fewer_than_10_events_is_not_fitted(landmark_train):
    rows = landmark_train.copy()
    events = rows.index[rows["event"] == 1]
    rows.loc[events[9:], "event"] = 0
    assert fit_landmark_cox(rows) is None


def test_every_model_is_scored_on_the_same_test_rows(landmark_train, landmark_test):
    metrics, differences, model = evaluate_landmark(
        landmark_train, landmark_train, landmark_test, "post_kev", CUTOFF, 7, n_resamples=20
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


def test_a_cell_with_too_few_events_is_recorded_as_not_fitted(landmark_train, landmark_test):
    few = landmark_train.copy()
    few.loc[few.index[few["event"] == 1][5:], "event"] = 0
    metrics, differences, model = evaluate_landmark(
        landmark_train, few, landmark_test, "post_kev", CUTOFF, 30, n_resamples=10
    )
    assert model is None
    assert {r["model"]: r["status"] for r in metrics}["landmark_cox"] == NOT_FITTED
    assert all(d["status"] == NOT_FITTED for d in differences)
    assert all(r["thin"] for r in metrics)
