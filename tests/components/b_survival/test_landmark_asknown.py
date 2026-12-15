"""Tests for the as-known L7 comparison (landmark_asknown.py)."""

import numpy as np

from vesper.components.b_survival.evaluate import c_index, listed_within, precision_at_k
from vesper.components.b_survival.landmark_asknown import compare_with_baselines
from vesper.components.b_survival.landmark_model import fit_landmark_cox


def test_compare_reports_every_model_and_differences_against_the_main_one(
    landmark_train, landmark_test
):
    model = fit_landmark_cox(landmark_train)
    risks = {
        "landmark_cox": model.risk(landmark_test),
        "cvss_rank": landmark_test["cvss_base_score"].to_numpy(dtype=float),
    }
    metrics, diffs = compare_with_baselines(landmark_test, risks, n_resamples=30)

    assert list(metrics["model"]) == ["landmark_cox", "cvss_rank"]
    time, event = landmark_test["duration_days"], landmark_test["event"]
    row = metrics.iloc[0]
    assert np.isclose(row["c_index"], c_index(time, event, risks["landmark_cox"]))
    assert np.isclose(
        row["p_at_100"], precision_at_k(risks["landmark_cox"], listed_within(time, event))
    )
    assert row["c_index_ci_lower"] <= row["c_index"] <= row["c_index_ci_upper"]

    assert set(diffs["compared_with"]) == {"cvss_rank"}
    assert set(diffs["metric"]) == {"c_index", "p_at_100"}
    c_diff = diffs[diffs["metric"] == "c_index"].iloc[0]
    assert np.isclose(c_diff["difference"], row["c_index"] - metrics.iloc[1]["c_index"])
    assert c_diff["ci_lower"] <= c_diff["ci_upper"]


def test_cvss_ties_give_a_tie_range(landmark_test):
    cvss = landmark_test["cvss_base_score"].to_numpy(dtype=float)
    metrics, _ = compare_with_baselines(
        landmark_test, {"cvss_rank": cvss}, main="cvss_rank", n_resamples=10
    )
    row = metrics.iloc[0]
    assert row["p_at_100_tie_low"] <= row["p_at_100"] <= row["p_at_100_tie_high"]
    assert row["p_at_100_tie_low"] < row["p_at_100_tie_high"]
