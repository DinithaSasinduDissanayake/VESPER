"""Tests for landmark_ablation: feature steps, P@100 tie range and paired bootstrap."""

import numpy as np
import pandas as pd
import pytest
from test_landmark_model import landmark_rows

from vesper.components.b_survival.cox_model import fit_cox
from vesper.components.b_survival.evaluate import bootstrap_c_index_difference, precision_at_k
from vesper.components.b_survival.landmark_ablation import (
    STEPS,
    bootstrap_p_at_k_difference,
    evaluate_ablation,
    fit_ablation,
    p_at_k_tie_range,
    reverse_causation,
    step_columns,
)
from vesper.components.b_survival.landmark_model import LandmarkEncoder


@pytest.fixture(scope="module")
def train():
    return landmark_rows(800, seed=1)


@pytest.fixture(scope="module")
def test_rows():
    return landmark_rows(400, seed=2)


def test_each_step_adds_one_group_and_keeps_the_earlier_ones(train):
    columns = LandmarkEncoder().fit(train).columns
    steps = step_columns(columns)
    assert list(steps) == list(STEPS)
    assert "cvss_score_std" in steps["a_cvss"]
    assert any(c.startswith("cvss_attack_vector=") for c in steps["a_cvss"])
    assert not any(c.startswith("cwe=") for c in steps["a_cvss"])
    assert any(c.startswith("cwe=") for c in steps["b_cwe"])
    assert {"exploit_at_publication", "exploitdb_by_L"} <= set(steps["c_exploitdb"])
    assert "github_poc_by_L" not in steps["c_exploitdb"]
    assert steps["d_poc_flag"][-1] == "github_poc_by_L"
    assert "log1p_github_poc_repo_count_by_L" not in steps["d_poc_flag"]
    assert sorted(steps["e_full"]) == sorted(columns)
    for earlier, later in zip(STEPS[:-1], STEPS[1:], strict=True):
        assert set(steps[earlier]) < set(steps[later])


def test_the_full_step_is_the_landmark_cox(train, test_rows):
    from vesper.components.b_survival.landmark_model import fit_landmark_cox

    models = fit_ablation(train)
    assert np.allclose(models["e_full"].risk(test_rows), fit_landmark_cox(train).risk(test_rows))


def test_tie_range_without_ties_is_a_single_value():
    risk = np.arange(10.0)
    positive = risk >= 7
    assert p_at_k_tie_range(risk, positive, k=3) == (1.0, 1.0)


def test_tie_range_covers_every_order_of_the_tied_cves():
    # 1 sure place above the tie, 2 places shared by 4 tied CVEs (1 positive)
    risk = np.array([9, 5, 5, 5, 5, 1.0])
    positive = np.array([True, True, False, False, False, True])
    low, high = p_at_k_tie_range(risk, positive, k=3)
    assert (low, high) == (1 / 3, 2 / 3)
    assert low <= precision_at_k(risk, positive, k=3) <= high


def test_p_at_k_difference_of_a_model_with_itself_is_zero():
    rng = np.random.default_rng(0)
    time = rng.integers(1, 500, 300)
    event = rng.random(300) < 0.3
    risk = rng.random(300)
    assert bootstrap_p_at_k_difference(time, event, risk, risk, 50, k=20) == (0.0, 0.0, 0.0)


def test_p_at_k_difference_finds_a_better_ranking():
    rng = np.random.default_rng(0)
    time = rng.integers(1, 500, 400)
    event = (rng.random(400) < 0.2).astype(int)
    good = event + 0.01 * rng.random(400)  # ranks the listed CVEs first
    bad = rng.random(400)
    point, lower, upper = bootstrap_p_at_k_difference(time, event, good, bad, 200, k=20)
    assert point > 0 and lower > 0
    assert lower <= point <= upper


def test_ablation_differences_are_paired_with_evaluate(train, test_rows):
    day0 = fit_cox(train, name="day0_cox")
    metrics, differences, _ = evaluate_ablation(train, test_rows, day0, 7, n_resamples=30)
    assert [row["model"] for row in metrics] == [*STEPS, "cvss_rank", "day0_cox"]
    for row in metrics:
        assert row["p_at_100_tie_low"] <= row["p_at_100"] <= row["p_at_100_tie_high"]
        assert row["c_index_ci_lower"] <= row["c_index_ci_upper"]
    frame = pd.DataFrame(differences)
    steps = frame[(frame["metric"] == "c_index") & frame["model"].isin(STEPS[1:])]
    assert list(steps["compared_with"])[:4] == list(STEPS[:4])
    # Same resamples as evaluate.bootstrap_c_index_difference
    by = {row["model"]: row for row in metrics}
    time, event = test_rows["duration_days"], test_rows["event"]
    risk_full = fit_ablation(train)["e_full"].risk(test_rows)
    expected = bootstrap_c_index_difference(
        time, event, risk_full, test_rows["cvss_base_score"], 30
    )
    row = frame[
        (frame["model"] == "e_full")
        & (frame["compared_with"] == "cvss_rank")
        & (frame["metric"] == "c_index")
    ].iloc[0]
    assert np.isclose(row["ci_lower"], expected[1]) and np.isclose(row["ci_upper"], expected[2])
    assert by["e_full"]["test_rows"] == by["cvss_rank"]["test_rows"]


def test_reverse_causation_counts_listings_after_the_poc():
    published = pd.to_datetime(["2024-08-01"] * 4, utc=True)
    day0 = pd.DataFrame(
        {
            "cve_id": ["A", "B", "C", "D"],
            "published_at": published,
            "duration_days": [3, 8, 40, 100],  # A listed before its PoC
            "event": [1, 1, 1, 0],
        }
    )
    repos = pd.DataFrame(
        {
            "cve_id": ["A", "B", "C"],
            "created_at": pd.to_datetime(["2024-08-05", "2024-08-03", "2024-08-01"], utc=True),
        }
    )
    landmark = pd.DataFrame(  # at risk at day 7: B, C, D, clock restarted
        {
            "cve_id": ["B", "C", "D"],
            "duration_days": [1, 33, 93],
            "event": [1, 1, 0],
            "github_poc_by_L": [True, True, False],
            "days_since_first_poc_at_L": [5.0, 7.0, np.nan],
        }
    )
    result = reverse_causation(day0, landmark, repos).set_index("group")
    assert result.loc["new_poc_day_1_to_L", "at_risk_cves"] == 1  # B (C's PoC is day 0)
    assert result.loc["new_poc_day_1_to_L", "kev_within_7d_after_L"] == 1
    assert result.loc["no_poc_by_L", "at_risk_cves"] == 1
    every = result.loc["all_test_cves_poc_day_1_to_L"]
    assert every["at_risk_cves"] == 2  # A and B
    assert every["kev_on_or_before_poc_day"] == 1  # A: listed day 3, PoC day 4
    assert every["kev_within_7d_after_poc"] == 1  # B: PoC day 2, listed day 8
