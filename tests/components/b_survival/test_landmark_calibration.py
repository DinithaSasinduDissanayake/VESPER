"""Tests for the calibration check (landmark_calibration.py)."""

import numpy as np
import pytest
from lifelines import KaplanMeierFitter

from vesper.components.b_survival.landmark_calibration import (
    bin_rows,
    calibration_slope,
    km_listed,
    overall_ratio,
    risk_bins,
)


def test_km_listed_matches_lifelines():
    rng = np.random.default_rng(0)
    time = rng.integers(0, 400, 500)
    event = rng.random(500) < 0.3
    fitter = KaplanMeierFitter().fit(time, event)
    expected = 1 - fitter.survival_function_at_times([30, 90, 365]).to_numpy()
    assert km_listed(time, event, [30, 90, 365]) == pytest.approx(expected)


def test_km_listed_is_zero_before_the_first_event():
    assert km_listed([5, 50, 60], [0, 1, 0], [10]).tolist() == [0.0]


def test_bins_are_ten_deciles_plus_the_top_one_percent():
    risk = np.arange(1000, dtype=float)
    bins = risk_bins(risk)
    assert list(bins) == [f"d{i}" for i in range(1, 11)] + ["top1%"]
    assert all(len(bins[f"d{i}"]) == 100 for i in range(1, 11))
    assert sorted(bins["top1%"]) == list(range(990, 1000))
    assert risk[bins["d10"]].min() > risk[bins["d1"]].max()


def well_calibrated(n=6000, seed=1):
    """Exponential times with known hazards; predicted = the true chance."""
    rng = np.random.default_rng(seed)
    hazard = np.exp(rng.normal(-6, 1, n))
    true_time = rng.exponential(1 / hazard)
    follow = rng.integers(200, 800, n)
    time = np.minimum(true_time, follow)
    event = (true_time <= follow).astype(int)
    predicted = 1 - np.exp(-np.outer(hazard, [30, 90, 365]))
    return hazard, predicted, time, event


def test_a_well_calibrated_model_has_ratios_near_one_and_slope_near_one():
    hazard, predicted, time, event = well_calibrated()
    ratio, lower, upper = overall_ratio(predicted, time, event, n_resamples=100)
    assert np.all(lower <= 1.15) and np.all(upper >= 0.85)
    assert ratio == pytest.approx(1, abs=0.15)
    slope, low, high = calibration_slope(hazard, time, event)
    assert low < 1 < high


def test_bin_rows_report_expected_and_observed_counts():
    hazard, predicted, time, event = well_calibrated(n=3000)
    rows = bin_rows(predicted, time, event, n_resamples=50)
    assert len(rows) == 11 * 3
    top = [r for r in rows if r["bin"] == "d10" and r["horizon_days"] == 365][0]
    assert top["expected_events"] == pytest.approx(top["mean_predicted"] * top["n"])
    assert top["observed_ci_lower"] <= top["observed"] <= top["observed_ci_upper"]
    assert top["expected_observed_ratio"] == pytest.approx(1, abs=0.3)
