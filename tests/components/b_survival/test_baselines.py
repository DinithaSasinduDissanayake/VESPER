"""Tests for logistic_baseline, rule_baseline and baseline_comparison."""

from datetime import date

import numpy as np
import pandas as pd
import pytest
from test_cox_model import cve_rows

from vesper.components.b_survival.baseline_comparison import (
    TOO_FEW,
    all_predictions,
    comparison_pairs,
    evaluate_cutoff,
)
from vesper.components.b_survival.logistic_baseline import fit_logistic, horizon_labels
from vesper.components.b_survival.rule_baseline import rule_risk


def test_horizon_labels_leave_out_only_cves_censored_before_the_horizon():
    table = pd.DataFrame({"duration_days": [10, 10, 50, 50, 30], "event": [1, 0, 1, 0, 0]})

    known, label = horizon_labels(table, 30)

    assert known.tolist() == [True, False, True, True, True]
    assert label.tolist() == [True, False, False, False, False]


def test_logistic_reports_left_out_rows_and_gives_probabilities():
    train = cve_rows(600, seed=1)
    known, _ = horizon_labels(train, 365)

    model = fit_logistic(train, 365)
    chance = model.predict(cve_rows(50, seed=2))

    assert model.rows_left_out == int((~known).sum())
    assert model.rows_used + model.rows_left_out == len(train)
    assert np.all((chance >= 0) & (chance <= 1))


def test_logistic_learns_that_a_higher_cvss_is_listed_sooner():
    model = fit_logistic(cve_rows(800, seed=3), 365)
    test = cve_rows(200, seed=4)

    chance = model.predict(test)

    assert np.corrcoef(chance, test["cvss_base_score"])[0, 1] > 0


def test_logistic_with_one_class_predicts_a_constant():
    train = cve_rows(100, seed=5).assign(event=0, duration_days=400)

    model = fit_logistic(train, 30)

    assert model.fitter is None
    assert np.all(model.predict(train) == 0.0)


def test_rule_puts_exploit_code_first_then_cvss():
    rows = pd.DataFrame(
        {
            "exploit_at_publication": [False, True, False, True],
            "cvss_base_score": [9.8, 4.0, 5.0, 7.5],
        }
    )

    order = np.argsort(-rule_risk(rows))

    assert order.tolist() == [3, 1, 0, 2]


def test_every_model_is_scored_on_the_same_test_rows():
    train, test = cve_rows(600, seed=6), cve_rows(200, seed=7)

    predictions, _ = all_predictions(train, test)

    for name in ("cox", "cvss_rank", "rule_baseline", "logistic_30d", "logistic_365d"):
        assert len(predictions[name][0]) == len(test)
    # A logistic model has a probability only at its own horizon
    assert np.isnan(predictions["logistic_30d"][1][:, 2]).all()
    assert not np.isnan(predictions["logistic_365d"][1][:, 2]).any()


def test_comparison_pairs_include_the_requested_ones():
    pairs = comparison_pairs()

    assert ("cox", "cvss_rank") in pairs
    assert ("rule_baseline", "cvss_rank") in pairs
    assert ("logistic_90d", "cvss_rank") in pairs
    assert ("logistic_90d", "cox") in pairs


@pytest.fixture(scope="module")
def tables():
    return evaluate_cutoff(cve_rows(600, seed=8), cve_rows(200, seed=9), date(2024, 7, 1), 20)


def test_evaluate_cutoff_marks_few_events_and_keeps_the_row(tables):
    train = cve_rows(60, seed=10)
    metrics, *_ = evaluate_cutoff(train, cve_rows(100, seed=11), date(2022, 1, 1), 5)

    assert {row["trust"] for row in metrics} == {TOO_FEW}
    assert {row["trust"] for row in tables[0]} == {"ok"}


def test_evaluate_cutoff_gives_metrics_differences_and_left_out_counts(tables):
    metrics, differences, left_out, auc = tables

    names = {row["model"] for row in metrics}
    assert {"cox", "cvss_rank", "rule_baseline", "logistic_365d"} <= names
    logistic = next(row for row in metrics if row["model"] == "logistic_365d")
    assert not np.isnan(logistic["brier_365d"]) and np.isnan(logistic["brier_30d"])
    assert len(differences) == len(comparison_pairs())
    assert [row["horizon_days"] for row in left_out] == [30, 90, 365]
    assert auc["auc"].notna().any()
