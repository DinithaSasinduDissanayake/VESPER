"""Cox vs logistic vs rule baseline vs CVSS on every cut-off, with paired bootstrap.

Every model is scored on the same test CVEs with the functions of evaluate.py.
Outputs (outputs/b_survival/):
  baseline_comparison.csv               one row per cut-off and model
  baseline/c_index_differences.csv      paired c-index differences with 95% CI
  baseline/logistic_left_out.csv        train CVEs left out per horizon
  baseline/auc.csv                      AUC per horizon (extra)
  baseline/logrank_post_kev_2024-07-01.csv  log-rank tests on that train set
"""

import os
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from vesper.components.b_survival.cox_model import HORIZONS, fit_models, predictions
from vesper.components.b_survival.evaluate import (
    N_BOOTSTRAP,
    all_metrics,
    bootstrap_c_index_difference,
    bootstrap_metrics,
)
from vesper.components.b_survival.features import drop_missing_cvss
from vesper.components.b_survival.kaplan_meier import run_analysis
from vesper.components.b_survival.logistic_baseline import fit_logistic, horizon_labels
from vesper.components.b_survival.rule_baseline import rule_risk
from vesper.components.b_survival.split_data import (
    MIN_TRAIN_EVENTS,
    SPLITS_SUBFOLDER,
    load_survival_table,
)
from vesper.components.b_survival.study_design import (
    CUTOFF_DATES,
    MAIN_CUTOFF,
    PROCESSED_SUBFOLDER,
)
from vesper.config import load_settings

COHORT = "post_kev"
EXTRA_SUBFOLDER = "baseline"
TOO_FEW = "too few events to trust"


def logistic_name(days):
    return f"logistic_{days}d"


def comparison_pairs(horizons=HORIZONS):
    pairs = [("cox", "cvss_rank"), ("rule_baseline", "cvss_rank")]
    for days in horizons:
        pairs += [(logistic_name(days), "cvss_rank"), (logistic_name(days), "cox")]
    return pairs


def all_predictions(train, test, horizons=HORIZONS):
    """{model: (risk, listed_by or None)} for every model, plus the logistic models."""
    models = fit_models(train)
    result = predictions(models, test, horizons)
    logistic = {}
    for column, days in enumerate(horizons):
        model = fit_logistic(train, days, models["cox"].encoder)
        chance = model.predict(test)
        # Only its own horizon has a probability; the others are not a number
        listed_by = np.full((len(test), len(horizons)), np.nan)
        listed_by[:, column] = chance
        result[logistic_name(days)] = (chance, listed_by)
        logistic[days] = model
    result["rule_baseline"] = (rule_risk(test), None)
    return result, logistic


def auc_rows(test, model_predictions, horizons=HORIZONS):
    """AUC per horizon on test CVEs whose label is known at that horizon."""
    rows = []
    for days in horizons:
        known, label = horizon_labels(test, days)
        for name, (risk, _) in model_predictions.items():
            y, score = label[known], np.asarray(risk)[known]
            auc = roc_auc_score(y, score) if len(np.unique(y)) == 2 else float("nan")
            rows.append(
                {
                    "horizon_days": days,
                    "model": name,
                    "auc": auc,
                    "test_rows_known": int(known.sum()),
                    "test_rows_left_out": int((~known).sum()),
                    "test_positives": int(y.sum()),
                }
            )
    return rows


def evaluate_cutoff(train, test, cutoff, n_resamples=N_BOOTSTRAP):
    """All tables of one cut-off."""
    train, train_out = drop_missing_cvss(train)
    test, test_out = drop_missing_cvss(test)
    model_predictions, logistic = all_predictions(train, test)
    time, event = test["duration_days"].to_numpy(), test["event"].to_numpy()
    train_events = int(train["event"].sum())
    trust = TOO_FEW if train_events < MIN_TRAIN_EVENTS else "ok"
    common = {
        "cohort": COHORT,
        "cutoff": cutoff.isoformat(),
        "main_cutoff": cutoff == MAIN_CUTOFF,
        "trust": trust,
        "train_rows": len(train),
        "train_events": train_events,
        "test_rows": len(test),
        "test_events": int(event.sum()),
        "train_left_out_no_cvss": train_out["rows"],
        "test_left_out_no_cvss": test_out["rows"],
    }

    intervals = bootstrap_metrics(time, event, model_predictions, n_resamples)
    metric_rows = []
    for name, (risk, listed_by) in model_predictions.items():
        row = {**common, "model": name}
        for metric, value in all_metrics(time, event, risk, listed_by, fast=False).items():
            row[metric] = value
            row[f"{metric}_ci_lower"], row[f"{metric}_ci_upper"] = intervals[name][metric]
        metric_rows.append(row)

    difference_rows = []
    for name_a, name_b in comparison_pairs():
        point, lower, upper = bootstrap_c_index_difference(
            time, event, model_predictions[name_a][0], model_predictions[name_b][0], n_resamples
        )
        difference_rows.append(
            {
                **{k: common[k] for k in ("cohort", "cutoff", "main_cutoff", "trust")},
                "model": name_a,
                "compared_with": name_b,
                "c_index_difference": point,
                "ci_lower": lower,
                "ci_upper": upper,
                "ci_above_zero": bool(lower > 0),
                "ci_below_zero": bool(upper < 0),
            }
        )

    left_out_rows = [
        {
            "cohort": COHORT,
            "cutoff": cutoff.isoformat(),
            "horizon_days": days,
            "train_rows_used": model.rows_used,
            "train_rows_left_out_censored": model.rows_left_out,
            "train_positives": model.positives,
            "fitted": model.fitter is not None,
        }
        for days, model in logistic.items()
    ]
    auc = pd.DataFrame(auc_rows(test, model_predictions))
    auc.insert(0, "cutoff", cutoff.isoformat())
    return metric_rows, difference_rows, left_out_rows, auc


def run_cutoff(splits_dir, cutoff, n_resamples):
    folder = splits_dir / COHORT
    train = load_survival_table(folder / f"train_{cutoff.isoformat()}.csv")
    test = load_survival_table(folder / f"test_{cutoff.isoformat()}.csv")
    return evaluate_cutoff(train, test, cutoff, n_resamples)


def logrank_at_main_cutoff(splits_dir):
    """The existing kaplan_meier log-rank tests on the post_kev train set of 2024-07-01."""
    train = load_survival_table(splits_dir / COHORT / f"train_{MAIN_CUTOFF.isoformat()}.csv")
    _, logrank_rows, _ = run_analysis(train, "main")
    logrank = pd.DataFrame(logrank_rows)
    logrank.insert(0, "cutoff", MAIN_CUTOFF.isoformat())
    logrank.insert(0, "cohort", COHORT)
    return logrank


def main(settings=None, cutoffs=CUTOFF_DATES, n_resamples=N_BOOTSTRAP, workers=None):
    settings = settings or load_settings()
    splits_dir = settings.data_processed / PROCESSED_SUBFOLDER / SPLITS_SUBFOLDER
    output_dir = settings.outputs / PROCESSED_SUBFOLDER
    extra_dir = output_dir / EXTRA_SUBFOLDER
    extra_dir.mkdir(parents=True, exist_ok=True)

    workers = workers or min(len(cutoffs), os.cpu_count() or 1)
    jobs = [(splits_dir, cutoff, n_resamples) for cutoff in cutoffs]
    if workers == 1:
        results = [run_cutoff(*job) for job in jobs]
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(run_cutoff, *zip(*jobs, strict=True)))

    metrics = pd.DataFrame([row for r in results for row in r[0]])
    differences = pd.DataFrame([row for r in results for row in r[1]])
    left_out = pd.DataFrame([row for r in results for row in r[2]])
    auc = pd.concat([r[3] for r in results])

    metrics.to_csv(output_dir / "baseline_comparison.csv", index=False)
    differences.to_csv(extra_dir / "c_index_differences.csv", index=False)
    left_out.to_csv(extra_dir / "logistic_left_out.csv", index=False)
    auc.to_csv(extra_dir / "auc.csv", index=False)
    if MAIN_CUTOFF in cutoffs:
        logrank = logrank_at_main_cutoff(splits_dir)
        logrank.to_csv(extra_dir / f"logrank_{COHORT}_{MAIN_CUTOFF.isoformat()}.csv", index=False)

    columns = [
        "cutoff",
        "trust",
        "model",
        "c_index",
        "c_index_ci_lower",
        "c_index_ci_upper",
        "p_at_100",
    ]
    with pd.option_context("display.width", 200, "display.max_rows", 200):
        print(metrics[columns].round(3).to_string(index=False))
        print(differences.round(3).to_string(index=False))
    print("Saved to:", output_dir)
    return output_dir


if __name__ == "__main__":
    main()
