"""As-known version of the landmark results (post_kev, main cut-off, L7).

The as-known PoC columns count the repos nomi-sec had listed by
publication + L, including repos deleted later (poc_history.py). They are
the main version at L7; the snapshot results (landmark_model.py,
landmark_ablation.py, landmark_checks.py) are kept as a check.

Outputs, next to the snapshot files, with an _asknown suffix:
- outputs/b_survival/landmark/landmark_comparison_L7_asknown.csv
- outputs/b_survival/landmark/landmark_differences_L7_asknown.csv
- outputs/b_survival/landmark/ablation/ablation_metrics_L7_asknown.csv
- outputs/b_survival/landmark/ablation/ablation_differences_L7_asknown.csv
- outputs/b_survival/landmark/checks/p_at_k_L7_asknown.csv
- outputs/b_survival/landmark/checks/top20_L7_asknown.csv
- outputs/b_survival/landmark/checks/top200_L7_asknown.csv
"""

import time as timer

import numpy as np
import pandas as pd

from vesper.components.b_survival.cox_model import fit_cox
from vesper.components.b_survival.evaluate import (
    N_BOOTSTRAP,
    c_index,
    listed_within,
    precision_at_k,
)
from vesper.components.b_survival.features import drop_missing_cvss
from vesper.components.b_survival.landmark import LANDMARK_SUBFOLDER
from vesper.components.b_survival.landmark_ablation import (
    bootstrap_samples,
    evaluate_ablation,
    interval,
    p_at_k_tie_range,
    paired_difference,
)
from vesper.components.b_survival.landmark_checks import (
    CHECKS_SUBFOLDER,
    COHORT,
    LISTINGS_FILE,
    p_at_ks,
    top_list,
    vendor_products,
)
from vesper.components.b_survival.logistic_baseline import fit_logistic
from vesper.components.b_survival.poc_features import load_poc_repos
from vesper.components.b_survival.poc_history import as_known_landmark
from vesper.components.b_survival.split_data import load_survival_table
from vesper.components.b_survival.study_design import MAIN_CUTOFF, PROCESSED_SUBFOLDER
from vesper.config import load_settings

LANDMARK = 7
SUFFIX = "_asknown"
MAIN_MODEL = "landmark_cox"
BASELINES = ("day0_cox", "cvss_rank", "logistic_365d")


def compare_with_baselines(test, risks, main=MAIN_MODEL, n_resamples=N_BOOTSTRAP):
    """C-index [CI], P@100 [CI] and tie range of each model, and the paired
    differences of the main model against every other model (same resamples).

    Returns (metric rows, difference rows) as DataFrames.
    """
    time, event = test["duration_days"].to_numpy(), test["event"].to_numpy()
    positive = listed_within(time, event)
    samples = bootstrap_samples(time, event, risks, n_resamples)
    points, metric_rows = {}, []
    for name, risk in risks.items():
        points[name] = {
            "c_index": c_index(time, event, risk),
            "p_at_100": precision_at_k(risk, positive),
        }
        row = {"model": name, **points[name]}
        for metric in ("c_index", "p_at_100"):
            row[f"{metric}_ci_lower"], row[f"{metric}_ci_upper"] = interval(samples[name][metric])
        row["p_at_100_tie_low"], row["p_at_100_tie_high"] = p_at_k_tie_range(risk, positive)
        metric_rows.append(row)
    difference_rows = []
    for other in risks:
        if other == main:
            continue
        for metric in ("c_index", "p_at_100"):
            point, lower, upper = paired_difference(
                points[main][metric],
                points[other][metric],
                samples[main][metric],
                samples[other][metric],
            )
            difference_rows.append(
                {
                    "model": main,
                    "compared_with": other,
                    "metric": metric,
                    "difference": point,
                    "ci_lower": lower,
                    "ci_upper": upper,
                    "ci_excludes_zero": bool(lower > 0 or upper < 0),
                }
            )
    return pd.DataFrame(metric_rows), pd.DataFrame(difference_rows)


def main(settings=None, n_resamples=N_BOOTSTRAP):
    start = timer.time()
    settings = settings or load_settings()
    processed_dir = settings.data_processed / PROCESSED_SUBFOLDER
    out_dir = settings.outputs / PROCESSED_SUBFOLDER / LANDMARK_SUBFOLDER
    cutoff = MAIN_CUTOFF.isoformat()
    landmark_dir = processed_dir / LANDMARK_SUBFOLDER / COHORT

    def load(landmark, part):
        table = load_survival_table(landmark_dir / f"L{landmark}" / f"{part}_{cutoff}.csv")
        return drop_missing_cvss(table)[0]

    listings_path = processed_dir / LISTINGS_FILE
    if not listings_path.exists():
        raise FileNotFoundError(f"{listings_path}: run landmark_checks.py first")
    listings = pd.read_csv(listings_path)
    for column in ("first_listed", "created_at"):
        listings[column] = pd.to_datetime(listings[column], format="ISO8601", utc=True)

    train = as_known_landmark(load(LANDMARK, "train"), LANDMARK, listings)
    test = as_known_landmark(load(LANDMARK, "test"), LANDMARK, listings)
    day0_train = load(0, "train")
    day0_cox = fit_cox(day0_train, name="day0_cox")
    logistic = fit_logistic(day0_train, 365, day0_cox.encoder)

    # Ablation (steps a-e); e_full is the landmark Cox model.
    metrics, diffs, models = evaluate_ablation(train, test, day0_cox, LANDMARK, n_resamples)
    ablation_dir = out_dir / "ablation"
    pd.DataFrame(metrics).to_csv(ablation_dir / f"ablation_metrics_L7{SUFFIX}.csv", index=False)
    pd.DataFrame(diffs).to_csv(ablation_dir / f"ablation_differences_L7{SUFFIX}.csv", index=False)
    print(f"ablation done, {timer.time() - start:.0f} s")

    # Main comparison.
    risks = {
        MAIN_MODEL: models["e_full"].risk(test),
        "day0_cox": day0_cox.risk(test),
        "cvss_rank": test["cvss_base_score"].to_numpy(dtype=float),
        "logistic_365d": logistic.predict(test),
    }
    common = {
        "cohort": COHORT,
        "cutoff": cutoff,
        "landmark_days": LANDMARK,
        "poc_data": "as_known",
        "train_rows": len(train),
        "train_events": int(train["event"].sum()),
        "test_rows": len(test),
        "test_events": int(test["event"].sum()),
    }
    comparison, differences = compare_with_baselines(test, risks, n_resamples=n_resamples)
    comparison = pd.concat([pd.DataFrame([common] * len(comparison)), comparison], axis=1)
    comparison.to_csv(out_dir / f"landmark_comparison_L7{SUFFIX}.csv", index=False)
    differences.to_csv(out_dir / f"landmark_differences_L7{SUFFIX}.csv", index=False)
    print(f"comparison done, {timer.time() - start:.0f} s")

    # Top of the list.
    checks_dir = out_dir / CHECKS_SUBFOLDER
    p_at_ks(
        test["duration_days"],
        test["event"],
        {name: risks[name] for name in (MAIN_MODEL, "cvss_rank", "day0_cox")},
        n_resamples=n_resamples,
    ).to_csv(checks_dir / f"p_at_k_L7{SUFFIX}.csv", index=False)
    kev = pd.read_csv(processed_dir / "kev_clean.csv")
    order = np.argsort(-risks[MAIN_MODEL], kind="stable")
    vendors = vendor_products(settings.raw_source("nvd"), list(test["cve_id"].iloc[order[:200]]))
    repos = load_poc_repos(processed_dir)
    for n in (20, 200):
        top_list(test, risks[MAIN_MODEL], repos, listings, kev, vendors, n=n).to_csv(
            checks_dir / f"top{n}_L7{SUFFIX}.csv", index=False
        )
    print(f"Saved, {timer.time() - start:.0f} s")
    return out_dir


if __name__ == "__main__":
    main()
