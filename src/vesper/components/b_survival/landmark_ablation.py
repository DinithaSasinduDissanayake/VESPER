"""Ablation and robustness checks of the landmark Cox model (post_kev, main cut-off).

Ablation: one feature group is added at a time, every step fitted with the same
penalizer on the same landmark train set and scored on the same at-risk test
CVEs:
  a_cvss       CVSS score + the four CVSS vector parts
  b_cwe        + top-10 CWE
  c_exploitdb  + exploit_at_publication / exploitdb_by_L
  d_poc_flag   + github_poc_by_L
  e_full       + log1p repo count and days_since_first_poc (the full model)

Every step, the CVSS rank and the day-0 Cox are scored on the same bootstrap
resamples (drawn as in evaluate.py: same seed, same order), so every
difference is paired. The bootstrap computes only the c-index and P@100, which
keeps it to a few minutes.

Outputs (outputs/b_survival/landmark/ablation/):
  ablation_metrics.csv        c-index [CI], P@100 [CI] and its tie range per step
  ablation_differences.csv    paired c-index and P@100 differences
  reverse_causation.csv       KEV listings shortly after a new PoC (L=7 test)
  survivor_bias.csv           what the PoC repo snapshot can tell
"""

import numpy as np
import pandas as pd

from vesper.components.b_survival.cox_model import fit_cox
from vesper.components.b_survival.evaluate import (
    N_BOOTSTRAP,
    SEED,
    TOP_K,
    c_index,
    c_index_fast,
    listed_within,
    precision_at_k,
)
from vesper.components.b_survival.features import (
    CATEGORICAL_COLUMNS,
    FLAG_COLUMN,
    drop_missing_cvss,
)
from vesper.components.b_survival.landmark import LANDMARK_SUBFOLDER
from vesper.components.b_survival.landmark_model import LandmarkEncoder
from vesper.components.b_survival.poc_features import load_poc_repos
from vesper.components.b_survival.split_data import load_survival_table
from vesper.components.b_survival.study_design import MAIN_CUTOFF, PROCESSED_SUBFOLDER
from vesper.config import load_settings

COHORT = "post_kev"
ABLATION_LANDMARKS = (0, 7)
ABLATION_SUBFOLDER = "ablation"
STEPS = ("a_cvss", "b_cwe", "c_exploitdb", "d_poc_flag", "e_full")
REFERENCES = ("cvss_rank", "day0_cox")
REVERSE_WINDOWS = (7, 30)


# ---------------------------------------------------------------------------
# Feature groups and fitting
# ---------------------------------------------------------------------------


def step_columns(columns):
    """{step: feature columns} for the columns of a fitted LandmarkEncoder.

    Each step holds every column of the steps before it. A column a step names
    but the encoder dropped (constant or duplicate) is simply absent.
    """
    groups = {
        "a_cvss": lambda c: (
            c == "cvss_score_std" or any(c.startswith(f"{p}=") for p in CATEGORICAL_COLUMNS)
        ),
        "b_cwe": lambda c: c.startswith("cwe="),
        "c_exploitdb": lambda c: c in (FLAG_COLUMN, "exploitdb_by_L"),
        "d_poc_flag": lambda c: c == "github_poc_by_L",
        "e_full": lambda c: c in ("log1p_github_poc_repo_count_by_L", "days_since_first_poc_at_L"),
    }
    result, so_far = {}, []
    for step in STEPS:
        so_far = so_far + [c for c in columns if groups[step](c)]
        result[step] = list(so_far)
    return result


def fit_ablation(train):
    """{step: fitted Cox model}, all on one LandmarkEncoder fitted on train."""
    encoder = LandmarkEncoder().fit(train)
    return {
        step: fit_cox(train, encoder, columns, name=step)
        for step, columns in step_columns(encoder.columns).items()
    }


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def p_at_k_tie_range(risk, positive, k=TOP_K):
    """(lowest, highest) P@k over every order of the CVEs tied at the k-th place."""
    risk = np.asarray(risk, dtype=float)
    positive = np.asarray(positive, dtype=bool)
    k = min(k, len(risk))
    if k == 0:
        return float("nan"), float("nan")
    threshold = np.sort(risk)[::-1][k - 1]
    above, tied = risk > threshold, risk == threshold
    places = k - int(above.sum())
    hits_above = int(positive[above].sum())
    tied_pos, tied_neg = int(positive[tied].sum()), int((~positive[tied]).sum())
    low = hits_above + max(0, places - tied_neg)
    high = hits_above + min(places, tied_pos)
    return low / k, high / k


def bootstrap_samples(time, event, risks, n_resamples=N_BOOTSTRAP, seed=SEED, k=TOP_K):
    """c-index and P@k of every model on the same resamples.

    The resamples are drawn as in evaluate.bootstrap_metrics (same seed and
    order). Returns {model: DataFrame with columns c_index and p_at_100}.
    """
    rng = np.random.default_rng(seed)
    time, event = np.asarray(time), np.asarray(event)
    positive = listed_within(time, event)
    samples = {name: {"c_index": [], "p_at_100": []} for name in risks}
    for _ in range(n_resamples):
        rows = rng.integers(0, len(time), len(time))
        for name, risk in risks.items():
            r = np.asarray(risk, dtype=float)[rows]
            samples[name]["c_index"].append(c_index_fast(time[rows], event[rows], r))
            samples[name]["p_at_100"].append(precision_at_k(r, positive[rows], k))
    return {name: pd.DataFrame(values) for name, values in samples.items()}


def interval(values):
    return tuple(float(v) for v in np.nanpercentile(values, [2.5, 97.5]))


def paired_difference(point_a, point_b, samples_a, samples_b):
    """(a - b on the full test set, 95% CI lower, upper) from paired resamples."""
    lower, upper = interval(np.asarray(samples_a) - np.asarray(samples_b))
    return float(point_a - point_b), lower, upper


def bootstrap_p_at_k_difference(
    time, event, risk_a, risk_b, n_resamples=N_BOOTSTRAP, seed=SEED, k=TOP_K
):
    """P@k(a) - P@k(b) with a 95% paired percentile interval.

    The same resamples as bootstrap_c_index_difference in evaluate.py.
    Returns (difference on the full test set, lower, upper).
    """
    samples = bootstrap_samples(time, event, {"a": risk_a, "b": risk_b}, n_resamples, seed, k)
    positive = listed_within(time, event)
    return paired_difference(
        precision_at_k(risk_a, positive, k),
        precision_at_k(risk_b, positive, k),
        samples["a"]["p_at_100"],
        samples["b"]["p_at_100"],
    )


def evaluate_ablation(train, test, day0_cox, landmark, n_resamples=N_BOOTSTRAP):
    """Metric rows and paired-difference rows of one landmark.

    Returns (metric rows, difference rows, fitted step models).
    """
    models = fit_ablation(train)
    time, event = test["duration_days"].to_numpy(), test["event"].to_numpy()
    positive = listed_within(time, event)
    risks = {step: model.risk(test) for step, model in models.items()}
    risks["cvss_rank"] = test["cvss_base_score"].to_numpy(dtype=float)
    risks["day0_cox"] = day0_cox.risk(test)
    samples = bootstrap_samples(time, event, risks, n_resamples)

    common = {
        "cohort": COHORT,
        "cutoff": MAIN_CUTOFF.isoformat(),
        "landmark_days": landmark,
        "train_rows": len(train),
        "train_events": int(train["event"].sum()),
        "test_rows": len(test),
        "test_events": int(event.sum()),
        "test_listed_within_365d": int(positive.sum()),
    }
    points, metric_rows = {}, []
    for name, risk in risks.items():
        point = {"c_index": c_index(time, event, risk), "p_at_100": precision_at_k(risk, positive)}
        points[name] = point
        low, high = p_at_k_tie_range(risk, positive)
        row = {**common, "model": name}
        row["features"] = (
            ";".join(models[name].feature_columns) if name in models else "(reference)"
        )
        for metric, value in point.items():
            row[metric] = value
            row[f"{metric}_ci_lower"], row[f"{metric}_ci_upper"] = interval(samples[name][metric])
        row["p_at_100_tie_low"], row["p_at_100_tie_high"] = low, high
        metric_rows.append(row)

    pairs = [(STEPS[i], STEPS[i - 1]) for i in range(1, len(STEPS))]
    pairs += [("e_full", ref) for ref in REFERENCES] + [("d_poc_flag", ref) for ref in REFERENCES]
    difference_rows = []
    for name_a, name_b in pairs:
        for metric in ("c_index", "p_at_100"):
            point, lower, upper = paired_difference(
                points[name_a][metric],
                points[name_b][metric],
                samples[name_a][metric],
                samples[name_b][metric],
            )
            difference_rows.append(
                {
                    **{k: common[k] for k in ("cohort", "cutoff", "landmark_days")},
                    "model": name_a,
                    "compared_with": name_b,
                    "metric": metric,
                    "difference": point,
                    "ci_lower": lower,
                    "ci_upper": upper,
                    "ci_excludes_zero": bool(lower > 0 or upper < 0),
                }
            )
    return metric_rows, difference_rows, models


# ---------------------------------------------------------------------------
# Robustness: reverse causation and survivor bias
# ---------------------------------------------------------------------------


def reverse_causation(day0_test, landmark_test, repos, landmark=7, windows=REVERSE_WINDOWS):
    """KEV listings shortly after a PoC first seen on day 1..landmark.

    day0_test      the L=0 test set (every test CVE, original clock)
    repos          the PoC repo table; the day-0 test columns hide later PoCs,
                   so the first PoC day of every test CVE is taken from here
    landmark_test  the L=landmark test set (at risk at day L, with *_by_L columns)

    Group "new_poc": PoC first seen on day 1..L (none on day 0). For them, a KEV
    listing on or before the PoC day, and within w days after it, are counted
    on every test CVE (day0_test). The at-risk comparison then uses the
    landmark set: listing within w days after day L, for new_poc vs no PoC by L.
    """
    first_poc_day = landmark - landmark_test["days_since_first_poc_at_L"]
    new_poc = landmark_test["github_poc_by_L"].astype(bool) & (first_poc_day >= 1)
    no_poc = ~landmark_test["github_poc_by_L"].astype(bool)
    rows = []
    for name, mask in (("new_poc_day_1_to_L", new_poc), ("no_poc_by_L", no_poc)):
        group = landmark_test[mask]
        row = {"group": name, "at_risk_cves": len(group)}
        for w in windows:
            listed = (group["event"] == 1) & (group["duration_days"] <= w)
            row[f"kev_within_{w}d_after_L"] = int(listed.sum())
            row[f"kev_within_{w}d_after_L_pct"] = 100 * listed.mean() if len(group) else np.nan
        rows.append(row)

    # Every test CVE (not only the ones at risk at L): was the KEV listing
    # before, on, or soon after the PoC day?
    published = day0_test["published_at"].dt.normalize()
    first = repos.groupby("cve_id")["created_at"].min().dt.normalize()
    poc_day = (day0_test["cve_id"].map(first) - published).dt.days
    in_window = (poc_day >= 1) & (poc_day <= landmark)
    group = day0_test[in_window]
    gap = group["duration_days"] - poc_day[in_window]
    kev = group["event"] == 1
    row = {
        "group": "all_test_cves_poc_day_1_to_L",
        "at_risk_cves": len(group),
        "kev_on_or_before_poc_day": int((kev & (gap <= 0)).sum()),
    }
    for w in windows:
        row[f"kev_within_{w}d_after_poc"] = int((kev & (gap > 0) & (gap <= w)).sum())
    rows.append(row)
    return pd.DataFrame(rows)


def survivor_bias(test, repos):
    """What the nomi-sec snapshot can say about repos linked to test CVEs."""
    linked = repos[repos["cve_id"].isin(set(test["cve_id"]))]
    return pd.DataFrame(
        [
            {
                "test_cves": len(test),
                "test_cves_with_a_poc_repo": linked["cve_id"].nunique(),
                "poc_repos_linked": len(linked),
                "repos_live_in_snapshot_pct": 100.0 if len(linked) else np.nan,
                "deleted_repos_visible": False,
                "note": (
                    "nomi-sec lists only repos that existed when the snapshot was taken, "
                    "so every linked repo is live by construction (100%). Repos deleted "
                    "before the snapshot are not in the data and cannot be counted from "
                    "it. The local clone is shallow (no git history), so older nomi-sec "
                    "lists cannot be compared either."
                ),
            }
        ]
    )


# ---------------------------------------------------------------------------
# Main program
# ---------------------------------------------------------------------------


def main(settings=None, landmarks=ABLATION_LANDMARKS, n_resamples=N_BOOTSTRAP):
    settings = settings or load_settings()
    processed_dir = settings.data_processed / PROCESSED_SUBFOLDER
    landmark_dir = processed_dir / LANDMARK_SUBFOLDER / COHORT
    output_dir = settings.outputs / PROCESSED_SUBFOLDER / LANDMARK_SUBFOLDER / ABLATION_SUBFOLDER
    output_dir.mkdir(parents=True, exist_ok=True)
    cutoff = MAIN_CUTOFF.isoformat()

    def load(landmark, part):
        table = load_survival_table(landmark_dir / f"L{landmark}" / f"{part}_{cutoff}.csv")
        return drop_missing_cvss(table)[0]

    day0_train = load(0, "train")
    day0_cox = fit_cox(day0_train, name="day0_cox")
    metrics, differences = [], []
    for landmark in landmarks:
        train = day0_train if landmark == 0 else load(landmark, "train")
        m, d, _ = evaluate_ablation(train, load(landmark, "test"), day0_cox, landmark, n_resamples)
        metrics += m
        differences += d
        print(f"L={landmark} done")

    pd.DataFrame(metrics).to_csv(output_dir / "ablation_metrics.csv", index=False)
    pd.DataFrame(differences).to_csv(output_dir / "ablation_differences.csv", index=False)
    day0_test = load(0, "test")
    repos = load_poc_repos(processed_dir)
    reverse_causation(day0_test, load(7, "test"), repos).to_csv(
        output_dir / "reverse_causation.csv", index=False
    )
    survivor_bias(day0_test, repos).to_csv(output_dir / "survivor_bias.csv", index=False)
    print("Saved to:", output_dir)
    return output_dir


if __name__ == "__main__":
    main()
