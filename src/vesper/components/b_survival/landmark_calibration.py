"""Calibration of the 30/90/365-day estimates (post_kev, main cut-off).

Two models on their own test sets:
  day0_cox           day-0 Cox, L0 test set, horizons from publication
  landmark_cox_L7    L7 landmark Cox with the as-known PoC listings, L7 test
                     set, horizons from day 7

For each horizon h the test CVEs are put in risk deciles, plus a top-1% bin.
Per bin: mean predicted chance, observed chance 1 - KM(h) (so CVEs followed
for less than h days count correctly), expected events (sum of predicted
chances) against observed events (n x observed chance), their ratio, and 95%
bootstrap intervals (rows resampled within the bin). Overall: the
expected/observed ratio with a bootstrap interval, and the calibration slope
(a Cox fit of the outcome on the model's linear predictor; 1 = well spread).

Outputs (outputs/b_survival/landmark/calibration/):
  calibration_bins.csv, calibration_summary.csv, reliability.png
"""

import time as timer

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from lifelines import CoxPHFitter  # noqa: E402

from vesper.components.b_survival.cox_model import fit_cox  # noqa: E402
from vesper.components.b_survival.evaluate import N_BOOTSTRAP, SEED  # noqa: E402
from vesper.components.b_survival.features import drop_missing_cvss  # noqa: E402
from vesper.components.b_survival.landmark import LANDMARK_SUBFOLDER  # noqa: E402
from vesper.components.b_survival.landmark_model import fit_landmark_cox  # noqa: E402
from vesper.components.b_survival.poc_history import (  # noqa: E402
    LISTINGS_FILE_NAME,
    as_known_landmark,
    read_listings,
)
from vesper.components.b_survival.split_data import load_survival_table  # noqa: E402
from vesper.components.b_survival.study_design import (  # noqa: E402
    MAIN_CUTOFF,
    PROCESSED_SUBFOLDER,
)
from vesper.config import load_settings  # noqa: E402

COHORT = "post_kev"
HORIZONS = (30, 90, 365)
N_BINS = 10
TOP_SHARE = 0.01
CALIBRATION_SUBFOLDER = "calibration"
MODEL_LABELS = {
    "day0_cox": "Day-0 Cox (L0 test, from publication)",
    "landmark_cox_L7_asknown": "L7 landmark Cox, as-known (L7 test, from day 7)",
}


def km_listed(time, event, horizons):
    """1 - Kaplan-Meier survival at each horizon: the observed chance of a listing."""
    time, event = np.asarray(time, dtype=float), np.asarray(event, dtype=bool)
    if len(time) == 0:
        return np.full(len(horizons), np.nan)
    event_times, deaths = np.unique(time[event], return_counts=True)
    ordered = np.sort(time)
    at_risk = len(time) - np.searchsorted(ordered, event_times, side="left")
    survival = np.cumprod(1 - deaths / at_risk)
    places = np.searchsorted(event_times, np.asarray(horizons, dtype=float), side="right")
    return np.array([0.0 if p == 0 else 1 - survival[p - 1] for p in places])


def risk_bins(risk, n_bins=N_BINS, top_share=TOP_SHARE):
    """{bin name: row positions}: equal-size deciles by risk (ties broken by
    order), d1 lowest, then the top `top_share` as 'top1%'."""
    order = np.argsort(np.asarray(risk, dtype=float), kind="stable")
    bins = {f"d{i + 1}": part for i, part in enumerate(np.array_split(order, n_bins))}
    bins["top1%"] = order[-max(1, int(round(top_share * len(order)))) :]
    return bins


def bin_rows(predicted, time, event, horizons=HORIZONS, n_resamples=N_BOOTSTRAP, seed=SEED):
    """One row per (bin, horizon); predicted has one column per horizon."""
    predicted = np.asarray(predicted, dtype=float)
    time, event = np.asarray(time, dtype=float), np.asarray(event, dtype=int)
    rng = np.random.default_rng(seed)
    rows = []
    for name, positions in risk_bins(predicted[:, 0]).items():
        p, t, e = predicted[positions], time[positions], event[positions]
        n = len(positions)
        observed = km_listed(t, e, horizons)
        boot_obs, boot_pred = [], []
        for _ in range(n_resamples):
            pick = rng.integers(0, n, n)
            boot_obs.append(km_listed(t[pick], e[pick], horizons))
            boot_pred.append(p[pick].mean(axis=0))
        boot_obs, boot_pred = np.array(boot_obs), np.array(boot_pred)
        for j, h in enumerate(horizons):
            mean_pred = float(p[:, j].mean())
            expected = float(p[:, j].sum())
            obs_events = float(n * observed[j])
            ratio = expected / obs_events if obs_events > 0 else np.nan
            boot_ratio = boot_pred[:, j] / np.where(boot_obs[:, j] > 0, boot_obs[:, j], np.nan)
            rows.append(
                {
                    "bin": name,
                    "horizon_days": h,
                    "n": n,
                    "events_within_h": int(((t <= h) & (e == 1)).sum()),
                    "mean_predicted": mean_pred,
                    "mean_predicted_ci_lower": float(np.percentile(boot_pred[:, j], 2.5)),
                    "mean_predicted_ci_upper": float(np.percentile(boot_pred[:, j], 97.5)),
                    "observed": float(observed[j]),
                    "observed_ci_lower": float(np.percentile(boot_obs[:, j], 2.5)),
                    "observed_ci_upper": float(np.percentile(boot_obs[:, j], 97.5)),
                    "expected_events": expected,
                    "observed_events": obs_events,
                    "expected_observed_ratio": ratio,
                    "ratio_ci_lower": float(np.nanpercentile(boot_ratio, 2.5))
                    if np.isfinite(boot_ratio).any()
                    else np.nan,
                    "ratio_ci_upper": float(np.nanpercentile(boot_ratio, 97.5))
                    if np.isfinite(boot_ratio).any()
                    else np.nan,
                }
            )
    return rows


def overall_ratio(predicted, time, event, horizons=HORIZONS, n_resamples=N_BOOTSTRAP, seed=SEED):
    """Expected / observed events over the whole test set, with a bootstrap interval."""
    predicted = np.asarray(predicted, dtype=float)
    time, event = np.asarray(time, dtype=float), np.asarray(event, dtype=int)
    n = len(time)
    point = predicted.mean(axis=0) / km_listed(time, event, horizons)
    rng = np.random.default_rng(seed)
    boot = []
    for _ in range(n_resamples):
        pick = rng.integers(0, n, n)
        boot.append(predicted[pick].mean(axis=0) / km_listed(time[pick], event[pick], horizons))
    boot = np.array(boot)
    return point, np.nanpercentile(boot, 2.5, axis=0), np.nanpercentile(boot, 97.5, axis=0)


def calibration_slope(risk, time, event):
    """Cox coefficient of the log relative risk on the test set, with its 95% CI."""
    frame = pd.DataFrame(
        {"lp": np.log(np.asarray(risk, dtype=float)), "time": time, "event": event}
    )
    frame["time"] = frame["time"].clip(lower=0.5)  # a listing on day 0 of the clock
    # A smaller Newton step: the default first step overflows on the L7 test set
    fitter = CoxPHFitter().fit(
        frame, duration_col="time", event_col="event", fit_options={"step_size": 0.3}
    )
    summary = fitter.summary.loc["lp"]
    return (
        float(summary["coef"]),
        float(summary["coef lower 95%"]),
        float(summary["coef upper 95%"]),
    )


def reliability_plot(bins, path):
    """Mean predicted vs observed chance per bin, one panel per model and horizon."""
    models = list(dict.fromkeys(bins["model"]))
    fig, axes = plt.subplots(len(models), len(HORIZONS), figsize=(12, 4 * len(models)))
    axes = np.atleast_2d(axes)
    floor = 1e-5
    for r, model in enumerate(models):
        for c, h in enumerate(HORIZONS):
            ax = axes[r, c]
            part = bins[(bins["model"] == model) & (bins["horizon_days"] == h)]
            deciles, top = part[part["bin"] != "top1%"], part[part["bin"] == "top1%"]
            for subset, marker, label in ((deciles, "o", "decile"), (top, "s", "top 1%")):
                x = subset["mean_predicted"].clip(lower=floor)
                y = subset["observed"].clip(lower=floor)
                err = np.vstack(
                    [
                        (y - subset["observed_ci_lower"].clip(lower=floor)).clip(lower=0),
                        (subset["observed_ci_upper"].clip(lower=floor) - y).clip(lower=0),
                    ]
                )
                ax.errorbar(x, y, yerr=err, fmt=marker, ms=5, capsize=2, label=label)
            ax.plot([floor, 1], [floor, 1], color="grey", lw=1, ls="--", label="perfect")
            ax.set_xscale("log")
            ax.set_yscale("log")
            ax.set_xlim(floor, 1)
            ax.set_ylim(floor, 1)
            ax.set_title(f"{MODEL_LABELS.get(model, model)}\n{h}-day horizon", fontsize=9)
            ax.set_xlabel("Mean predicted chance of a KEV listing")
            ax.set_ylabel("Observed chance (1 - KM)")
            ax.grid(True, which="major", alpha=0.3)
            if r == 0 and c == 0:
                ax.legend(fontsize=8, loc="upper left")
    fig.suptitle(
        f"Calibration, {COHORT} test set, cut-off {MAIN_CUTOFF.isoformat()} "
        f"(observed 0 shown at {floor:g}; bars = 95% bootstrap CI)",
        fontsize=10,
    )
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def main(settings=None, n_resamples=N_BOOTSTRAP):
    start = timer.time()
    settings = settings or load_settings()
    processed_dir = settings.data_processed / PROCESSED_SUBFOLDER
    out_dir = settings.outputs / PROCESSED_SUBFOLDER / LANDMARK_SUBFOLDER / CALIBRATION_SUBFOLDER
    out_dir.mkdir(parents=True, exist_ok=True)
    cutoff = MAIN_CUTOFF.isoformat()
    landmark_dir = processed_dir / LANDMARK_SUBFOLDER / COHORT

    def load(landmark, part):
        table = load_survival_table(landmark_dir / f"L{landmark}" / f"{part}_{cutoff}.csv")
        return drop_missing_cvss(table)[0]

    listings = read_listings(processed_dir / LISTINGS_FILE_NAME)
    train0, test0 = load(0, "train"), load(0, "test")
    train7 = as_known_landmark(load(7, "train"), 7, listings)
    test7 = as_known_landmark(load(7, "test"), 7, listings)
    models = {
        "day0_cox": (fit_cox(train0, name="day0_cox"), test0),
        "landmark_cox_L7_asknown": (fit_landmark_cox(train7), test7),
    }

    bins, summary = [], []
    for name, (model, test) in models.items():
        time, event = test["duration_days"].to_numpy(), test["event"].to_numpy()
        predicted = model.listed_by(test, HORIZONS)
        for row in bin_rows(predicted, time, event, n_resamples=n_resamples):
            bins.append({"model": name, **row})
        ratio, lower, upper = overall_ratio(predicted, time, event, n_resamples=n_resamples)
        slope = calibration_slope(model.risk(test), time, event)
        for j, h in enumerate(HORIZONS):
            summary.append(
                {
                    "model": name,
                    "horizon_days": h,
                    "test_rows": len(test),
                    "test_events": int(event.sum()),
                    "events_within_h": int(((time <= h) & (event == 1)).sum()),
                    "expected_events": float(predicted[:, j].sum()),
                    "observed_events": float(len(test) * km_listed(time, event, [h])[0]),
                    "expected_observed_ratio": float(ratio[j]),
                    "ratio_ci_lower": float(lower[j]),
                    "ratio_ci_upper": float(upper[j]),
                    "calibration_slope": slope[0],
                    "slope_ci_lower": slope[1],
                    "slope_ci_upper": slope[2],
                }
            )
        print(f"{name} done, {timer.time() - start:.0f} s")

    bins, summary = pd.DataFrame(bins), pd.DataFrame(summary)
    bins.to_csv(out_dir / "calibration_bins.csv", index=False)
    summary.to_csv(out_dir / "calibration_summary.csv", index=False)
    reliability_plot(bins, out_dir / "reliability.png")
    print(f"Saved to: {out_dir} ({timer.time() - start:.0f} s)")
    return out_dir


if __name__ == "__main__":
    main()
