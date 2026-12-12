"""Day-4 checks of the landmark Cox model (post_kev, main cut-off, L0 and L7).

1. Survivor bias, from the nomi-sec git history (poc_history.py):
   deleted repos, the lag from repo creation to nomi-sec listing, and an L7
   refit with the as-known PoC columns (repos listed by publication + L,
   including repos deleted later).
2. Top of the list at L7: P@50/100/200 with tie ranges and CIs, the top 20
   CVEs of the landmark model, and the dates of the public signs of each.

Outputs (outputs/b_survival/landmark/checks/). Old results are not changed.
"""

import gzip
import json
import time as timer

import numpy as np
import pandas as pd

from vesper.components.b_survival.clean_github_poc import read_poc_files
from vesper.components.b_survival.cox_model import fit_cox
from vesper.components.b_survival.evaluate import (
    N_BOOTSTRAP,
    SEED,
    c_index,
    listed_within,
    precision_at_k,
)
from vesper.components.b_survival.features import drop_missing_cvss
from vesper.components.b_survival.landmark import LANDMARK_SUBFOLDER
from vesper.components.b_survival.landmark_ablation import (
    bootstrap_samples,
    interval,
    p_at_k_tie_range,
    paired_difference,
)
from vesper.components.b_survival.landmark_model import fit_landmark_cox
from vesper.components.b_survival.poc_features import load_poc_repos
from vesper.components.b_survival.poc_history import (
    CLONE_FOLDER,
    HISTORY_FOLDER,
    as_known_landmark,
    mark_deleted,
    read_history,
    snapshot_repo_ids,
)
from vesper.components.b_survival.split_data import load_survival_table
from vesper.components.b_survival.study_design import MAIN_CUTOFF, PROCESSED_SUBFOLDER
from vesper.config import load_settings

COHORT = "post_kev"
CHECKS_SUBFOLDER = "checks"
TOP_KS = (50, 100, 200)
TOP_N = 20
LISTINGS_FILE = "github_poc_listings.csv"


# ---------------------------------------------------------------------------
# 1. Survivor bias
# ---------------------------------------------------------------------------


def deleted_counts(listings, cve_ids=None):
    """Repos (not forks) listed at some point, and how many are gone now."""
    rows = listings[listings["fork"] != True]  # noqa: E712
    if cve_ids is not None:
        rows = rows[rows["cve_id"].isin(set(cve_ids))]
    deleted = ~rows["in_snapshot"]
    return {
        "cves_with_a_listed_repo": rows["cve_id"].nunique(),
        "repos_ever_listed": len(rows),
        "repos_deleted": int(deleted.sum()),
        "repos_deleted_pct": 100 * deleted.mean() if len(rows) else np.nan,
        "cves_whose_every_repo_was_deleted": int(
            rows.groupby("cve_id")["in_snapshot"].any().eq(False).sum()
        ),
    }


def listing_lag(listings, cve_ids=None):
    """Days from repo creation to the first nomi-sec listing."""
    rows = listings[(listings["fork"] != True) & listings["created_at"].notna()]  # noqa: E712
    if cve_ids is not None:
        rows = rows[rows["cve_id"].isin(set(cve_ids))]
    lag = (rows["first_listed"] - rows["created_at"]) / pd.Timedelta(days=1)
    return {
        "repos": len(rows),
        "median_lag_days": float(lag.median()),
        "listed_within_7d_pct": 100 * (lag <= 7).mean(),
        "listed_within_1d_pct": 100 * (lag <= 1).mean(),
        "listed_before_created_pct": 100 * (lag < 0).mean(),
    }


def compare_models(test, models, n_resamples=N_BOOTSTRAP, seed=SEED):
    """c-index [CI] and P@100 [CI] of each (model, test rows) pair, on the same
    resamples (the test rows are the same CVEs in the same order)."""
    time, event = test["duration_days"].to_numpy(), test["event"].to_numpy()
    positive = listed_within(time, event)
    risks = {name: model.risk(rows) for name, (model, rows) in models.items()}
    samples = bootstrap_samples(time, event, risks, n_resamples, seed)
    rows, points = [], {}
    for name, risk in risks.items():
        points[name] = {
            "c_index": c_index(time, event, risk),
            "p_at_100": precision_at_k(risk, positive),
        }
        row = {"model": name, **points[name]}
        for metric in ("c_index", "p_at_100"):
            row[f"{metric}_ci_lower"], row[f"{metric}_ci_upper"] = interval(samples[name][metric])
        rows.append(row)
    names = list(risks)
    diffs = []
    for name in names[1:]:
        for metric in ("c_index", "p_at_100"):
            point, lower, upper = paired_difference(
                points[name][metric],
                points[names[0]][metric],
                samples[name][metric],
                samples[names[0]][metric],
            )
            diffs.append(
                {
                    "model": name,
                    "compared_with": names[0],
                    "metric": metric,
                    "difference": point,
                    "ci_lower": lower,
                    "ci_upper": upper,
                }
            )
    return pd.DataFrame(rows), pd.DataFrame(diffs)


# ---------------------------------------------------------------------------
# 2. Top of the list
# ---------------------------------------------------------------------------


def p_at_ks(time, event, risks, ks=TOP_KS, n_resamples=N_BOOTSTRAP, seed=SEED):
    """P@k with tie range and 95% CI for every model and k (same resamples)."""
    time, event = np.asarray(time), np.asarray(event)
    positive = listed_within(time, event)
    rng = np.random.default_rng(seed)
    samples = {(n, k): [] for n in risks for k in ks}
    for _ in range(n_resamples):
        rows = rng.integers(0, len(time), len(time))
        for name, risk in risks.items():
            r, p = np.asarray(risk, dtype=float)[rows], positive[rows]
            for k in ks:
                samples[(name, k)].append(precision_at_k(r, p, k))
    result = []
    for name, risk in risks.items():
        for k in ks:
            low, high = p_at_k_tie_range(risk, positive, k)
            lower, upper = interval(samples[(name, k)])
            result.append(
                {
                    "model": name,
                    "k": k,
                    "p_at_k": precision_at_k(risk, positive, k),
                    "ci_lower": lower,
                    "ci_upper": upper,
                    "tie_low": low,
                    "tie_high": high,
                    "hits": round(precision_at_k(risk, positive, k) * k, 1),
                }
            )
    return pd.DataFrame(result)


def vendor_products(nvd_dir, cve_ids):
    """{cve_id: (vendor/product, short description)} from the raw NVD files.

    NVD lists every affected CPE, downstream products included, in no useful
    order. The CPE whose product name appears in the English description is
    taken; if none does, the first application CPE, then any CPE.
    """
    wanted, found = set(cve_ids), {}
    for path in sorted(nvd_dir.glob("nvd_*.json.gz"), reverse=True):
        if not wanted - set(found):
            break
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            data = json.load(handle)
        items = data.get("vulnerabilities", data) if isinstance(data, dict) else data
        for item in items:
            cve = item.get("cve", item)
            if cve.get("id") not in wanted or cve["id"] in found:
                continue
            text = next(
                (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
            )
            names = []
            for config in cve.get("configurations", []):
                for node in config.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        if match.get("vulnerable"):
                            parts = match["criteria"].replace("\\", "").split(":")
                            product = parts[4]
                            named = product.replace("_", " ").lower() in text.lower()
                            names.append((not named, parts[2] != "a", f"{parts[3]}/{product}"))
            found[cve["id"]] = (min(names)[2] if names else "", " ".join(text.split())[:90])
    return found


def top_list(test, risk, repos, listings, kev, vendors, n=TOP_N):
    """The n highest-risk test CVEs with their public-sign dates."""
    order = np.argsort(-np.asarray(risk), kind="stable")[:n]
    top = test.iloc[order].copy()
    top.insert(0, "rank", range(1, len(top) + 1))
    top["risk"] = np.asarray(risk)[order]
    positive = listed_within(test["duration_days"], test["event"])
    top["hit_365d_from_L"] = positive[order]
    first_repo = repos.groupby("cve_id")["created_at"].min()
    first_listed = listings.groupby("cve_id")["first_listed"].min()
    kev_dates = kev.set_index("cve_id")["date_added"]
    top["vendor_product"] = top["cve_id"].map(lambda c: vendors.get(c, ("", ""))[0])
    top["description"] = top["cve_id"].map(lambda c: vendors.get(c, ("", ""))[1])
    top["first_poc_repo_created"] = top["cve_id"].map(first_repo)
    top["first_poc_listed_by_nomisec"] = top["cve_id"].map(first_listed)
    top["kev"] = top["cve_id"].isin(kev_dates.index)
    top["kev_date"] = top["cve_id"].map(kev_dates)
    columns = [
        "rank",
        "cve_id",
        "vendor_product",
        "description",
        "published_at",
        "cvss_base_score",
        "cwe_ids",
        "github_poc_by_L",
        "github_poc_repo_count_by_L",
        "days_since_first_poc_at_L",
        "first_poc_repo_created",
        "first_poc_listed_by_nomisec",
        "exploit_first_date",
        "kev",
        "kev_date",
        "hit_365d_from_L",
        "risk",
    ]
    return top[columns]


# ---------------------------------------------------------------------------
# Main program
# ---------------------------------------------------------------------------


def main(settings=None, n_resamples=N_BOOTSTRAP):
    start = timer.time()
    settings = settings or load_settings()
    processed_dir = settings.data_processed / PROCESSED_SUBFOLDER
    output_dir = settings.outputs / PROCESSED_SUBFOLDER / LANDMARK_SUBFOLDER / CHECKS_SUBFOLDER
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_poc = settings.raw_source("github_poc")
    manifest = json.loads((raw_poc / "manifest.json").read_text())
    cutoff = MAIN_CUTOFF.isoformat()
    landmark_dir = processed_dir / LANDMARK_SUBFOLDER / COHORT

    def load(landmark, part):
        table = load_survival_table(landmark_dir / f"L{landmark}" / f"{part}_{cutoff}.csv")
        return drop_missing_cvss(table)[0]

    # --- 1. history --------------------------------------------------------
    listings_path = processed_dir / LISTINGS_FILE
    if listings_path.exists():
        listings = pd.read_csv(listings_path)
        for column in ("first_listed", "created_at"):
            listings[column] = pd.to_datetime(listings[column], format="ISO8601", utc=True)
    else:
        clone = settings.data_raw / HISTORY_FOLDER / CLONE_FOLDER
        listings = read_history(clone, manifest["commit"])
        snapshot = snapshot_repo_ids(read_poc_files(raw_poc / CLONE_FOLDER))
        listings = mark_deleted(listings, snapshot)
        listings.to_csv(listings_path, index=False)
    print(f"history: {len(listings)} (CVE, repo) listings, {timer.time() - start:.0f} s")

    test0 = load(0, "test")
    survivor = pd.DataFrame(
        [
            {"scope": "all CVEs", **deleted_counts(listings), **listing_lag(listings)},
            {
                "scope": f"{COHORT} test {cutoff}",
                **deleted_counts(listings, test0["cve_id"]),
                **listing_lag(listings, test0["cve_id"]),
            },
        ]
    )
    survivor.to_csv(output_dir / "survivor_bias_history.csv", index=False)

    train7, test7 = load(7, "train"), load(7, "test")
    snapshot_model = fit_landmark_cox(train7)
    known_train = as_known_landmark(train7, 7, listings)
    known_test = as_known_landmark(test7, 7, listings)
    known_model = fit_landmark_cox(known_train)
    changed = {
        "train_poc_flag_changed": int(
            (known_train["github_poc_by_L"] != train7["github_poc_by_L"].astype(bool)).sum()
        ),
        "test_poc_flag_snapshot": int(test7["github_poc_by_L"].sum()),
        "test_poc_flag_as_known": int(known_test["github_poc_by_L"].sum()),
        "test_poc_flag_changed": int(
            (known_test["github_poc_by_L"] != test7["github_poc_by_L"].astype(bool)).sum()
        ),
    }
    metrics, diffs = compare_models(
        test7,
        {
            "landmark_cox_snapshot (Day 2)": (snapshot_model, test7),
            "landmark_cox_as_known": (known_model, known_test),
        },
        n_resamples,
    )
    metrics = metrics.assign(**changed)
    metrics.to_csv(output_dir / "as_known_refit_L7.csv", index=False)
    diffs.to_csv(output_dir / "as_known_refit_L7_differences.csv", index=False)
    print(f"as-known refit done, {timer.time() - start:.0f} s")

    # --- 2. top of the list ----------------------------------------------
    day0_cox = fit_cox(load(0, "train"), name="day0_cox")
    risks = {
        "landmark_cox": snapshot_model.risk(test7),
        "cvss_rank": test7["cvss_base_score"].to_numpy(dtype=float),
        "day0_cox": day0_cox.risk(test7),
    }
    p_at_ks(test7["duration_days"], test7["event"], risks, n_resamples=n_resamples).to_csv(
        output_dir / "p_at_k_L7.csv", index=False
    )
    kev = pd.read_csv(processed_dir / "kev_clean.csv")
    order = np.argsort(-risks["landmark_cox"], kind="stable")
    wanted = list(test7["cve_id"].iloc[order[:200]])
    vendors = vendor_products(settings.raw_source("nvd"), wanted)
    repos = load_poc_repos(processed_dir)
    top_list(test7, risks["landmark_cox"], repos, listings, kev, vendors).to_csv(
        output_dir / "top20_L7.csv", index=False
    )
    top_list(test7, risks["landmark_cox"], repos, listings, kev, vendors, n=200).to_csv(
        output_dir / "top200_L7.csv", index=False
    )
    print(f"Saved to: {output_dir} ({timer.time() - start:.0f} s)")
    return output_dir


if __name__ == "__main__":
    main()
