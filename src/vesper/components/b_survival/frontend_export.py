"""Export a demo JSON of the real exploit-timing model for the frontend."""

import gzip
import json
import re
from datetime import UTC, date, datetime

import numpy as np
import pandas as pd
from lifelines import KaplanMeierFitter

from vesper.components.b_survival.cox_model import PENALIZER, fit_cox
from vesper.components.b_survival.evaluate import OUTPUT_SUBFOLDER
from vesper.components.b_survival.features import NUMERIC_COLUMN, drop_missing_cvss
from vesper.components.b_survival.poc_history import LISTINGS_FILE_NAME, read_listings
from vesper.components.b_survival.reasons import (
    EXPLOIT_AT_PUBLICATION,
    FEATURE_LABELS,  # noqa: F401 (kept importable from here)
    cwe_sentence,
    factor_label,  # noqa: F401 (used by the live API)
    factors,
)
from vesper.components.b_survival.score_export import (
    CALIBRATION_NOTE,
    COHORT,
    HORIZON_DAYS,
    LANDMARK_CONDITIONING,
    build_extra_columns,
    build_timing_scores,
    fit_landmark_scoring_model,
    known_repos,
    landmark_model_version,
    landmark_population,
    percentile_scores,
    start_of_day,
)
from vesper.components.b_survival.score_history import code_version
from vesper.components.b_survival.split_data import load_survival_table, split_at_cutoff
from vesper.components.b_survival.study_design import (
    MAIN_CUTOFF,
    PROCESSED_SUBFOLDER,
    SNAPSHOT_DATE,
)
from vesper.components.b_survival.survival_table import OUTPUT_FILE_NAME, filter_cohort
from vesper.config import load_settings
from vesper.contracts.score import ScoreStatus

OUTPUT_PARTS = ("frontend", "public", "demo", "exploit_timing.json")
SAMPLE_QUEUE_PARTS = ("frontend", "src", "queue", "sampleQueue.ts")
EXPLOITDB_FILE = "exploitdb_clean.csv"

CURRENT_DECISION = SNAPSHOT_DATE  # 2026-10-01, the deployment setting
BACKTEST_DECISION = date(2026, 9, 1)  # the last history decision time
TOP_N = 25
TOP_FACTORS = 6
KM_MAX_DAYS = 730
KM_MAX_POINTS = 200
TOP_SHARES = (0.01, 0.05, 0.10)
EXPLOITDB_URL = "https://www.exploit-db.com/exploits/{}"
NVD_URL = "https://nvd.nist.gov/vuln/detail/{}"
# Level by percentile among the scored CVEs: High = top 5%, Medium = next 15%
LEVEL_CUTOFFS = (("High", 0.95), ("Medium", 0.80))
RECENT_KEV_LIMIT = 10
DESCRIPTION_CHARS = 220

RETROSPECTIVE_NOTE = (
    "Retrospective: CVSS and CWE are the current NVD values, not as they were at the "
    "decision time. Model training, KEV outcomes and exploit dates are cut at the "
    "decision time."
)


# ---------------------------------------------------------------------------
# Models and scores at one decision time
# ---------------------------------------------------------------------------


class Scored:
    """The model, train rows and scores at one decision time."""

    def __init__(self, table, day):
        self.day = day
        self.decision_time = start_of_day(day)
        train, _, _ = split_at_cutoff(filter_cohort(table, COHORT), day)
        self.train, _ = drop_missing_cvss(train)
        self.model = fit_cox(self.train)
        raw = build_timing_scores(
            table, self.model, decision_time=self.decision_time, trained_through=self.decision_time
        )
        ranked = percentile_scores(raw, self.decision_time)
        self.frame = pd.DataFrame(
            {
                "cve_id": [r.cve_id for r in raw],
                "status": [r.status.value for r in raw],
                "reason": [r.reason for r in raw],
                "raw": [r.score for r in raw],
                "percentile": [r.score for r in ranked],
                "model_version": [r.model_version for r in ranked],
                "raw_model_version": [r.model_version for r in raw],
            }
        ).set_index("cve_id")
        available = self.frame["status"] == ScoreStatus.AVAILABLE.value
        # Rank shown on screen: 1 = highest raw estimate among the available CVEs;
        # tied CVEs share the same number (1, 2, 2, 4). The back-test summary uses
        # average ranks instead, to be fair to CVSS's many ties.
        self.frame["rank"] = self.frame.loc[available, "raw"].rank(ascending=False, method="min")
        self.available_count = int(available.sum())
        train_features = self.model.features(self.train)
        self.feature_means = train_features.mean()


# ---------------------------------------------------------------------------
# Per-CVE detail
# ---------------------------------------------------------------------------


def day_text(value):
    return None if pd.isna(value) else pd.Timestamp(value).date().isoformat()


def number(value, digits=6):
    return None if value is None or pd.isna(value) else round(float(value), digits)


def top_factors(scored, row):
    """The features that move this CVE's relative risk most, against an average
    train CVE: coef x (value - train mean), with the hazard ratio exp(coef)."""
    return factors(scored.model, row, scored.feature_means)[:TOP_FACTORS]


def survival_curve(scored, row, age):
    """S(age + d) / S(age) for d = 0 ... HORIZON_DAYS: the chance of not being
    listed by each day of the next HORIZON_DAYS days."""
    partial = float(scored.model.risk(row)[0])
    days = np.arange(HORIZON_DAYS + 1)
    added = scored.model.cumulative_baseline(age + days) - scored.model.cumulative_baseline(
        np.full(len(days), age)
    )
    return [round(float(value), 8) for value in np.exp(-added * partial)]


def cve_detail(scored, table_row, exploits):
    """Everything the CVE detail card shows for one CVE at one decision time."""
    decision = pd.Timestamp(scored.decision_time)
    cve_id = table_row["cve_id"]
    published = table_row["published_at"]
    age = int((decision.normalize() - published.normalize()).days)
    score = scored.frame.loc[cve_id]
    row = table_row.to_frame().T.infer_objects()

    kev = None
    if table_row["event"] == 1:
        kev_day = published.normalize() + pd.Timedelta(days=int(table_row["duration_days"]))
        kev = {"date": day_text(kev_day), "after_decision": bool(kev_day >= decision.normalize())}

    before = exploits[(exploits["cve_id"] == cve_id) & (exploits["date_published"] < decision)]
    evidence = [{"kind": "published", "date": day_text(published), "label": "Published in NVD"}]
    for exploit in before.sort_values("date_published").itertuples():
        evidence.append(
            {
                "kind": "exploit",
                "date": day_text(exploit.date_published),
                "label": f"Exploit-DB {exploit.exploit_id}",
                "source": "exploitdb",
                "url": EXPLOITDB_URL.format(exploit.exploit_id),
            }
        )

    available = score["status"] == ScoreStatus.AVAILABLE.value
    has_cvss = pd.notna(table_row[NUMERIC_COLUMN])
    return {
        "cve_id": cve_id,
        "decision_time": scored.decision_time.isoformat(),
        "trained_through": scored.decision_time.isoformat(),
        "model_version": score["model_version"],
        "published": day_text(published),
        "age_days": age,
        "cvss": number(table_row[NUMERIC_COLUMN], 1),
        "cwe": [cwe for cwe in str(table_row["cwe_ids"] or "").split(";") if cwe and cwe != "nan"],
        "status": score["status"],
        "reason": score["reason"],
        "raw_30d": number(score["raw"], 8) if available else None,
        "percentile": number(score["percentile"]) if available else None,
        "rank": int(score["rank"]) if available else None,
        "rank_of": scored.available_count,
        "survival": survival_curve(scored, row, age) if available else None,
        "evidence": evidence,
        "kev": kev,
        "factors": top_factors(scored, row) if has_cvss else [],
    }


def landmark_context(table, scored, listings=None):
    """The L7 model and everything scored once on the full table at the decision time.

    shown: each available CVE's level score, the percentile its level comes from:
    lm_percentile_30 when L7 is used, else the day-0 percentile (the CSV score).
    Without listings there is no L7 and shown is the day-0 percentile.
    """
    decision = scored.decision_time
    available = scored.frame[scored.frame["status"] == ScoreStatus.AVAILABLE.value]
    context = {
        "landmark_model": None,
        "landmark_train": None,
        "repos": None,
        "lm_means": None,
        "lm_population": None,
        "level_counts": None,
        "shown": available["percentile"].astype(float),
    }
    if listings is None:
        return context
    landmark_model, landmark_train = fit_landmark_scoring_model(table, decision, listings)
    repos = known_repos(listings, decision)
    lm_means = landmark_model.features(landmark_train).mean()
    # lm_percentile_30 ranks among every CVE with L7 used: score them all once
    everything = build_timing_scores(
        table, scored.model, decision_time=decision, trained_through=decision
    )
    full = build_extra_columns(
        table,
        everything,
        decision,
        scored.model,
        scored.train,
        landmark_model,
        landmark_train,
        None,
        decision,
        d0_means=scored.feature_means,
        lm_means=lm_means,
        repos=repos,
    )
    ids = [r.cve_id for r in everything]
    percentile = scored.frame["percentile"].reindex(ids)
    shown = pd.Series(
        np.where(full["level_source"] == "L7", full["lm_percentile_30"], percentile.to_numpy()),
        index=ids,
        dtype=float,
    )
    levels = shown.map(level_of)
    return context | {
        "landmark_model": landmark_model,
        "landmark_train": landmark_train,
        "repos": repos,
        "lm_means": lm_means,
        "lm_population": landmark_population(full),
        "level_counts": {name: int((levels == name).sum()) for name in ("High", "Medium", "Low")},
        "shown": shown.reindex(available.index),
    }


def top_by_level(scored, shown, n=TOP_N):
    """The n available CVEs with the highest level score (shown), so the list order
    matches the levels and ranks shown; ties by the raw day-0 estimate, then CVE ID."""
    available = scored.frame[scored.frame["status"] == ScoreStatus.AVAILABLE.value]
    order = (
        pd.DataFrame(
            {"shown": shown.reindex(available.index), "raw": available["raw"].astype(float)}
        )
        .rename_axis("cve_id")
        .reset_index()
    )
    order = order.sort_values(
        ["shown", "raw", "cve_id"], ascending=[False, False, True], kind="stable"
    )
    return order["cve_id"].head(n).tolist()


def forecast_blocks(table, scored, cve_ids, listings=None, context=None):
    """{cve_id: forecast} for the CVEs shown, with the numbers of the score export CSV
    (build_extra_columns at the same decision time): known_kev, the day-0 and L7
    30/90/365-day risks, the landmark fields, reason_1..3 and the S(t) curves.

    Returns (blocks, landmark model version or None, counts of the levels shown or
    None): with the L7 model, the level of a CVE with L7 used is from lm_percentile_30.
    context: landmark_context(table, scored, listings), if already computed.
    """
    from vesper.components.b_survival import forecast_view as view

    decision = scored.decision_time
    context = context or landmark_context(table, scored, listings)
    landmark_model = context["landmark_model"]
    landmark_train = context["landmark_train"]
    repos = context["repos"]
    lm_means = context["lm_means"]
    lm_population = context["lm_population"]
    level_counts = context["level_counts"]
    subset = table[table["cve_id"].isin(set(cve_ids))].reset_index(drop=True)
    records = build_timing_scores(
        subset, scored.model, decision_time=decision, trained_through=decision
    )
    if not records:
        return {}, None, level_counts
    available = scored.frame[scored.frame["status"] == ScoreStatus.AVAILABLE.value]
    d0_population = np.sort(available["raw"].to_numpy(dtype=float), kind="stable")
    extra = build_extra_columns(
        subset,
        records,
        decision,
        scored.model,
        scored.train,
        landmark_model,
        landmark_train,
        None,
        decision,
        d0_means=scored.feature_means,
        lm_means=lm_means,
        repos=repos,
        lm_population=lm_population,
    )
    rows = subset[subset["published_at"] < pd.Timestamp(decision)].reset_index(drop=True)
    decision_day = pd.Timestamp(decision).normalize()
    blocks = {}
    for i, record in enumerate(records):
        fields = extra.iloc[i]
        block = {
            "known_kev": bool(fields["known_kev"]),
            "d0_risk": None,
            "landmark": None,
            "reasons": [],
            "curves": None,
            "level": None,
            "level_source": None,
            "level_percentile": None,
            "rank": None,
            "rank_of": None,
            "lm_percentile_30": None,
            "first_poc_date": view.text(fields["first_poc_date"]),
        }
        if not block["known_kev"]:
            block["landmark"] = view.landmark_fields(fields)
            block["reasons"] = view.reason_list(fields)
        if record.status is ScoreStatus.AVAILABLE:
            row = rows.iloc[[i]]
            age = int((decision_day - row["published_at"].iloc[0].normalize()).days)
            used = view.uses_landmark(fields)
            block["d0_risk"] = view.d0_fields(fields)
            block |= view.level_fields(
                fields,
                scored.frame.loc[record.cve_id, "percentile"],
                record.score,
                d0_population,
                lm_population,
            )
            block["curves"] = view.survival_curves(
                scored.model,
                row,
                age,
                landmark_model if used else None,
                view.landmark_row(row, repos) if used else None,
            )
        blocks[record.cve_id] = block
    version = landmark_model_version(decision) if landmark_model is not None else None
    return blocks, version, level_counts


# ---------------------------------------------------------------------------
# Results from the evaluate outputs
# ---------------------------------------------------------------------------


def evaluate_results(models_dir, current):
    """Results read from the files written by evaluate (nothing recomputed)."""
    metrics = pd.read_csv(models_dir / "metrics.csv")
    differences = pd.read_csv(models_dir / "c_index_differences.csv")
    ratios = pd.read_csv(models_dir / "hazard_ratios.csv")
    main_cutoff = MAIN_CUTOFF.isoformat()

    def metric(cohort, model):
        row = metrics[
            (metrics["cohort"] == cohort)
            & (metrics["cutoff"] == main_cutoff)
            & (metrics["model"] == model)
        ].iloc[0]
        return {
            "c_index": number(row["c_index"], 4),
            "c_index_ci": [number(row["c_index_ci_lower"], 4), number(row["c_index_ci_upper"], 4)],
            "p_at_100": number(row["p_at_100"], 4),
            "p_at_100_ci": [
                number(row["p_at_100_ci_lower"], 4),
                number(row["p_at_100_ci_upper"], 4),
            ],
            "train_events": int(row["train_events"]),
            "test_events": int(row["test_events"]),
        }

    def difference_rows(frame):
        return [
            {
                "cohort": row.cohort,
                "cutoff": row.cutoff,
                "difference": number(row.c_index_difference, 4),
                "ci": [number(row.ci_lower, 4), number(row.ci_upper, 4)],
                "excludes_zero": bool(row.excludes_zero),
                "train_events": int(
                    metrics[
                        (metrics["cohort"] == row.cohort)
                        & (metrics["cutoff"] == row.cutoff)
                        & (metrics["model"] == "cox")
                    ]["train_events"].iloc[0]
                ),
            }
            for row in frame.itertuples()
        ]

    main = {}
    for cohort in ("post_kev", "full"):
        main[cohort] = {
            "cox": metric(cohort, "cox"),
            "cvss": metric(cohort, "cvss_rank"),
            "difference": difference_rows(
                differences[
                    (differences["cohort"] == cohort) & (differences["cutoff"] == main_cutoff)
                ]
            )[0],
        }

    post_kev_ratios = ratios[
        (ratios["cohort"] == "post_kev")
        & (ratios["model"] == "cox")
        & (ratios["cutoff"] == main_cutoff)
    ]
    hazard_rows = []
    for row in post_kev_ratios.itertuples():
        if row.feature == "cvss_score_std":
            continue  # the per-point row is easier to read
        hazard_rows.append(
            {
                "feature": row.feature,
                "label": "CVSS base score (per 1 point)"
                if row.feature.startswith("cvss_base_score")
                else factor_label(row.feature),
                "hazard_ratio": number(row.hazard_ratio, 3),
                "ci": [number(row.ci_lower_95, 3), number(row.ci_upper_95, 3)],
                "p_value": number(row.p_value, 4),
            }
        )
    hazard_rows.sort(key=lambda row: row["p_value"])

    durations = current.train["duration_days"]
    events = current.train["event"] == 1
    starts = current.model.band_starts
    band_index = np.searchsorted(starts, durations[events], side="right") - 1
    counts = np.bincount(band_index, minlength=len(starts))
    bands = [
        {
            "start_day": int(start),
            "end_day": int(starts[i + 1]) if i + 1 < len(starts) else None,
            "train_listings": int(counts[i]),
            "rate_per_day": float(current.model.band_rates[i]),
        }
        for i, start in enumerate(starts)
    ]

    return {
        "main_cutoff": main_cutoff,
        "main": main,
        "differences": difference_rows(differences.sort_values(["cohort", "cutoff"])),
        "hazard_ratios": hazard_rows,
        "bands": bands,
        "bands_model_version": current.frame["raw_model_version"].iloc[0],
    }


def kaplan_meier_points(table):
    """Overall post_kev Kaplan-Meier curve, days 0-KM_MAX_DAYS, at most KM_MAX_POINTS."""
    rows = filter_cohort(table, "post_kev")
    rows = rows[~rows["already_exploited"]]
    fitter = KaplanMeierFitter().fit(rows["duration_days"], rows["event"])
    days = np.unique(np.linspace(0, KM_MAX_DAYS, KM_MAX_POINTS).round().astype(int))
    values = fitter.survival_function_at_times(days).to_numpy()
    return {
        "cohort": "post_kev",
        "rows": len(rows),
        "events": int(rows["event"].sum()),
        "points": [[int(d), round(float(v), 6)] for d, v in zip(days, values, strict=True)],
    }


# ---------------------------------------------------------------------------
# Back-test
# ---------------------------------------------------------------------------


def listed_in_window(table, start, days=HORIZON_DAYS):
    """CVE IDs added to KEV from `start` (inclusive) for `days` days."""
    first = pd.Timestamp(start, tz="UTC")
    last = first + pd.Timedelta(days=days)
    published_day = table["published_at"].dt.normalize()
    kev_day = published_day + pd.to_timedelta(table["duration_days"], unit="D")
    listed = (table["event"] == 1) & (kev_day >= first) & (kev_day < last)
    return table.loc[listed, "cve_id"].tolist()


def backtest_summary(table, scored, listed_ids):
    """Where the CVEs listed after the decision time ranked, by B and by CVSS."""
    frame = scored.frame
    available = frame[frame["status"] == ScoreStatus.AVAILABLE.value]
    n = len(available)
    cvss = table.set_index("cve_id").loc[available.index, NUMERIC_COLUMN].astype(float)
    # Rank 1 = highest. Tied CVEs share the average rank (the expected place in a
    # random order of the tie), as P@100 does in evaluate; CVSS has many ties.
    b_rank = available["raw"].rank(ascending=False, method="average")
    cvss_rank = cvss.rank(ascending=False, method="average")

    statuses = frame.loc[[i for i in listed_ids if i in frame.index], "status"]
    scored_ids = [i for i in listed_ids if i in available.index]
    counts = {}
    for share in TOP_SHARES:
        limit = share * n
        counts[f"top_{round(share * 100)}pct"] = {
            "b": int((b_rank[scored_ids] <= limit).sum()),
            "cvss": int((cvss_rank[scored_ids] <= limit).sum()),
        }
    return {
        "decision_time": scored.decision_time.isoformat(),
        "window_days": HORIZON_DAYS,
        "listed": len(listed_ids),
        "listed_by_status": statuses.value_counts().to_dict(),
        "listed_published_after_decision": len(listed_ids) - len(statuses),
        "scored": len(scored_ids),
        "available_population": n,
        "top_counts": counts,
        "rank_note": "Tied CVEs share the average rank (CVSS has many ties).",
        "per_cve": [
            {
                "cve_id": cve_id,
                "b_rank": round(float(b_rank[cve_id]), 1),
                "cvss_rank": round(float(cvss_rank[cve_id]), 1),
                "cvss": number(cvss[cve_id], 1),
            }
            for cve_id in scored_ids
        ],
    }


# ---------------------------------------------------------------------------
# Main program
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Plain-language additions: level, product, reasons, recent KEV additions
# ---------------------------------------------------------------------------


def level_of(percentile):
    """High / Medium / Low from the percentile (None when there is no score)."""
    if percentile is None or pd.isna(percentile):
        return None
    for name, cutoff in LEVEL_CUTOFFS:
        if percentile >= cutoff:
            return name
    return "Low"


def short_text(text, limit=DESCRIPTION_CHARS):
    if len(text) <= limit:
        return text
    return text[: limit - 1].rsplit(" ", 1)[0] + "…"


def known(value):
    """False for an empty vendor or product, or the "n/a" that some NVD records use."""
    return bool(value) and str(value).strip().lower() not in {"n/a", "na", "-", "unknown"}


# CPE names are lower case with underscores; these vendors are written differently
CPE_NAMES = {
    "openbsd": "OpenBSD",
    "redhat": "Red Hat",
    "freebsd": "FreeBSD",
    "netbsd": "NetBSD",
    "ibm": "IBM",
    "hp": "HP",
    "hpe": "HPE",
    "sap": "SAP",
    "f5": "F5",
    "vmware": "VMware",
    "netapp": "NetApp",
    "sonicwall": "SonicWall",
    "fortinet": "Fortinet",
    "paloaltonetworks": "Palo Alto Networks",
}


def english_description(cve):
    return next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")


def cpe_parts(criteria):
    """(vendor, product) of a CPE 2.3 name; escaped characters such as \\/ are kept."""
    parts = [re.sub(r"\\(.)", r"\1", p) for p in re.split(r"(?<!\\):", criteria)]
    return (parts[3], parts[4]) if len(parts) > 4 else (None, None)


def mentions(description, name):
    """True if the description names `name` as whole words (any case)."""
    pattern = r"(?<![\w])" + re.escape(str(name).strip()) + r"(?![\w])"
    return bool(re.search(pattern, description, flags=re.IGNORECASE))


def cpe_name(token, description):
    """A CPE vendor or product as people write it: the description's spelling if it
    names it, else a known vendor name, else the words with capitals."""
    words = token.replace("_", " ")
    found = re.search(
        r"(?<![\w])" + re.escape(words) + r"(?![\w])", description, flags=re.IGNORECASE
    )
    if found:
        return found.group(0)
    return CPE_NAMES.get(token, words.title() if words.islower() else words)


def affected_vendor_product(cve):
    """(vendor, product) of one raw NVD record; None for a missing or placeholder value.

    1. The first CNA "affected" entry whose product name appears in the description.
    2. Else the first vulnerable CPE whose product appears in the description (NVD
       lists downstream products too, so the description decides).
    3. Else the first CNA entry that names a vendor or product (the CNA's own names
       read better than CPE names), else the first vulnerable CPE.
    """
    description = english_description(cve)
    affected = [
        item
        for block in cve.get("affected", [])
        for item in block.get("affectedData", [])
        if known(item.get("vendor")) or known(item.get("product"))
    ]

    def pair(item):
        """The CNA's names; an all-lower-case one takes the description's spelling."""
        names = []
        for value in (item.get("vendor"), item.get("product")):
            value = str(value).strip() if known(value) else None
            if value and value.islower():
                value = cpe_name(value, description) if mentions(description, value) else value
            names.append(value)
        return tuple(names)

    for item in affected:
        if known(item.get("product")) and mentions(description, item["product"]):
            return pair(item)

    cpes = [
        cpe_parts(match["criteria"])
        for configuration in cve.get("configurations", [])
        for node in configuration.get("nodes", [])
        for match in node.get("cpeMatch", [])
        if match.get("vulnerable") and match.get("criteria")
    ]
    cpes = [(v, p) for v, p in cpes if known(v) and known(p)]
    named = [(v, p) for v, p in cpes if mentions(description, p.replace("_", " "))]
    if named:
        return cpe_name(named[0][0], description), cpe_name(named[0][1], description)
    if affected:
        return pair(affected[0])
    if cpes:
        return cpe_name(cpes[0][0], description), cpe_name(cpes[0][1], description)
    return None, None


def load_nvd_info(nvd_dir, table, cve_ids):
    """Vendor, product and a short description per CVE, from the raw NVD files.

    Only the monthly files in which these CVEs were published are read.
    """
    wanted = set(cve_ids)
    months = sorted(
        set(table.loc[table["cve_id"].isin(wanted), "published_at"].dt.strftime("%Y-%m"))
    )
    info = {}
    for month in months:
        path = nvd_dir / f"nvd_{month}.json.gz"
        if not path.exists():
            continue
        with gzip.open(path, "rt", encoding="utf-8") as file:
            records = json.load(file)["vulnerabilities"]
        for record in records:
            cve = record["cve"]
            if cve["id"] not in wanted:
                continue
            english = english_description(cve)
            vendor, product = affected_vendor_product(cve)
            info[cve["id"]] = {
                "vendor": vendor,
                "product": product,
                "description": short_text(english) if english else None,
            }
    return info


def first_month_ratio(bands):
    """Baseline hazard of the first age band against the second."""
    if len(bands) < 2 or bands[1]["rate_per_day"] <= 0:
        return None
    return bands[0]["rate_per_day"] / bands[1]["rate_per_day"]


def plain_reasons(detail, ratio):
    """One to four short sentences that explain the level, by fixed rules."""
    if detail["status"] == ScoreStatus.ALREADY_EXPLOITED.value:
        return [
            "Already in the CISA list of attacked vulnerabilities (KEV) since "
            f"{detail['kev']['date']}. Patch it now."
        ]
    if detail["status"] != ScoreStatus.AVAILABLE.value:
        return [f"No score: {detail['reason']}"]

    top_share = 1 - detail["percentile"]
    share = "top 1%" if top_share < 0.01 else f"top {top_share * 100:.0f}%"
    reasons = [
        f"{detail['level']}: #{round(detail['rank']):,} of {detail['rank_of']:,} vulnerabilities "
        f"not yet attacked ({share})."
    ]
    if detail["age_days"] <= 30:
        days = detail["age_days"]
        reason = f"It is new: published {days} day{'' if days == 1 else 's'} ago."
        if ratio:
            reason += f" In the first 30 days the risk is about {ratio:.0f}× the next two months."
        reasons.append(reason)
    exploits = [item for item in detail["evidence"] if item["kind"] == "exploit"]
    if any(f["feature"] == "exploit_at_publication" for f in detail["factors"]):
        reasons.append(EXPLOIT_AT_PUBLICATION)
    elif exploits:
        reasons.append(f"Public exploit code appeared on {exploits[0]['date']}.")
    cvss = detail["cvss"]
    if cvss is not None and cvss >= 9:
        reasons.append(f"Its severity is critical (CVSS {cvss:.1f}).")
    elif cvss is not None and cvss >= 7:
        reasons.append(f"Its severity is high (CVSS {cvss:.1f}).")
    raising = [
        f for f in detail["factors"] if f["feature"].startswith("cwe=") and f["hazard_ratio"] > 1.1
    ]
    if raising:
        reasons.append(cwe_sentence(raising[0]["label"]))
    return reasons[:4]


def add_plain_fields(detail, nvd_info, ratio):
    """Add level, NVD link, vendor, product, description and reasons to one CVE."""
    detail["level"] = level_of(detail["percentile"])
    detail["nvd_url"] = NVD_URL.format(detail["cve_id"])
    detail.update(
        nvd_info.get(detail["cve_id"], {"vendor": None, "product": None, "description": None})
    )
    detail["reasons"] = plain_reasons(detail, ratio)
    return detail


def recent_kev(kev_records, decision_time, days=HORIZON_DAYS, limit=RECENT_KEV_LIMIT):
    """CVEs added to KEV in the `days` days before the decision time, newest first."""
    decision_day = pd.Timestamp(decision_time).normalize()
    first = decision_day - pd.Timedelta(days=days)
    items = []
    for record in kev_records:
        added = pd.Timestamp(record["dateAdded"], tz="UTC")
        if first <= added < decision_day:
            items.append(
                {
                    "cve_id": record["cveID"],
                    "date_added": added.date().isoformat(),
                    "vendor": record.get("vendorProject"),
                    "product": record.get("product"),
                    "name": record.get("vulnerabilityName"),
                    "nvd_url": NVD_URL.format(record["cveID"]),
                }
            )
    items.sort(key=lambda item: (item["date_added"], item["cve_id"]), reverse=True)
    return {"window_days": days, "count": len(items), "items": items[:limit]}


def load_kev_records(kev_dir, snapshot_date=SNAPSHOT_DATE):
    """The KEV catalogue file of the snapshot ([] if it is missing)."""
    path = kev_dir / f"kev_{snapshot_date.isoformat()}.json"
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))["vulnerabilities"]


def sample_queue_ids(path):
    """CVE IDs in the frontend's sample queue file."""
    if not path.exists():
        return []
    return sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", path.read_text(encoding="utf-8"))))


def load_exploits(path):
    exploits = pd.read_csv(path, dtype={"cve_id": "string"})
    exploits["date_published"] = pd.to_datetime(exploits["date_published"], utc=True)
    return exploits


def build_export(
    table, exploits, models_dir, sample_ids, nvd_dir=None, kev_records=(), listings=None
):
    """The whole JSON document as a dictionary.

    listings: the as-known GitHub PoC listings; without them the CVEs of the current
    decision get the day-0 forecast only.
    """
    current = Scored(table, CURRENT_DECISION)
    backtest = Scored(table, BACKTEST_DECISION)
    by_id = table.set_index("cve_id", drop=False)

    context = landmark_context(table, current, listings)
    top_ids = top_by_level(current, context["shown"])
    current_ids = [i for i in dict.fromkeys(sample_ids + top_ids) if i in by_id.index]
    listed_ids = listed_in_window(table, BACKTEST_DECISION)
    results = {**evaluate_results(models_dir, current), "kaplan_meier": kaplan_meier_points(table)}
    current_details = {i: cve_detail(current, by_id.loc[i], exploits) for i in current_ids}
    forecasts, landmark_version, shown_counts = forecast_blocks(
        table, current, current_ids, listings, context
    )
    for cve_id, detail in current_details.items():
        detail["forecast"] = forecasts.get(cve_id)
    backtest_details = {
        i: cve_detail(backtest, by_id.loc[i], exploits)
        for i in listed_ids
        if i in backtest.frame.index
    }
    nvd_info = (
        load_nvd_info(nvd_dir, table, list(current_details) + list(backtest_details))
        if nvd_dir
        else {}
    )
    ratio = first_month_ratio(results["bands"])
    for details in (current_details, backtest_details):
        for detail in details.values():
            add_plain_fields(detail, nvd_info, ratio)
    levels = current.frame["percentile"].map(level_of)

    return {
        "meta": {
            "model_version": current.frame["model_version"].iloc[0],
            "raw_model_version": current.frame["raw_model_version"].iloc[0],
            "decision_time": current.decision_time.isoformat(),
            "trained_through": current.decision_time.isoformat(),
            "backtest_decision_time": backtest.decision_time.isoformat(),
            "snapshot_date": SNAPSHOT_DATE.isoformat(),
            "horizon_days": HORIZON_DAYS,
            "cohort": COHORT,
            "penalizer": PENALIZER,
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "code_version": code_version(),
            "note": RETROSPECTIVE_NOTE,
            "landmark_model_version": landmark_version,
            "forecast_note": (
                "cves.current.*.forecast holds the score export CSV's numbers "
                "(b_exploit_timing_scores.csv): d0_risk = d0_risk_<h>d, landmark = the "
                "lm_* columns, reasons = reason_1..3. " + LANDMARK_CONDITIONING
            ),
            "calibration_note": CALIBRATION_NOTE,
            "sample_queue_missing": [i for i in sample_ids if i not in by_id.index],
        },
        "results": results,
        "levels": {
            "rule": "High = top 5% of scored vulnerabilities, Medium = next 15%, Low = the rest",
            "cutoffs": dict(LEVEL_CUTOFFS),
            "counts": shown_counts
            or {name: int((levels == name).sum()) for name in ("High", "Medium", "Low")},
            "source": "L7 when used, else day-0" if shown_counts else "day-0",
        },
        "top": top_ids,
        "cves": {"current": current_details, "backtest": backtest_details},
        "backtest": backtest_summary(table, backtest, listed_ids),
        "recent_kev": recent_kev(kev_records, current.decision_time),
    }


def main(settings=None):
    """Write frontend/public/demo/exploit_timing.json and print its size."""
    # Folders come from vesper.config
    settings = settings or load_settings()
    processed = settings.data_processed / PROCESSED_SUBFOLDER
    table = load_survival_table(processed / OUTPUT_FILE_NAME)
    exploits = load_exploits(processed / EXPLOITDB_FILE)
    models_dir = settings.outputs / PROCESSED_SUBFOLDER / OUTPUT_SUBFOLDER
    root = settings.project_root
    sample_ids = sample_queue_ids(root.joinpath(*SAMPLE_QUEUE_PARTS))
    listings_path = processed / LISTINGS_FILE_NAME
    if not listings_path.is_file():
        print(f"{listings_path} not found: no L7 forecast in the JSON")

    document = build_export(
        table,
        exploits,
        models_dir,
        sample_ids,
        nvd_dir=settings.raw_source("nvd"),
        kev_records=load_kev_records(settings.raw_source("kev")),
        listings=read_listings(listings_path) if listings_path.is_file() else None,
    )
    output = root.joinpath(*OUTPUT_PARTS)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=1), encoding="utf-8", newline="\n")

    summary = document["backtest"]
    print("Saved:", output, f"({output.stat().st_size / 1e6:.2f} MB)")
    print("CVEs: current", len(document["cves"]["current"]), "back-test", summary["listed"])
    print(
        f"Back-test {summary['decision_time'][:10]}: {summary['listed']} CVEs listed in KEV "
        f"in the next {summary['window_days']} days, {summary['scored']} scored "
        f"(of {summary['available_population']} available)"
    )
    for name, counts in summary["top_counts"].items():
        print(f"  {name}: B {counts['b']}, CVSS {counts['cvss']}")
    print("  by status:", summary["listed_by_status"])
    print("  published after the decision time:", summary["listed_published_after_decision"])
    return output


if __name__ == "__main__":
    main()
