"""FastAPI endpoints for Component B: live exploit-timing estimates.

GET /cve/{id} gives the same numbers as the score export CSV
(b_exploit_timing_scores.csv): it runs the export's own functions
(build_timing_scores, build_extra_columns) on that one CVE, with the same models,
train means and as-known GitHub PoC listings. So:
  score          the 30-day percentile among the available CVEs (the CSV score)
  by_day         d0_risk_30d/90d/365d: day-0 Cox, conditional on the CVE's age
  landmark       landmark_used, lm_status, lm_reason, lm_risk_* (L7, as-known PoC)
  reasons        reason_1..3
"""

from __future__ import annotations

import re
import threading
import time
import warnings

import numpy as np
import pandas as pd
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from vesper.config import load_settings

router = APIRouter(prefix="/api/b", tags=["Component B"])

CURVE_DAYS = 365  # the curves run from publication day 0 to at least day 365
CURVE_STEP = 5  # one point every 5 days
REPORT_DAYS = (30, 90, 365)
TOP_DRIVERS = 5
NOTE = (
    "Model-based estimate of being added to CISA KEV (a public record of exploitation), "
    "not a certainty. A ranking score, not a calibrated probability: on held-out data the "
    "model predicts too few listings and under-estimates the top-ranked CVEs."
)
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
_state: dict = {}  # filled once: the fitted models and the CVE table
_load_lock = threading.Lock()  # a request waits for a load already in progress


# ---------------------------------------------------------------------------
# Loading: fit both models once and keep them in memory
# ---------------------------------------------------------------------------


def _get_state() -> dict:
    if not _state:
        with _load_lock:
            if not _state:
                _state.update(_load())
    return _state


def _load(settings=None, trained_through=None) -> dict:
    """Read the survival table and the PoC listings and fit B's models, as
    score_export.main does (same train rows, same decision time)."""
    from vesper.components.b_survival.frontend_export import EXPLOITDB_FILE, load_exploits
    from vesper.components.b_survival.poc_history import LISTINGS_FILE_NAME, read_listings
    from vesper.components.b_survival.score_export import (
        fit_landmark_scoring_model,
        fit_scoring_model,
        start_of_day,
    )
    from vesper.components.b_survival.split_data import load_survival_table
    from vesper.components.b_survival.study_design import PROCESSED_SUBFOLDER, SNAPSHOT_DATE

    settings = settings or load_settings()
    folder = settings.data_processed / PROCESSED_SUBFOLDER
    path = folder / "survival_table.csv"
    if not path.is_file():
        raise HTTPException(
            status_code=503,
            detail=f"Component B data not found at {path}. Build it with "
            "`python -m vesper.components.b_survival.survival_table`.",
        )
    started = time.perf_counter()
    table = load_survival_table(path)
    trained_through = trained_through or start_of_day(SNAPSHOT_DATE)
    model = fit_scoring_model(table, trained_through)
    listings_path = folder / LISTINGS_FILE_NAME
    landmark_model = landmark_train = listings = None
    if listings_path.is_file():
        listings = read_listings(listings_path)
        landmark_model, landmark_train = fit_landmark_scoring_model(
            table, trained_through, listings
        )
    else:
        warnings.warn(f"{listings_path} not found: no L7 forecast", stacklevel=2)
    state = prepare(table, model, trained_through, landmark_model, landmark_train, listings)
    exploits_path = folder / EXPLOITDB_FILE
    state["first_exploitdb"] = (
        first_exploitdb_dates(load_exploits(exploits_path), trained_through)
        if exploits_path.is_file()
        else {}
    )
    state["load_seconds"] = round(time.perf_counter() - started, 1)
    return state


def first_exploitdb_dates(exploits, decision_time) -> dict:
    """Each CVE's first Exploit-DB entry published before the decision time, as
    YYYY-MM-DD (the frontend JSON's evidence uses the same rule)."""
    before = exploits[exploits["date_published"] < pd.Timestamp(decision_time)]
    first = before.groupby("cve_id")["date_published"].min()
    return {cve_id: stamp.strftime("%Y-%m-%d") for cve_id, stamp in first.items()}


def prepare(
    table, model, trained_through, landmark_model=None, landmark_train=None, listings=None
) -> dict:
    """Everything the endpoints need, computed once. trained_through is also the
    decision time, as in the score export."""
    from vesper.components.b_survival.score_export import (
        COHORT,
        build_extra_columns,
        build_timing_scores,
        known_repos,
        landmark_population,
        percentile_scores,
        scoring_train,
    )
    from vesper.components.b_survival.survival_table import filter_cohort
    from vesper.contracts.score import ScoreStatus

    train = scoring_train(table, trained_through)
    records = build_timing_scores(
        table, model, decision_time=trained_through, trained_through=trained_through
    )
    # The raw 30-day estimates of the available CVEs, sorted: the CSV's percentile
    available = [r for r in records if r.status is ScoreStatus.AVAILABLE]
    population = np.sort([r.score for r in available], kind="stable")
    ranked = percentile_scores(records, trained_through)
    scores = {r.cve_id: r.score for r in ranked if r.status is ScoreStatus.AVAILABLE}
    cohort = filter_cohort(table, COHORT)
    cohort = cohort[cohort["cvss_base_score"].notna()]
    use_landmark = landmark_model is not None and listings is not None
    repos = known_repos(listings, trained_through) if listings is not None else None
    lm_means = landmark_model.features(landmark_train).mean() if use_landmark else None
    # lm_percentile_30 ranks among every CVE with L7 used: score them all once
    lm_population = None
    if use_landmark:
        extra = build_extra_columns(
            table,
            records,
            trained_through,
            model,
            train,
            landmark_model,
            landmark_train,
            None,
            trained_through,
            d0_means=model.features(train).mean(),
            lm_means=lm_means,
            repos=repos,
        )
        lm_population = landmark_population(extra)
    return {
        "model": model,
        "table": table.set_index("cve_id", drop=False),
        "trained_through": trained_through,
        "train": train,
        "feature_means": model.features(train).mean(),
        "landmark_model": landmark_model if use_landmark else None,
        "landmark_train": landmark_train if use_landmark else None,
        "landmark_means": lm_means,
        "repos": repos,
        "lm_population": lm_population,
        "population_scores": population,
        "scores": scores,  # the CSV score (30-day percentile) of each available CVE
        "population_curve": _kaplan_meier(
            cohort[~cohort["already_exploited"]], np.arange(0, CURVE_DAYS + 1, CURVE_STEP)
        ),
    }


def _kaplan_meier(rows, days) -> list:
    """Share of the cohort listed in KEV by each day (1 - Kaplan-Meier survival)."""
    from lifelines import KaplanMeierFitter

    fitter = KaplanMeierFitter().fit(rows["duration_days"], rows["event"])
    survival = fitter.survival_function_at_times(days).to_numpy()
    return [[int(d), round(1 - float(s), 6)] for d, s in zip(days, survival, strict=True)]


def warm_up() -> threading.Thread:
    """Fit the models in the background so the first request is fast. Failures are
    ignored here; the next request retries and returns the 503."""

    def load_quietly():
        try:
            _get_state()
        except Exception:  # noqa: BLE001
            pass

    thread = threading.Thread(target=load_quietly, name="b-survival-warm-up", daemon=True)
    thread.start()
    return thread


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def percentile_of(state: dict, raw_30d) -> float | None:
    """Where a what-if CVE's raw 30-day estimate would rank among the available CVEs,
    counted as one more CVE: (rank, ties averaged) / (N + 1). A real CVE uses its
    CSV score (state["scores"]) instead."""
    if raw_30d is None:
        return None
    population = state["population_scores"]
    below = np.searchsorted(population, raw_30d, side="left")
    up_to = np.searchsorted(population, raw_30d, side="right")
    return float((below + (up_to - below) / 2 + 1) / (len(population) + 1))


# ---------------------------------------------------------------------------
# One CVE as the score export scores it
# ---------------------------------------------------------------------------


def forecast(state: dict, cve_id: str) -> dict | None:
    """The export's Score record and extra columns for one CVE of the table (None if
    it was published after the decision time)."""
    from vesper.components.b_survival.score_export import (
        build_extra_columns,
        build_timing_scores,
    )

    one = state["table"].loc[[cve_id]].reset_index(drop=True)
    decision = state["trained_through"]
    records = build_timing_scores(
        one, state["model"], decision_time=decision, trained_through=decision
    )
    if not records:
        return None
    extra = build_extra_columns(
        one,
        records,
        decision,
        state["model"],
        state["train"],
        state["landmark_model"],
        state["landmark_train"],
        None,
        decision,
        d0_means=state["feature_means"],
        lm_means=state["landmark_means"],
        repos=state["repos"],
        lm_population=state["lm_population"],
    )
    return {"row": one, "record": records[0], "extra": extra.iloc[0]}


# ---------------------------------------------------------------------------
# One estimate: curve, 30/90/365 numbers, percentile, band, drivers
# ---------------------------------------------------------------------------


def estimate(state: dict, row: pd.DataFrame, age: int = 0, by_day=None, score=None) -> dict:
    """Day-0 model estimate for one CVE row (a one-row table with the feature columns).

    by_day: the chance of a KEV listing in the next 30/90/365 days, given none so far
    at `age` (the CSV's d0_risk_*); computed here when not given (a what-if, age 0).
    score: the CSV percentile; computed from the raw 30-day estimate when not given.
    """
    from vesper.components.b_survival.frontend_export import level_of

    model = state["model"]
    risk = float(model.risk(row)[0])  # exp(x·beta): relative risk against the average CVE
    days = np.arange(0, CURVE_DAYS + 1, CURVE_STEP)
    listed = 1 - np.exp(-model.cumulative_baseline(days) * risk)  # 1 - S(t | x), from day 0
    if by_day is None:
        by_day = {}
        for h in REPORT_DAYS:
            ok = age + h <= model.train_max_follow_up
            by_day[str(h)] = float(model.listed_within_next(row, [age], h)[0]) if ok else None
    if score is None:
        score = percentile_of(state, by_day[str(REPORT_DAYS[0])])
    return {
        "curve": [[int(d), round(float(p), 6)] for d, p in zip(days, listed, strict=True)],
        "by_day": by_day,
        "by_day_from_age": age,
        "relative_risk": round(risk, 4),
        "percentile": score,
        "band": level_of(score),
        "drivers": drivers(state, row),
    }


def drivers(state: dict, row: pd.DataFrame) -> list:
    """Features that move this CVE's risk most against an average train CVE:
    effect = coef x (value - train mean); hazard ratio = exp(coef)."""
    from vesper.components.b_survival.reasons import factor_label

    model = state["model"]
    values = model.features(row).iloc[0]
    result = []
    for feature, coef in model.fitter.params_.items():
        value = float(values[feature])
        if feature != "cvss_score_std" and value == 0:
            continue  # a dummy that is off says nothing about this CVE
        effect = float(coef) * (value - float(state["feature_means"][feature]))
        result.append(
            {
                "feature": feature,
                "label": factor_label(feature),
                "value": round(value, 3),
                "coef": round(float(coef), 4),
                "hazard_ratio": round(float(np.exp(coef)), 3),
                "effect": round(effect, 4),
            }
        )
    result.sort(key=lambda driver: -abs(driver["effect"]))
    return result[:TOP_DRIVERS]


# ---------------------------------------------------------------------------
# Looking up a real CVE: available, already in KEV, abstained or not eligible
# ---------------------------------------------------------------------------


def lookup(state: dict, cve_id: str) -> dict:
    """Status, reason, dates and features of one CVE, and its export forecast."""
    from vesper.contracts.score import ScoreStatus

    cve_id = cve_id.strip().upper()
    out = {
        "cve_id": cve_id,
        "status": "not_eligible",
        "reason": None,
        "features": None,
        "known_kev": False,
        "kev_date": None,
    }
    if not CVE_PATTERN.match(cve_id):
        return out | {"reason": "Not a CVE ID (expected CVE-YYYY-NNNN)."}
    table = state["table"]
    if cve_id not in table.index:
        return out | {"reason": "Not in the NVD snapshot used by the model (2016 to 2026-10-01)."}
    record = table.loc[cve_id]
    published = record["published_at"]
    out["published"] = published.date().isoformat()
    decision_day = pd.Timestamp(state["trained_through"]).normalize()
    out["age_days"] = int((decision_day - published.normalize()).days)
    out["features"] = features_of(record)
    scored = forecast(state, cve_id)
    if scored is None:
        return out | {"reason": "Published after the decision time."}
    status = scored["record"].status
    out |= {"status": status.value, "reason": scored["record"].reason, "forecast": scored}
    if status is ScoreStatus.ALREADY_EXPLOITED:
        kev_day = published.normalize() + pd.Timedelta(days=int(record["duration_days"]))
        out |= {
            "known_kev": True,
            "kev_date": kev_day.date().isoformat(),
            "reason": f"Already in CISA KEV since {kev_day.date()}: patch it now.",
        }
    return out


def features_of(record) -> dict:
    """The model inputs of one table row, as plain JSON values."""
    score = record["cvss_base_score"]
    return {
        "cvss_base_score": None if pd.isna(score) else float(score),
        "attack_vector": record["cvss_attack_vector"],
        "attack_complexity": record["cvss_attack_complexity"],
        "privileges_required": record["cvss_privileges_required"],
        "user_interaction": record["cvss_user_interaction"],
        "public_exploit_at_publication": bool(record["exploit_at_publication"]),
        "cwe_ids": [c for c in str(record["cwe_ids"]).split(";") if c and c != "nan"],
    }


def model_row(features: dict) -> pd.DataFrame:
    """One-row table in the columns the feature encoder expects."""
    return pd.DataFrame(
        [
            {
                "cvss_base_score": features["cvss_base_score"],
                "cvss_attack_vector": features["attack_vector"],
                "cvss_attack_complexity": features["attack_complexity"],
                "cvss_privileges_required": features["privileges_required"],
                "cvss_user_interaction": features["user_interaction"],
                "exploit_at_publication": features["public_exploit_at_publication"],
                "cwe_ids": ";".join(features["cwe_ids"]),
            }
        ]
    )


def common(state: dict) -> dict:
    return {
        "population": {
            "label": "All eligible CVEs (Kaplan-Meier)",
            "curve": state["population_curve"],
        },
        "trained_through": state["trained_through"].date().isoformat(),
        "note": NOTE,
    }


def answer(state: dict, info: dict) -> dict:
    """The full answer for a real CVE: day-0 estimate, L7 landmark, reasons, curves.

    A CVE already in KEV gets known_kev and no forecast.
    """
    from vesper.components.b_survival import forecast_view as view
    from vesper.contracts.score import ScoreStatus

    scored = info.pop("forecast", None)
    body = info | {
        "score": None,
        "estimate": None,
        "landmark": None,
        "reasons": [],
        "curves": None,
        "level": None,
        "level_source": None,
        "level_percentile": None,
        "rank": None,
        "rank_of": None,
        "lm_percentile_30": None,
        "first_poc_date": None,
        "first_exploitdb_date": state.get("first_exploitdb", {}).get(info["cve_id"]),
    }
    if scored is not None:
        body["first_poc_date"] = view.text(scored["extra"]["first_poc_date"])
    if scored is None or info["known_kev"]:
        return body | common(state)
    record, extra, row = scored["record"], scored["extra"], scored["row"]
    body["landmark"] = view.landmark_fields(extra)
    body["reasons"] = view.reason_list(extra)
    if record.status is ScoreStatus.AVAILABLE:
        score = state["scores"].get(info["cve_id"])
        body["score"] = score
        body |= view.level_fields(
            extra, score, record.score, state["population_scores"], state["lm_population"]
        )
        body["estimate"] = estimate(state, row, info["age_days"], view.d0_fields(extra), score)
        used = view.uses_landmark(extra)
        body["curves"] = view.survival_curves(
            state["model"],
            row,
            info["age_days"],
            state["landmark_model"] if used else None,
            view.landmark_row(row, state["repos"]) if used else None,
        )
    return body | common(state)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


class PredictRequest(BaseModel):
    """A what-if CVE: the model's own inputs."""

    model_config = ConfigDict(extra="forbid")

    cvss_base_score: float = Field(ge=0, le=10)
    attack_vector: str = "NETWORK"
    attack_complexity: str = "LOW"
    privileges_required: str = "NONE"
    user_interaction: str = "NONE"
    public_exploit_at_publication: bool = False
    cwe_ids: list[str] = Field(default_factory=list, max_length=10)


class PlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve_ids: list[str] = Field(min_length=1, max_length=200)
    deadline_days: int = Field(ge=1, le=365)


@router.get("/model")
def model_info() -> dict:
    """Training summary and the allowed values for the what-if form."""
    from vesper.components.b_survival.score_export import landmark_model_version

    state = _get_state()
    model = state["model"]
    landmark = state["landmark_model"]
    return {
        "trained_through": state["trained_through"].date().isoformat(),
        "train_rows": model.train_rows,
        "train_events": model.train_events,
        "load_seconds": state.get("load_seconds"),
        "levels": {
            name.removeprefix("cvss_"): levels for name, levels in model.encoder.levels.items()
        },
        "top_cwes": model.encoder.top_cwes,
        "landmark": None
        if landmark is None
        else {
            "model_version": landmark_model_version(state["trained_through"]),
            "train_rows": landmark.train_rows,
            "train_events": landmark.train_events,
        },
    }


@router.get("/cve/{cve_id}")
def check_cve(cve_id: str) -> dict:
    """Estimate for one real CVE: the same numbers as the score export CSV.
    Not eligible is 200 with the reason, not an error."""
    state = _get_state()
    return answer(state, lookup(state, cve_id))


@router.post("/predict")
def predict(request: PredictRequest) -> dict:
    """Estimate for a what-if CVE described by its features, as a new CVE (age 0).
    There is no L7 forecast: a what-if has no PoC history."""
    from vesper.components.b_survival.forecast_view import survival_curves
    from vesper.components.b_survival.reasons import factors, top_reasons

    state = _get_state()
    features = request.model_dump()
    for name, levels in state["model"].encoder.levels.items():
        value = features[name.removeprefix("cvss_")]
        if value not in levels:
            raise HTTPException(422, f"{name.removeprefix('cvss_')} must be one of {levels}")
    row = model_row(features)
    info = {
        "cve_id": None,
        "status": "available",
        "reason": None,
        "features": features,
        "known_kev": False,
        "kev_date": None,
    }
    result = estimate(state, row)
    reasons = top_reasons(
        factors(state["model"], row, state["feature_means"]), features["cvss_base_score"]
    )
    return (
        info
        | {
            "score": result["percentile"],
            "estimate": result,
            "landmark": None,
            "reasons": reasons,
            "curves": survival_curves(state["model"], row, 0),
        }
        | common(state)
    )


@router.post("/plan")
def plan(request: PlanRequest) -> dict:
    """Rank CVEs by the model's chance of a KEV listing before the deadline.

    Already-listed CVEs come first, then the highest chance; the others last.
    """
    from vesper.components.b_survival.frontend_export import level_of
    from vesper.contracts.score import ScoreStatus

    state = _get_state()
    model = state["model"]
    rows = []
    for cve_id in dict.fromkeys(i.strip().upper() for i in request.cve_ids if i.strip()):
        info = lookup(state, cve_id)
        row = {"cve_id": info["cve_id"], "status": info["status"], "reason": info["reason"]}
        row |= {"p_before_deadline": None, "band": None, "main_driver": None}
        row["patch_first"] = info["known_kev"]
        scored = info.get("forecast")
        if scored is not None and scored["record"].status is ScoreStatus.AVAILABLE:
            # Chance of a listing in the next deadline_days days, given none so far
            chance = model.listed_within_next(
                scored["row"], [info["age_days"]], request.deadline_days
            )
            band = level_of(state["scores"].get(info["cve_id"]))
            raising = [d for d in drivers(state, scored["row"]) if d["effect"] > 0]
            row |= {
                "p_before_deadline": round(float(chance[0]), 6),
                "band": band,
                "main_driver": raising[0]["label"] if raising else None,
                "patch_first": band == "High",
            }
        rows.append(row)

    order = {"already_exploited": 0, "available": 1, "abstained": 2, "not_eligible": 3}
    rows.sort(key=lambda r: (order[r["status"]], -(r["p_before_deadline"] or 0)))
    for rank, row in enumerate(rows, start=1):
        row["rank"] = rank
    return {"deadline_days": request.deadline_days, "rows": rows, "note": NOTE}
