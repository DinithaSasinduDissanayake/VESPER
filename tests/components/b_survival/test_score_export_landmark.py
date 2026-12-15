"""Tests for the extra columns of score_export (day-0 30/90/365, L7 landmark, reasons),
and that Component D's fusion reads the new file exactly as the old one."""

import json
from datetime import date

import numpy as np
import pandas as pd
import pytest
from test_timing_score_export import DECISION, add_row, cve_rows, write_table

from vesper.components.b_survival.reasons import factors, reasons_for_rows, top_reasons
from vesper.components.b_survival.score_export import (
    EXTRA_COLUMNS,
    PERCENTILE_SEMANTICS,
    RAW_SEMANTICS,
    REASON_ALREADY_EXPLOITED,
    REASON_LATE_NVD,
    REASON_TOO_YOUNG,
    SCORE_COLUMNS,
    build_extra_columns,
    build_timing_scores,
    export_scores,
    fit_landmark_scoring_model,
    known_repos,
    landmark_model_version,
    landmark_population,
    main,
    percentile_ranks,
    percentile_scores,
    scoring_train,
)
from vesper.components.d_fusion.fusion import build_fused_dataset, build_fused_dummy_dataset
from vesper.config import load_settings

FORECASTS = [c for c in EXTRA_COLUMNS if c.startswith(("d0_risk", "lm_risk"))]


def make_listings(table, seed=5):
    """As-known listings: a PoC for about 40% of CVEs with CVSS >= 8.8, listed 0-20
    days after publication, plus fixed cases for the tests."""
    rng = np.random.default_rng(seed)
    rows = []
    for row in table.itertuples():
        if row.cvss_base_score >= 8.8 and rng.random() < 0.4:
            for _ in range(int(rng.integers(1, 4))):
                listed = row.published_at + pd.Timedelta(days=int(rng.integers(0, 21)))
                rows.append((row.cve_id, listed))
    # CVE-2023-1000: two repos by day 7, one on day 30 (not counted at L7)
    published = pd.Timestamp("2023-09-01", tz="UTC")
    rows += [
        ("CVE-2023-1000", published + pd.Timedelta(days=2)),
        ("CVE-2023-1000", published + pd.Timedelta(days=7)),
        ("CVE-2023-1000", published + pd.Timedelta(days=30)),
        # CVE-2023-1001: first PoC two years before its NVD publication
        ("CVE-2023-1001", pd.Timestamp("2021-09-01", tz="UTC")),
        # Listed after the decision time: never known
        ("CVE-2023-1002", pd.Timestamp("2024-06-05", tz="UTC")),
    ]
    listings = pd.DataFrame(rows, columns=["cve_id", "first_listed"])
    listings["created_at"] = listings["first_listed"]
    listings["fork"] = False
    return listings


@pytest.fixture(scope="module")
def table():
    table = cve_rows(1500, seed=4)
    table = add_row(table, "CVE-2023-0001", "2023-03-01", 366, event=1)  # KEV before decision
    table = add_row(table, "CVE-2021-0001", "2021-06-01", 1096)  # outside post_kev
    table = add_row(table, "CVE-2024-0001", "2024-05-01", 31, cvss=np.nan)  # no CVSS
    table = add_row(table, "CVE-2024-0003", "2024-05-28", 4)  # 4 days old
    table = add_row(table, "CVE-2023-1000", "2023-09-01", 274, cvss=9.8)
    table = add_row(table, "CVE-2023-1001", "2023-09-01", 274, cvss=9.8)
    table = add_row(table, "CVE-2023-1002", "2023-09-01", 274, cvss=9.8)
    return table


@pytest.fixture(scope="module")
def listings(table):
    return make_listings(table)


@pytest.fixture(scope="module")
def scored(table, listings):
    train = scoring_train(table, DECISION)
    from vesper.components.b_survival.cox_model import fit_cox

    model = fit_cox(train)
    landmark_model, landmark_train = fit_landmark_scoring_model(table, DECISION, listings)
    records = build_timing_scores(table, model, decision_time=DECISION, trained_through=DECISION)
    extra = build_extra_columns(
        table, records, DECISION, model, train, landmark_model, landmark_train, listings, DECISION
    )
    return {
        "model": model,
        "train": train,
        "landmark_model": landmark_model,
        "landmark_train": landmark_train,
        "records": records,
        "extra": extra.set_index(pd.Index([r.cve_id for r in records])),
    }


def test_the_landmark_model_is_fitted(scored):
    assert scored["landmark_model"] is not None
    assert scored["landmark_model"].train_events >= 10


def test_one_extra_row_per_record_with_the_listed_columns(scored):
    extra = scored["extra"]
    assert list(extra.columns) == EXTRA_COLUMNS
    assert len(extra) == len(scored["records"])


def test_a_cve_already_in_kev_has_no_forecast(scored):
    row = scored["extra"].loc["CVE-2023-0001"]
    assert bool(row["known_kev"])
    assert row[FORECASTS].isna().all()
    assert row["landmark_used"] == "none"
    assert row["lm_status"] == "already_exploited"
    assert row["lm_reason"] == REASON_ALREADY_EXPLOITED
    assert pd.isna(row["reason_1"])


def test_known_kev_matches_the_already_exploited_status(scored):
    status = pd.Series({r.cve_id: r.status.value for r in scored["records"]})
    assert (scored["extra"]["known_kev"] == (status == "already_exploited")).all()


def test_a_cve_younger_than_seven_days_gets_day0_only(scored):
    row = scored["extra"].loc["CVE-2024-0003"]
    assert row["landmark_used"] == "none"
    assert row["lm_status"] == "abstained"
    assert row["lm_reason"] == REASON_TOO_YOUNG
    assert 0 < row["d0_risk_30d"] < row["d0_risk_90d"] < row["d0_risk_365d"] < 1
    assert pd.isna(row["lm_risk_30d"])
    assert isinstance(row["reason_1"], str)


def test_not_eligible_and_no_cvss_have_no_forecast(scored):
    extra = scored["extra"]
    assert extra.loc["CVE-2021-0001", "lm_status"] == "not_eligible"
    assert extra.loc["CVE-2024-0001", "lm_status"] == "abstained"
    assert extra.loc[["CVE-2021-0001", "CVE-2024-0001"], FORECASTS].isna().all().all()


def test_the_l7_forecast_counts_repos_listed_by_day_7_only(scored):
    row = scored["extra"].loc["CVE-2023-1000"]
    assert row["landmark_used"] == "L7"
    assert row["lm_model_version"] == landmark_model_version(DECISION)
    assert row["poc_repos_by_L7"] == 2
    assert row["days_since_first_poc_at_L7"] == 5
    assert 0 < row["lm_risk_30d"] < row["lm_risk_90d"] < row["lm_risk_365d"] < 1
    assert pd.isna(row["lm_reason"])


def test_a_listing_after_the_decision_time_is_not_used(scored):
    row = scored["extra"].loc["CVE-2023-1002"]
    assert row["poc_repos_by_L7"] == 0
    assert pd.isna(row["days_since_first_poc_at_L7"])


def test_a_late_nvd_entry_keeps_its_score_and_is_flagged(scored):
    row = scored["extra"].loc["CVE-2023-1001"]
    assert row["landmark_used"] == "L7"
    assert row["lm_status"] == "available"
    assert row["lm_reason"] == REASON_LATE_NVD
    assert row["days_since_first_poc_at_L7"] > 365
    assert row["lm_risk_30d"] > 0


def test_the_l7_risk_is_conditional_on_the_age(scored, table):
    """At age a >= 7: 1 - S_L(a - 7 + h) / S_L(a - 7)."""
    model = scored["landmark_model"]
    row = scored["extra"].loc["CVE-2023-1000"]
    since = (DECISION.date() - date(2023, 9, 1)).days - 7
    added = model.cumulative_baseline(np.array([since + 30.0])) - model.cumulative_baseline(
        np.array([float(since)])
    )
    features = table[table["cve_id"] == "CVE-2023-1000"].copy()
    features["exploitdb_by_L"] = False
    features["github_poc_by_L"] = True
    features["github_poc_repo_count_by_L"] = 2
    features["days_since_first_poc_at_L"] = 5.0
    expected = 1 - np.exp(-added[0] * model.risk(features)[0])
    assert row["lm_risk_30d"] == pytest.approx(expected)


def test_the_l7_forecast_uses_the_landmark_model_and_reasons_mention_the_poc(scored):
    row = scored["extra"].loc["CVE-2023-1000"]
    reasons = [row[f"reason_{n}"] for n in (1, 2, 3)]
    assert any("PoC" in str(text) for text in reasons)


def test_many_row_reasons_match_the_one_row_reasons(scored):
    model, train = scored["model"], scored["train"]
    rows = train.sample(25, random_state=0)
    means = model.features(train).mean()
    many = reasons_for_rows(model, rows, means, rows["cvss_base_score"])
    for i in range(len(rows)):
        row = rows.iloc[[i]]
        one = top_reasons(factors(model, row, means), float(row["cvss_base_score"].iloc[0]))
        assert many[i] == one


# --- Component D -----------------------------------------------------------------


def write_d_inputs(folder, b_frame):
    """A baseline and A/C files that share B's CVEs and context, then the B file."""
    folder.mkdir(parents=True, exist_ok=True)
    ids = b_frame["cve_id"]
    rng = np.random.default_rng(0)
    baseline = pd.DataFrame(
        {
            "cve_id": ids,
            "snapshot_date": [date(2024, 6, 1)] * len(ids),
            "cvss_base_score": rng.uniform(0, 10, len(ids)),
            "cvss_version": "3.1",
            "cvss_vector": "CVSS:3.1/test",
            "epss_score": rng.uniform(0, 1, len(ids)),
            "percentile": rng.uniform(0, 1, len(ids)),
            "epss_date": [date(2024, 6, 1)] * len(ids),
            "epss_model_version": "v4",
        }
    )
    baseline.to_parquet(folder / "baseline.parquet", index=False)
    for key, component in (("a", "a_text"), ("c", "c_graph")):
        other = b_frame[SCORE_COLUMNS].copy()
        other["component"] = component
        available = other["status"] == "available"
        other.loc[available, "score"] = rng.uniform(0, 1, int(available.sum()))
        other["model_version"] = f"synthetic-{component}"
        name = {"a": "a_text_scores.csv", "c": "c_graph_scores.csv"}[key]
        other.to_csv(folder / name, index=False)
    b_frame.to_csv(folder / "b_exploit_timing_scores.csv", index=False)
    paths = {
        "a": folder / "a_text_scores.csv",
        "b": folder / "b_exploit_timing_scores.csv",
        "c": folder / "c_graph_scores.csv",
    }
    return folder / "baseline.parquet", paths


@pytest.mark.parametrize("semantics", ["percentile", "raw"])
def test_d_fusion_reads_the_new_file_and_its_output_is_unchanged(scored, tmp_path, semantics):
    records = scored["records"]
    if semantics == "percentile":
        records, text = percentile_scores(records, DECISION), PERCENTILE_SEMANTICS
    else:
        text = RAW_SEMANTICS
    old_path, new_path = tmp_path / "old.csv", tmp_path / "new.csv"
    export_scores(records, old_path, scored["model"], text)
    export_scores(
        records,
        new_path,
        scored["model"],
        text,
        extra_columns=scored["extra"].reset_index(drop=True),
    )
    old, new = pd.read_csv(old_path), pd.read_csv(new_path)
    assert list(new.columns) == SCORE_COLUMNS + EXTRA_COLUMNS
    pd.testing.assert_frame_equal(new[SCORE_COLUMNS], old)

    if semantics == "raw":
        return  # D reads the percentile file; the raw one only has to pass its checks
    old_baseline, old_paths = write_d_inputs(tmp_path / "old", old)
    new_baseline, new_paths = write_d_inputs(tmp_path / "new", new)
    old_fused, old_coverage = build_fused_dataset(old_baseline, old_paths)
    new_fused, new_coverage = build_fused_dataset(new_baseline, new_paths)
    pd.testing.assert_frame_equal(new_fused, old_fused)
    assert new_coverage == old_coverage
    pd.testing.assert_frame_equal(
        build_fused_dummy_dataset(new_baseline, tmp_path / "new"),
        build_fused_dummy_dataset(old_baseline, tmp_path / "old"),
    )


# --- main ----------------------------------------------------------------------


def test_main_writes_the_extra_columns_when_the_listings_exist(table, listings, tmp_path):
    settings = load_settings(tmp_path)
    write_table(table, settings)
    listings.to_csv(settings.data_processed / "b_survival" / "github_poc_listings.csv", index=False)

    path = main(settings, decision_time=DECISION)

    frame = pd.read_csv(path)
    assert list(frame.columns) == SCORE_COLUMNS + EXTRA_COLUMNS
    assert (frame["landmark_used"] == "L7").any()
    metadata = json.loads(path.with_name(path.name + ".metadata.json").read_text())
    assert metadata["landmark_model_version"] == landmark_model_version(DECISION)
    assert metadata["output_columns"] == SCORE_COLUMNS + EXTRA_COLUMNS


def test_main_without_listings_gives_day0_only(table, tmp_path):
    settings = load_settings(tmp_path)
    write_table(table, settings)

    with pytest.warns(UserWarning, match="no L7 forecast"):
        path = main(settings, decision_time=DECISION)

    frame = pd.read_csv(path)
    assert (frame["landmark_used"] == "none").all()
    assert frame["lm_risk_30d"].isna().all()
    assert frame["d0_risk_30d"].notna().any()


def test_the_metadata_records_the_conditioning_listings_and_calibration(table, listings, tmp_path):
    settings = load_settings(tmp_path)
    write_table(table, settings)
    listings.to_csv(settings.data_processed / "b_survival" / "github_poc_listings.csv", index=False)
    calibration = settings.outputs / "b_survival" / "landmark" / "calibration"
    calibration.mkdir(parents=True)
    pd.DataFrame(
        [
            {
                "model": "day0_cox",
                "horizon_days": 30,
                "expected_events": 89.03,
                "observed_events": 124.0,
                "expected_observed_ratio": 0.718,
                "ratio_ci_lower": 0.61,
                "ratio_ci_upper": 0.87,
                "calibration_slope": 3.68,
                "slope_ci_lower": 3.15,
                "slope_ci_upper": 4.21,
            }
        ]
    ).to_csv(calibration / "calibration_summary.csv", index=False)

    path = main(settings, decision_time=DECISION)

    metadata = json.loads(path.with_name(path.name + ".metadata.json").read_text())
    assert "conditional on the CVE's current age" in metadata["landmark_conditioning"]
    assert "github_poc_listings.csv" in metadata["listings_dependency"]
    assert "ranking scores, not probabilities" in metadata["calibration"]["note"]
    row = metadata["calibration"]["rows"][0]
    assert row["expected_observed_ratio"] == 0.718
    assert row["slope_ci"] == [3.15, 4.21]


def test_precomputed_means_and_repos_give_the_same_columns(scored, table, listings):
    extra = build_extra_columns(
        table,
        scored["records"],
        DECISION,
        scored["model"],
        scored["train"],
        scored["landmark_model"],
        scored["landmark_train"],
        None,
        DECISION,
        d0_means=scored["model"].features(scored["train"]).mean(),
        lm_means=scored["landmark_model"].features(scored["landmark_train"]).mean(),
        repos=known_repos(listings, DECISION),
    )
    pd.testing.assert_frame_equal(extra.set_index(scored["extra"].index), scored["extra"])


# --- first_poc_date, lm_percentile_30, level_source ------------------------------


def test_first_poc_date_is_the_first_as_known_listing(scored):
    extra = scored["extra"]
    assert extra.loc["CVE-2023-1000", "first_poc_date"] == "2023-09-03"
    assert extra.loc["CVE-2023-1001", "first_poc_date"] == "2021-09-01"
    # Listed only after the decision time: not known yet
    assert pd.isna(extra.loc["CVE-2023-1002", "first_poc_date"])


def test_first_poc_date_is_empty_without_the_listings(scored, table):
    extra = build_extra_columns(
        table, scored["records"], DECISION, scored["model"], scored["train"]
    )
    assert extra["first_poc_date"].isna().all()


def test_lm_percentile_30_ranks_the_l7_cves_only(scored):
    extra = scored["extra"]
    used = extra["landmark_used"] == "L7"
    assert used.sum() > 10
    # rank / N with average ranks for ties; values equal up to rounding are ties
    expected = percentile_ranks(extra.loc[used, "lm_risk_30d"].astype(float).round(14))
    np.testing.assert_allclose(extra.loc[used, "lm_percentile_30"].astype(float), expected)
    assert extra.loc[~used, "lm_percentile_30"].isna().all()
    assert extra.loc[used, "lm_percentile_30"].max() == 1


def test_level_source_is_l7_when_used_else_day0_for_available(scored):
    extra = scored["extra"]
    status = pd.Series([r.status.value for r in scored["records"]], index=extra.index)
    used = extra["landmark_used"] == "L7"
    assert (extra.loc[used, "level_source"] == "L7").all()
    assert (extra.loc[~used & (status == "available"), "level_source"] == "day0").all()
    assert extra.loc[status != "available", "level_source"].isna().all()


def test_one_cve_with_the_population_gets_the_full_table_percentile(scored, table, listings):
    population = landmark_population(scored["extra"].reset_index(drop=True))
    for cve_id in ("CVE-2023-1000", "CVE-2023-1001"):
        one = table[table["cve_id"] == cve_id].reset_index(drop=True)
        records = build_timing_scores(
            one, scored["model"], decision_time=DECISION, trained_through=DECISION
        )
        extra = build_extra_columns(
            one,
            records,
            DECISION,
            scored["model"],
            scored["train"],
            scored["landmark_model"],
            scored["landmark_train"],
            listings,
            DECISION,
            lm_population=population,
        ).iloc[0]
        full = scored["extra"].loc[cve_id]
        assert extra["lm_percentile_30"] == pytest.approx(full["lm_percentile_30"], abs=1e-12)
        assert extra["first_poc_date"] == full["first_poc_date"]
